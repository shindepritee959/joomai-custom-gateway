"""RFC 7591 Dynamic Client Registration — lets marketplace clients self-register at the broker.

Public clients only (PKCE, no client secret), matching the plugin's own DCR posture.
"""

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from fastapi import Depends

from app.broker.models import BrokerClient
from app.broker.util import gen_token, is_valid_redirect_uri
from app.db.database import get_db

router = APIRouter()


class RegistrationRequest(BaseModel):
    # Unknown RFC 7591 client-metadata fields are intentionally accepted-and-ignored (not
    # `extra="forbid"`): the spec requires servers to ignore metadata they don't support, and
    # marketplace clients legitimately send extra fields. Only the fields below are persisted,
    # so there is no mass-assignment surface.
    client_name: str | None = None
    redirect_uris: list[str] = []
    token_endpoint_auth_method: str | None = None
    grant_types: list[str] | None = None
    response_types: list[str] | None = None


@router.post("/register", status_code=201)
async def register(body: RegistrationRequest, db: AsyncSession = Depends(get_db)):
    # At least one valid redirect URI is REQUIRED — without this, the authorize endpoint would
    # have nothing to match against and could deliver auth codes to an attacker-chosen URI.
    redirect_uris = [u for u in (body.redirect_uris or []) if is_valid_redirect_uri(u)]
    if not redirect_uris:
        return JSONResponse(
            status_code=400,
            content={
                "error": "invalid_redirect_uri",
                "error_description": "At least one https (or http loopback) redirect_uri is required.",
            },
        )

    client_id = "brk_ci_" + gen_token(16)

    db.add(
        BrokerClient(
            client_id=client_id,
            name=(body.client_name or "MCP Client")[:255],
            redirect_uris=redirect_uris,
            token_endpoint_auth_method="none",
        )
    )
    await db.flush()

    return JSONResponse(
        status_code=201,
        content={
            "client_id": client_id,
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
