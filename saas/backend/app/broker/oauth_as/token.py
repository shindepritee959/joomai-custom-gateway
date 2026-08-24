"""B5 — /token: the broker's token endpoint to the marketplace client.

Grants: authorization_code (with PKCE) and refresh_token (rotating, with reuse detection).
Broker tokens are opaque and map to a connection id in Redis; they are NOT the WP tokens (those
stay encrypted in Postgres). Every token/code is keyed in Redis by its hash, never stored raw.
"""

from fastapi import APIRouter, Depends, Form
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.broker import store
from app.broker.config import get_broker_settings
from app.broker.models import BrokerConnection, ConnectionStatus
from app.broker.util import gen_token, hash_token, verify_pkce
from app.db.database import get_db

router = APIRouter()


def _error(code: str, status: int = 400):
    return JSONResponse(status_code=status, content={"error": code})


async def _issue(conn_id: str, client_id: str, resource: str | None) -> dict:
    s = get_broker_settings()
    access = gen_token(32)
    refresh = gen_token(32)
    meta = {"conn_id": conn_id, "client_id": client_id, "resource": resource}
    await store.put("access", hash_token(access), meta, s.broker_access_token_ttl)
    await store.put("refresh", hash_token(refresh), {**meta, "spent": False}, s.broker_refresh_token_ttl)
    return {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": s.broker_access_token_ttl,
        "refresh_token": refresh,
        "scope": "basic",
    }


async def _revoke_family(db: AsyncSession, conn_id: str) -> None:
    """Refresh-token reuse detected: flag the connection so every token on it is rejected (the
    active-status gate in the MCP proxy then forces the user to re-authenticate via OAuth).
    """
    conn = (
        await db.execute(select(BrokerConnection).where(BrokerConnection.id == conn_id))
    ).scalar_one_or_none()
    if conn is not None:
        conn.status = ConnectionStatus.REAUTH_REQUIRED.value
        await db.flush()


@router.post("/token")
async def token(
    grant_type: str = Form(...),
    client_id: str = Form(""),
    code: str = Form(""),
    redirect_uri: str = Form(""),
    code_verifier: str = Form(""),
    refresh_token: str = Form(""),
    db: AsyncSession = Depends(get_db),
):
    if grant_type == "authorization_code":
        data = await store.pop("authcode", hash_token(code)) if code else None
        if data is None:
            return _error("invalid_grant")
        if client_id and client_id != data["client_id"]:
            return _error("invalid_client", 401)
        if redirect_uri and redirect_uri != data["redirect_uri"]:
            return _error("invalid_grant")
        if not code_verifier or not verify_pkce(code_verifier, data["code_challenge"]):
            return _error("invalid_grant")
        return await _issue(data["conn_id"], data["client_id"], data.get("resource"))

    if grant_type == "refresh_token":
        if not refresh_token:
            return _error("invalid_grant")
        key = hash_token(refresh_token)
        data = await store.get("refresh", key)
        if data is None:
            return _error("invalid_grant")
        if client_id and client_id != data["client_id"]:
            return _error("invalid_client", 401)
        if data.get("spent"):
            # A rotated (already-used) refresh token was replayed — a token-theft signal.
            # Revoke the whole connection instead of issuing more tokens.
            await _revoke_family(db, data["conn_id"])
            return _error("invalid_grant")
        # Rotate: tombstone the presented token (so a later replay is caught), then issue anew.
        await store.put(
            "refresh", key, {**data, "spent": True}, get_broker_settings().broker_refresh_token_ttl
        )
        return await _issue(data["conn_id"], data["client_id"], data.get("resource"))

    return _error("unsupported_grant_type")
