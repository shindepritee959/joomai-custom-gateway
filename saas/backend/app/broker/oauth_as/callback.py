"""B4 — /callback: downstream return from the WP site.

Exchanges the WP authorization code for tokens, stores the connection (WP tokens encrypted),
mints a broker authorization code bound to the marketplace session, and redirects the browser
back to the marketplace client's redirect_uri.
"""

import time
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx
import structlog
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.broker import crypto, store
from app.broker.config import get_broker_settings
from app.broker.models import BrokerConnection, ConnectionStatus
from app.broker.pages import render_error
from app.broker.ssrf import SsrfError
from app.broker.util import gen_token, hash_token
from app.broker.wp_client import ResponseTooLarge, exchange_code
from app.db.database import get_db

log = structlog.get_logger(__name__)
router = APIRouter()


def _callback_uri() -> str:
    return get_broker_settings().broker_base_url.rstrip("/") + "/callback"


@router.get("/callback")
async def callback(
    request: Request,
    state: str = "",
    code: str = "",
    error: str = "",
    db: AsyncSession = Depends(get_db),
):
    if error:
        return render_error(request, f"The site returned an error: {error}", 400)
    if not code or not state:
        return render_error(request, "Missing code or state.", 400)

    wp = await store.pop("wpstate", state)
    if wp is None:
        return render_error(request, "Your session expired. Please restart the connection.", 400)

    session = await store.get("session", wp["session_id"])
    if session is None:
        return render_error(request, "Your session expired. Please restart the connection.", 400)

    try:
        tokens = await exchange_code(
            wp["token_endpoint"], code, _callback_uri(), wp["wp_client_id"], wp["code_verifier"]
        )
    except (httpx.HTTPError, SsrfError, ResponseTooLarge, ValueError) as exc:
        log.warning("wp_token_exchange_failed", site_url=wp.get("site_url"), error=str(exc))
        return render_error(request, "Token exchange with the site failed.", 502)

    expires_in = int(tokens.get("expires_in", get_broker_settings().broker_access_token_ttl))
    conn = BrokerConnection(
        client_id=session["client_id"],
        site_url=wp["site_url"],
        agent_ids=[],  # Phase 1: capability mode, no agents
        wp_access_token_enc=crypto.encrypt(tokens["access_token"]),
        wp_refresh_token_enc=crypto.encrypt(tokens["refresh_token"]) if tokens.get("refresh_token") else None,
        wp_token_expires_at=datetime.fromtimestamp(time.time() + expires_in, tz=timezone.utc),
        status=ConnectionStatus.ACTIVE.value,
    )
    db.add(conn)
    await db.flush()

    # Mint a broker authorization code bound to this connection + the marketplace session.
    # The code is keyed in Redis by its hash, never stored raw.
    auth_code = gen_token(24)
    await store.put(
        "authcode",
        hash_token(auth_code),
        {
            "conn_id": conn.id,
            "client_id": session["client_id"],
            "redirect_uri": session["redirect_uri"],
            "code_challenge": session["code_challenge"],
            "resource": session.get("resource"),
        },
        get_broker_settings().broker_authcode_ttl,
    )
    await store.delete("session", wp["session_id"])

    redirect = session["redirect_uri"]
    # Include `iss` (RFC 9207) so the client can detect authorization-server mix-up.
    params = {"code": auth_code, "iss": get_broker_settings().broker_base_url.rstrip("/")}
    if session.get("state"):
        params["state"] = session["state"]
    sep = "&" if "?" in redirect else "?"
    return RedirectResponse(f"{redirect}{sep}{urlencode(params)}", status_code=302)
