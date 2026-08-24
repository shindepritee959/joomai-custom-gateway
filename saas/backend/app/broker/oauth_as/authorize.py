"""B5/B4 — /authorize (WAYF handoff) and /authorize/continue (downstream OAuth kickoff).

/authorize          validates the marketplace client's request, stashes it as a session, and
                    renders the WAYF page.
/authorize/continue after preflight says 'ready': ensures the broker is DCR-registered at the WP
                    site (cached), generates the broker's downstream PKCE, and redirects the
                    browser to the WP authorization endpoint.
"""

from urllib.parse import urlencode

import httpx
import structlog
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.broker import store
from app.broker.config import get_broker_settings
from app.broker.models import BrokerClient, BrokerSiteRegistration
from app.broker.pages import render_error, render_wayf
from app.broker.ssrf import SsrfError, validate_target
from app.broker.util import gen_token, s256_challenge
from app.broker.wp_client import ResponseTooLarge, register_client
from app.db.database import get_db

log = structlog.get_logger(__name__)
router = APIRouter()


def _callback_uri() -> str:
    return get_broker_settings().broker_base_url.rstrip("/") + "/callback"


@router.get("/authorize")
async def authorize(
    request: Request,
    client_id: str,
    redirect_uri: str,
    response_type: str = "code",
    code_challenge: str = "",
    code_challenge_method: str = "",
    state: str = "",
    scope: str = "basic",
    resource: str = "",
    db: AsyncSession = Depends(get_db),
):
    if response_type != "code":
        return render_error(request, "Unsupported response_type.", 400)
    if not code_challenge or code_challenge_method.upper() != "S256":
        return render_error(request, "PKCE (S256) is required.", 400)

    client = (
        await db.execute(select(BrokerClient).where(BrokerClient.client_id == client_id))
    ).scalar_one_or_none()
    if client is None:
        return render_error(request, "Unknown client.", 400)
    # Always require an exact match against a registered redirect URI (clients cannot register
    # with none — see register.py — so an empty set here means a bad/edge client: reject).
    if not client.redirect_uris or redirect_uri not in client.redirect_uris:
        return render_error(request, "redirect_uri mismatch.", 400)

    # Audience binding (RFC 8707): the only resource this broker serves is its own MCP endpoint.
    # Reject a request for any other audience; default to ours when unspecified.
    broker_resource = get_broker_settings().broker_base_url.rstrip("/") + "/mcp"
    if resource and resource.rstrip("/") != broker_resource:
        return render_error(request, "Invalid resource (audience).", 400)
    resource = broker_resource

    session_id = gen_token(24)
    await store.put(
        "session",
        session_id,
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state,
            "scope": scope,
            "resource": resource,
        },
        get_broker_settings().broker_oauth_session_ttl,
    )
    return render_wayf(request, session_id)


@router.get("/authorize/continue")
async def authorize_continue(
    request: Request,
    session_id: str,
    site_url: str,
    db: AsyncSession = Depends(get_db),
):
    session = await store.get("session", session_id)
    if session is None:
        return render_error(request, "Your session expired. Please restart the connection.", 400)

    try:
        origin = validate_target(site_url)
    except SsrfError:
        return render_error(request, "This site URL is not allowed.", 400)

    pf = await store.get("preflight", origin)
    if not pf or pf.get("status") != "ready":
        return render_error(request, "Site is not ready. Please re-check the site URL.", 400)

    # Register (DCR) at this site with the *current* gateway callback URL.
    # Cached client_ids go stale when BROKER_BASE_URL changes (e.g. a new
    # trycloudflare tunnel): Joomla then rejects authorize with
    # "The supplied redirect URI is not registered for this client."
    callback = _callback_uri()
    dcr_meta = await store.get("dcr_callback", origin)
    reg = (
        await db.execute(
            select(BrokerSiteRegistration).where(BrokerSiteRegistration.site_url == origin)
        )
    ).scalar_one_or_none()
    need_dcr = (
        reg is None
        or not dcr_meta
        or dcr_meta.get("callback_uri") != callback
        or dcr_meta.get("client_id") != (reg.wp_client_id if reg else None)
    )
    if need_dcr:
        try:
            dcr = await register_client(pf["registration_endpoint"], callback)
        except (httpx.HTTPError, SsrfError, ResponseTooLarge, ValueError) as exc:
            log.warning("wp_dcr_failed", site_url=origin, error=str(exc))
            return render_error(request, "Could not register with the site.", 502)
        client_id = dcr.get("client_id", "")
        if reg is None:
            reg = BrokerSiteRegistration(
                site_url=origin,
                wp_client_id=client_id,
                authorization_endpoint=pf["authorization_endpoint"],
                token_endpoint=pf["token_endpoint"],
                registration_endpoint=pf.get("registration_endpoint"),
                mcp_endpoint=pf["mcp_endpoint"],
                plugin_version=pf.get("version"),
            )
            db.add(reg)
        else:
            reg.wp_client_id = client_id
            reg.authorization_endpoint = pf["authorization_endpoint"]
            reg.token_endpoint = pf["token_endpoint"]
            reg.registration_endpoint = pf.get("registration_endpoint")
            reg.mcp_endpoint = pf["mcp_endpoint"]
            reg.plugin_version = pf.get("version")
        await db.flush()
        await store.put(
            "dcr_callback",
            origin,
            {"callback_uri": callback, "client_id": client_id},
            get_broker_settings().broker_refresh_token_ttl,
        )

    # Generate the broker's downstream PKCE and link it to the marketplace session.
    code_verifier = gen_token(48)
    wp_state = gen_token(24)
    await store.put(
        "wpstate",
        wp_state,
        {
            "session_id": session_id,
            "site_url": origin,
            "wp_client_id": reg.wp_client_id,
            "code_verifier": code_verifier,
            "token_endpoint": reg.token_endpoint,
            "mcp_endpoint": reg.mcp_endpoint,
        },
        get_broker_settings().broker_oauth_session_ttl,
    )

    params = urlencode(
        {
            "response_type": "code",
            "client_id": reg.wp_client_id,
            "redirect_uri": callback,
            "code_challenge": s256_challenge(code_verifier),
            "code_challenge_method": "S256",
            "state": wp_state,
            "scope": session.get("scope", "basic"),
        }
    )
    sep = "&" if "?" in reg.authorization_endpoint else "?"
    return RedirectResponse(f"{reg.authorization_endpoint}{sep}{params}", status_code=302)
