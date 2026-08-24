"""B6 — /mcp gateway: proxy MCP JSON-RPC to the WP site.

Resolves the broker access token to a connection, decrypts the stored WP token, and forwards
the request body to the WP MCP endpoint. Refreshes the WP token proactively (near expiry) and
lazily (on a WP 401); a dead refresh token flags the connection `reauth_required` and returns a
401 challenge so the client re-runs OAuth.

The optional `{label}` path segment is ignored server-side — it exists only so clients that
cache OAuth tokens by server URL (e.g. mcp-remote) can key per site without colliding.

The broker applies NO policy of its own — guardrails are enforced by the WP plugin, and any
decision/policy engine is a SEPARATE service reached via the `app.broker.pipeline` seam (a no-op
pass-through with no hook registered).
"""

import json
import time
from datetime import datetime, timedelta, timezone
from enum import Enum, auto

import httpx
import structlog
from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.broker import crypto, store
from app.broker.config import get_broker_settings
from app.broker.models import BrokerConnection, BrokerSiteRegistration, ConnectionStatus
from app.broker.pipeline import (
    McpRequestContext,
    run_request_pipeline,
    run_response_pipeline,
)
from app.broker.ratelimit import mcp_rate_limit
from app.broker.util import hash_token
from app.broker.wp_client import forward_mcp, refresh_token
from app.db.database import get_db

log = structlog.get_logger(__name__)
router = APIRouter()

_BEARER_PREFIX = "bearer "
# Permanent failures from a refresh attempt — the refresh token is dead, re-auth is required.
_DEAD_REFRESH_STATUSES = frozenset({400, 401})


class _Refresh(Enum):
    OK = auto()         # got a new access token
    DEAD = auto()       # refresh token invalid/expired/revoked -> re-auth required
    TRANSIENT = auto()  # network / 5xx -> retryable, do NOT force re-auth


class _ReauthRequired(Exception):
    """Internal signal: the connection needs the user to re-run OAuth."""


# ── Responses ────────────────────────────────────────────────────────────────


def _challenge() -> dict:
    base = get_broker_settings().broker_base_url.rstrip("/")
    meta = f"{base}/.well-known/oauth-protected-resource"
    return {"WWW-Authenticate": f'Bearer resource_metadata="{meta}"'}


def _unauthorized() -> Response:
    return Response(status_code=401, headers=_challenge())


def _rpc_error(rpc_id, code: int, message: str) -> JSONResponse:
    """A JSON-RPC error envelope (HTTP 200 per MCP convention; error is in the body)."""
    return JSONResponse(
        status_code=200,
        content={"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}},
    )


def _bearer(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth[: len(_BEARER_PREFIX)].lower() == _BEARER_PREFIX:
        return auth[len(_BEARER_PREFIX):].strip()
    return None


# ── Local fast paths (avoid slow WordPress round-trips during connect) ─────────

# Protocol version this broker speaks. Matches the WordPress plugin's MCP server.
_DEFAULT_PROTOCOL_VERSION = "2025-06-18"


def _local_initialize(ctx) -> JSONResponse:
    """Answer `initialize` at the broker (protocol-level; needs no WordPress call).

    Echoes the client's requested protocol version when present, and advertises the
    tools capability that the WordPress plugin provides.
    """
    requested = ctx.params.get("protocolVersion") if isinstance(ctx.params, dict) else None
    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": ctx.rpc_id,
            "result": {
                "protocolVersion": requested or _DEFAULT_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "WP MCP broker", "version": "0.1.0"},
            },
        }
    )


# ── Token refresh ────────────────────────────────────────────────────────────


def _near_expiry(conn: BrokerConnection) -> bool:
    """True if the stored WP access token is at/near expiry (within the configured skew)."""
    if conn.wp_token_expires_at is None:
        return False
    skew = timedelta(seconds=get_broker_settings().wp_refresh_skew_seconds)
    return conn.wp_token_expires_at <= datetime.now(timezone.utc) + skew


async def _refresh_wp_token(
    conn: BrokerConnection, reg: BrokerSiteRegistration, db: AsyncSession
) -> tuple[str | None, _Refresh]:
    """Refresh the WP access token; persist rotated tokens + expiry on success.

    Returns (new_access_token, outcome). A 400/401 from the WP token endpoint, or an
    undecryptable stored refresh token, means re-auth is required; other errors are transient.
    """
    if not conn.wp_refresh_token_enc:
        return None, _Refresh.DEAD
    try:
        current_refresh = crypto.decrypt(conn.wp_refresh_token_enc)
    except InvalidToken:
        log.error("wp_refresh_decrypt_failed", conn_id=conn.id)
        return None, _Refresh.DEAD

    try:
        new = await refresh_token(reg.token_endpoint, current_refresh, reg.wp_client_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in _DEAD_REFRESH_STATUSES:
            log.info("wp_refresh_rejected", conn_id=conn.id, status=exc.response.status_code)
            return None, _Refresh.DEAD
        log.warning("wp_refresh_http_error", conn_id=conn.id, status=exc.response.status_code)
        return None, _Refresh.TRANSIENT
    except httpx.HTTPError as exc:
        log.warning("wp_refresh_transient", conn_id=conn.id, error=str(exc))
        return None, _Refresh.TRANSIENT

    if not new or not new.get("access_token"):
        log.warning("wp_refresh_empty_response", conn_id=conn.id)
        return None, _Refresh.DEAD

    conn.wp_access_token_enc = crypto.encrypt(new["access_token"])
    if new.get("refresh_token"):
        conn.wp_refresh_token_enc = crypto.encrypt(new["refresh_token"])
    conn.wp_token_expires_at = datetime.fromtimestamp(
        time.time() + int(new.get("expires_in", get_broker_settings().broker_access_token_ttl)),
        tz=timezone.utc,
    )
    await db.flush()
    return new["access_token"], _Refresh.OK


async def _mark_reauth(conn: BrokerConnection, db: AsyncSession) -> None:
    """Flag the connection as needing re-authentication. The active-status gate then challenges
    every later request on its token until the user reconnects via OAuth.
    """
    log.info("connection_reauth_required", conn_id=conn.id, site_url=conn.site_url)
    conn.status = ConnectionStatus.REAUTH_REQUIRED.value
    await db.flush()


# ── Connection + forwarding ──────────────────────────────────────────────────


async def _load_active_connection(
    token: str, db: AsyncSession
) -> tuple[BrokerConnection, BrokerSiteRegistration] | None:
    """Resolve a broker access token to its active connection + site registration, or None."""
    tok = await store.get("access", hash_token(token))
    if tok is None:
        return None
    conn = (
        await db.execute(select(BrokerConnection).where(BrokerConnection.id == tok["conn_id"]))
    ).scalar_one_or_none()
    if conn is None or conn.status != ConnectionStatus.ACTIVE.value:
        return None
    reg = (
        await db.execute(
            select(BrokerSiteRegistration).where(BrokerSiteRegistration.site_url == conn.site_url)
        )
    ).scalar_one_or_none()
    if reg is None:
        return None
    return conn, reg


async def _current_access_token(
    conn: BrokerConnection, reg: BrokerSiteRegistration, db: AsyncSession
) -> str:
    """Return a usable WP access token, refreshing proactively if near expiry.

    Raises _ReauthRequired if the refresh token is dead or the stored token can't be decrypted.
    """
    if _near_expiry(conn) and conn.wp_refresh_token_enc:
        new_token, outcome = await _refresh_wp_token(conn, reg, db)
        if outcome is _Refresh.OK and new_token:
            return new_token
        if outcome is _Refresh.DEAD:
            await _mark_reauth(conn, db)
            raise _ReauthRequired()
        # transient -> fall through and try the current token (best effort)
    try:
        return crypto.decrypt(conn.wp_access_token_enc)
    except InvalidToken:
        log.error("wp_access_decrypt_failed", conn_id=conn.id)
        await _mark_reauth(conn, db)
        raise _ReauthRequired()


async def _forward_with_refresh(
    conn: BrokerConnection, reg: BrokerSiteRegistration, body: bytes, db: AsyncSession
) -> httpx.Response:
    """Forward to WP, with proactive + lazy refresh. Raises _ReauthRequired on a dead token."""
    access_token = await _current_access_token(conn, reg, db)
    resp = await forward_mcp(reg.mcp_endpoint, access_token, body)

    if resp.status_code == 401:
        new_token, outcome = await _refresh_wp_token(conn, reg, db)
        if outcome is _Refresh.OK and new_token:
            resp = await forward_mcp(reg.mcp_endpoint, new_token, body)
        elif outcome is _Refresh.DEAD:
            await _mark_reauth(conn, db)
            raise _ReauthRequired()
        # transient -> return the 401 as-is (retryable)
    return resp


# ── Route ────────────────────────────────────────────────────────────────────


@router.post("/mcp")
@router.post("/mcp/{label}")
async def mcp(request: Request, label: str = "", db: AsyncSession = Depends(get_db)):
    token = _bearer(request)
    if not token:
        return _unauthorized()

    await mcp_rate_limit(request, token)

    loaded = await _load_active_connection(token, db)
    if loaded is None:
        return _unauthorized()
    conn, reg = loaded

    body = await request.body()

    # ── Integration seam (request side) ──────────────────────────────────────
    # No-op today. A registered hook adapter may call an EXTERNAL engine to observe/rewrite/deny.
    ctx = McpRequestContext.from_body(conn, conn.site_url, reg.mcp_endpoint, body)
    decision = await run_request_pipeline(ctx)
    if not decision.allow:
        return _rpc_error(ctx.rpc_id, decision.error_code, decision.error_message)

    # ── Local fast paths ─────────────────────────────────────────────────────
    # These avoid a round-trip to a potentially slow WordPress backend, which
    # otherwise makes the connect handshake exceed the MCP client's timeout.
    method = ctx.method or ""
    if method.startswith("notifications/"):
        return Response(status_code=202)  # notifications get no response body
    if method == "initialize":
        return _local_initialize(ctx)
    if method == "ping":
        return JSONResponse({"jsonrpc": "2.0", "id": ctx.rpc_id, "result": {}})
    if method == "tools/list":
        cached = await store.get("toolscache", conn.id)
        if cached is not None:
            return JSONResponse({"jsonrpc": "2.0", "id": ctx.rpc_id, "result": cached})

    try:
        resp = await _forward_with_refresh(conn, reg, ctx.raw_body, db)
    except _ReauthRequired:
        return _unauthorized()

    conn.last_used_at = datetime.now(timezone.utc)
    await db.flush()

    out_body = await run_response_pipeline(ctx, resp.status_code, resp.content)

    # Cache a successful tools/list so repeated sessions/refreshes are instant.
    if method == "tools/list" and resp.status_code == 200:
        try:
            parsed = json.loads(out_body)
            if isinstance(parsed, dict) and "result" in parsed:
                await store.put(
                    "toolscache", conn.id, parsed["result"], get_broker_settings().tools_cache_ttl
                )
        except (ValueError, TypeError):
            pass  # non-JSON body — skip caching

    return Response(
        content=out_body,
        status_code=resp.status_code,
        media_type=resp.headers.get("content-type", "application/json"),
    )


@router.post("/disconnect")
async def disconnect(request: Request, db: AsyncSession = Depends(get_db)):
    """Revoke + delete a connection (user-initiated data deletion).

    Authenticated by the broker bearer token of the connection being removed. Deletes the
    connection row — which holds the encrypted WordPress tokens — and drops the presented
    access token. Any lingering refresh token then resolves to a missing connection and is
    rejected, so access is fully revoked.
    """
    token = _bearer(request)
    if not token:
        return _unauthorized()

    tok = await store.get("access", hash_token(token))
    if tok is None:
        return _unauthorized()

    conn = (
        await db.execute(select(BrokerConnection).where(BrokerConnection.id == tok["conn_id"]))
    ).scalar_one_or_none()
    if conn is not None:
        await db.delete(conn)  # removes the row, including the encrypted WP tokens
        await db.flush()

    await store.delete("access", hash_token(token))
    return JSONResponse(status_code=200, content={"status": "disconnected"})
