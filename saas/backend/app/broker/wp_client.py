"""Downstream HTTP client: the broker talking to a WordPress site.

All outbound requests go through `_request`, which:
  - validates the scheme (https; http only in dev),
  - resolves the host to a validated public IP and connects to THAT IP directly, preserving the
    original Host header + TLS SNI — closing the DNS-rebind (TOCTOU) window,
  - never follows redirects, so a site cannot bounce the broker to an internal address, and
  - streams the response with a hard size cap, aborting before a hostile site can exhaust memory.

Idempotent GETs (the health probe) retry transient failures with exponential backoff; POSTs are
never retried (the WP authorization code / refresh token are single-use — a retry could fail or
double-submit).

In dev (`SSRF_ALLOW_PRIVATE=true`) IP-pinning is skipped so the broker can reach a WordPress
instance on the host (e.g. via host.docker.internal).
"""

import asyncio
from urllib.parse import urlsplit, urlunsplit

import httpx
import structlog

from app.broker.config import get_broker_settings
from app.broker.ssrf import SsrfError, resolve_public_ip, same_origin_host

log = structlog.get_logger(__name__)

# The plugin's health/discovery route, in both reachable forms:
#   pretty permalinks: <base>/wp-json/mosmcp/v1/health
#   plain permalinks:  <base>/?rest_route=/mosmcp/v1/health   (no rewrite needed)
# Everything past the probe uses the endpoints the health document advertises, which the
# plugin builds with rest_url() — so they already match whichever permalink mode the site uses.
HEALTH_ROUTE = "/mosmcp/v1/health"
HEALTH_PATH = "/wp-json" + HEALTH_ROUTE  # pretty-permalink form
# Identifier the plugin reports in its health document (the "service" field).
PLUGIN_SERVICE = "mosmcp"

# When neither permalink form yields a ready site, report the most informative status.
_PROBE_STATUS_RANK = {
    "ready": 5,
    "blocked": 4,
    "plugin_missing": 3,
    "not_wordpress": 2,
    "unreachable": 1,
}

# Transient HTTP statuses worth retrying on an idempotent request.
_RETRY_STATUSES = frozenset({429, 502, 503, 504})
_MAX_GET_ATTEMPTS = 3
_BACKOFF_BASE_SECONDS = 0.2


class ResponseTooLarge(Exception):
    """Raised when a downstream response exceeds broker_max_response_bytes."""


def _client() -> httpx.AsyncClient:
    s = get_broker_settings()
    return httpx.AsyncClient(
        timeout=s.broker_http_timeout,
        follow_redirects=False,
        headers={
            "User-Agent": "miniOrange-MCP-Gateway/0.1",
            # Ask the WordPress site for uncompressed responses. Sites behind a CDN
            # (e.g. Cloudflare) may otherwise return gzip/br/zstd that fails to decode
            # in this streaming client; the payloads here are small JSON, so skipping
            # compression is free and avoids that failure on the proxy path too.
            "Accept-Encoding": "identity",
        },
    )


async def _read_capped(resp: httpx.Response, cap: int) -> bytes:
    """Stream the body, aborting as soon as it exceeds `cap` (don't buffer the whole thing)."""
    content_length = resp.headers.get("content-length")
    if content_length is not None and content_length.isdigit() and int(content_length) > cap:
        raise ResponseTooLarge()
    total, parts = 0, []
    async for chunk in resp.aiter_bytes():
        total += len(chunk)
        if total > cap:
            raise ResponseTooLarge()
        parts.append(chunk)
    return b"".join(parts)


async def _send_once(method: str, url: str, **kwargs) -> httpx.Response:
    """One SSRF-safe, size-bounded request. Returns a fully-read httpx.Response."""
    s = get_broker_settings()
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    allowed = {"https"} | ({"http"} if s.ssrf_allow_http else set())
    if scheme not in allowed:
        raise SsrfError(f"Scheme '{scheme}' is not allowed.")
    host = parts.hostname or ""
    if not host:
        raise SsrfError("URL has no host.")

    headers = dict(kwargs.pop("headers", {}) or {})
    extensions: dict = {}
    if s.ssrf_allow_private:
        target = url  # dev: let httpx resolve (reach host.docker.internal etc.)
    else:
        port = parts.port or (443 if scheme == "https" else 80)
        ip = resolve_public_ip(host)  # pin to a validated public IP
        ip_netloc = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        is_default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
        headers["Host"] = host if is_default else f"{host}:{port}"
        if scheme == "https":
            extensions["sni_hostname"] = host
        target = urlunsplit((scheme, ip_netloc, parts.path or "/", parts.query, ""))

    async with _client() as c:
        req = c.build_request(method, target, headers=headers, extensions=extensions, **kwargs)
        resp = await c.send(req, stream=True)
        try:
            content = await _read_capped(resp, s.broker_max_response_bytes)
        finally:
            await resp.aclose()
        return httpx.Response(
            status_code=resp.status_code, headers=resp.headers, content=content, request=req
        )


async def _request(method: str, url: str, *, retry: bool = False, **kwargs) -> httpx.Response:
    """SSRF-safe request. `retry=True` (idempotent GET only) retries transient failures."""
    attempts = _MAX_GET_ATTEMPTS if retry else 1
    last_exc: Exception | None = None
    for i in range(attempts):
        try:
            resp = await _send_once(method, url, **kwargs)
        except (httpx.TransportError, httpx.TimeoutException) as exc:
            last_exc = exc
        else:
            if retry and resp.status_code in _RETRY_STATUSES and i < attempts - 1:
                await asyncio.sleep(_BACKOFF_BASE_SECONDS * (2**i))
                continue
            return resp
        if i < attempts - 1:
            await asyncio.sleep(_BACKOFF_BASE_SECONDS * (2**i))
    assert last_exc is not None
    raise last_exc


def _health_urls(origin: str) -> list[str]:
    """The health endpoint in both reachable forms, pretty first (the common case)."""
    base = origin.rstrip("/")
    return [
        base + HEALTH_PATH,  # pretty permalinks
        base + "/?rest_route=" + HEALTH_ROUTE,  # plain permalinks (rewrite-independent)
    ]


async def probe_site(origin: str) -> dict:
    """Probe a site's health endpoint, tolerant of pretty *and* plain permalinks.

    Tries the pretty-permalink URL first (the common case, one request); if that does not
    return a valid health document, falls back to the rewrite-independent ?rest_route= form,
    so sites with plain permalinks (no /wp-json/ rewrite) still resolve. Returns
    {"status": ..., "data": <health json or None>} where status is one of:
      ready | plugin_missing | not_wordpress | unreachable | blocked
    """
    best = {"status": "unreachable", "data": None}
    for url in _health_urls(origin):
        result = await _probe_health_url(url, origin)
        if result["status"] == "ready":
            return result
        if _PROBE_STATUS_RANK[result["status"]] > _PROBE_STATUS_RANK[best["status"]]:
            best = result
    return best


async def _probe_health_url(url: str, origin: str) -> dict:
    """Fetch and validate a single health URL. Status semantics match probe_site()."""
    try:
        r = await _request("GET", url, retry=True)
    except SsrfError:
        return {"status": "blocked", "data": None}
    except ResponseTooLarge:
        log.warning("preflight_response_too_large", origin=origin, url=url)
        return {"status": "unreachable", "data": None}
    except httpx.HTTPError as exc:
        log.info("preflight_unreachable", origin=origin, url=url, error=str(exc))
        return {"status": "unreachable", "data": None}

    if r.status_code == 404:
        return {"status": "plugin_missing", "data": None}  # WP rest_no_route when absent
    if r.status_code != 200:
        return {"status": "unreachable", "data": None}

    try:
        data = r.json()
    except ValueError:
        return {"status": "not_wordpress", "data": None}

    if not isinstance(data, dict) or data.get("service") != PLUGIN_SERVICE:
        return {"status": "not_wordpress", "data": None}

    # Host-pin every advertised endpoint to the entered origin.
    oauth = data.get("oauth") or {}
    for ep in (
        oauth.get("authorization_endpoint"),
        oauth.get("token_endpoint"),
        oauth.get("registration_endpoint"),
        data.get("mcp_endpoint"),
    ):
        if ep and not same_origin_host(ep, origin):
            log.warning("preflight_endpoint_host_mismatch", origin=origin, endpoint=ep)
            return {"status": "blocked", "data": None}

    return {"status": "ready", "data": data}


async def register_client(registration_endpoint: str, redirect_uri: str) -> dict:
    """RFC 7591 dynamic client registration at the WP site. Returns the registration JSON."""
    payload = {
        "client_name": "miniOrange MCP Gateway",
        "redirect_uris": [redirect_uri],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    }
    r = await _request("POST", registration_endpoint, json=payload)
    r.raise_for_status()
    return r.json()


async def exchange_code(
    token_endpoint: str, code: str, redirect_uri: str, client_id: str, code_verifier: str
) -> dict:
    """Exchange a WP authorization code for tokens (downstream leg)."""
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "code_verifier": code_verifier,
    }
    r = await _request("POST", token_endpoint, data=data)
    r.raise_for_status()
    return r.json()


async def refresh_token(token_endpoint: str, refresh: str, client_id: str) -> dict:
    """Refresh the WP access token. WP rotates refresh tokens single-use — caller must persist."""
    data = {"grant_type": "refresh_token", "refresh_token": refresh, "client_id": client_id}
    r = await _request("POST", token_endpoint, data=data)
    r.raise_for_status()
    return r.json()


async def forward_mcp(mcp_endpoint: str, access_token: str, body: bytes) -> httpx.Response:
    """Forward a raw MCP JSON-RPC body to the WP MCP endpoint with the WP bearer token."""
    return await _request(
        "POST",
        mcp_endpoint,
        content=body,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
