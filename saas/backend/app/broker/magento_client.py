"""Magento-specific site probe: health-check for the MiniOrange Magento MCP extension.

Kept separate from wp_client.py so the WordPress path stays untouched. This module only
adds a Magento-flavored probe_site() — register_client(), exchange_code(), refresh_token(),
and forward_mcp() are already platform-agnostic OAuth 2.1 / MCP wire calls and continue to
be imported from wp_client.py unchanged; nothing they do is WordPress-specific.

Confirmed against a live MiniOrange Magento MCP install (2026-08-14):
    GET {origin}/index.php/mcp/health/index
    {
      "service": "mcp",
      "version": "2.0.0",
      "mcp_endpoint": "{origin}/index.php/mcp/index/index",
      "oauth": {
        "issuer": "{origin}",
        "authorization_endpoint": "{origin}/mcp/oauth/authorize",
        "token_endpoint": "{origin}/rest/V1/mcp/token",
        "registration_endpoint": "{origin}/rest/V1/mcp/register"
      }
    }

Same shape the WordPress plugin's health doc uses (service/version/mcp_endpoint/oauth{...}),
so preflight.py can treat a "ready" result from either probe identically once endpoints are
resolved — only the health path and the "service" discriminator differ.
"""

import httpx
import structlog

from app.broker.ssrf import SsrfError, same_origin_host
from app.broker.wp_client import ResponseTooLarge, _request

log = structlog.get_logger(__name__)

# Magento serves pretty URLs when web/seo/use_rewrites is enabled (the plain "/mcp/..."
# form); otherwise the front controller script must stay in the path. Both are tried,
# pretty URL first, so preflight works regardless of that site setting.
HEALTH_PATHS = ("/mcp/health/index", "/index.php/mcp/health/index")

# The "service" field the MiniOrange Magento MCP extension reports on its health endpoint.
# Confirmed live 2026-08-14: was "mcp" earlier in testing, now reports "magento-mcp".
PLUGIN_SERVICE = "magento-mcp"


async def probe_site(origin: str) -> dict:
    """Probe a Magento site's health endpoint.

    Same return contract as wp_client.probe_site(): {"status": ..., "data": <health json or None>}
    where status is one of: ready | plugin_missing | not_magento | unreachable | blocked
    """
    last_status = "plugin_missing"

    for path in HEALTH_PATHS:
        url = origin.rstrip("/") + path
        try:
            r = await _request("GET", url, retry=True)
        except SsrfError:
            return {"status": "blocked", "data": None}
        except ResponseTooLarge:
            log.warning("magento_preflight_response_too_large", origin=origin)
            return {"status": "unreachable", "data": None}
        except httpx.HTTPError as exc:
            log.info("magento_preflight_unreachable", origin=origin, path=path, error=str(exc))
            last_status = "unreachable"
            continue

        if r.status_code == 404:
            last_status = "plugin_missing"  # Magento's no-route response when absent
            continue
        if r.status_code != 200:
            last_status = "unreachable"
            continue

        try:
            data = r.json()
        except ValueError:
            last_status = "not_magento"
            continue

        if not isinstance(data, dict) or data.get("service") != PLUGIN_SERVICE:
            last_status = "not_magento"
            continue

        # Host-pin every advertised endpoint to the entered origin.
        oauth = data.get("oauth") or {}
        endpoints = (
            oauth.get("authorization_endpoint"),
            oauth.get("token_endpoint"),
            oauth.get("registration_endpoint"),
            data.get("mcp_endpoint"),
        )
        for ep in endpoints:
            if ep and not same_origin_host(ep, origin):
                log.warning("magento_preflight_endpoint_host_mismatch", origin=origin, endpoint=ep)
                return {"status": "blocked", "data": None}

        return {"status": "ready", "data": data}

    return {"status": last_status, "data": None}
