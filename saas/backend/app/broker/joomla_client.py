"""Joomla-specific site probe: health-check for the MiniOrange Joomla MCP extension.

Kept separate from magento_client.py and wp_client.py so those paths stay untouched. This
module only adds a Joomla-flavored probe_site() — register_client(), exchange_code(),
refresh_token(), and forward_mcp() are already platform-agnostic OAuth 2.1 / MCP wire calls
and continue to be imported from wp_client.py unchanged.

Confirmed against the MiniOrange Joomla MCP package (HealthDocument::SERVICE = "moai"):
    GET {origin}/index.php/moai/health
    {
      "service": "moai",
      "version": "1.0.0",
      "mcp_endpoint": "{origin}/index.php/moai/mcp",
      "oauth": {
        "issuer": "{origin}",
        "authorization_endpoint": "{origin}/index.php/oauth/authorize",
        "token_endpoint": "{origin}/index.php/oauth/token",
        "registration_endpoint": "{origin}/index.php/oauth/register"
      }
    }

Same shape the Magento/WordPress health docs use (service/version/mcp_endpoint/oauth{...}),
so preflight.py can treat a "ready" result identically once endpoints are resolved — only
the health path and the "service" discriminator differ.
"""

import httpx
import structlog

from app.broker.ssrf import SsrfError, same_origin_host
from app.broker.wp_client import ResponseTooLarge, _request

log = structlog.get_logger(__name__)

# Joomla serves pretty/SEF URLs when rewriting is enabled (the plain "/moai/..." form);
# otherwise the front controller script must stay in the path. The extension also accepts
# a v1-prefixed alias. Pretty URL first so preflight works regardless of SEF setting.
HEALTH_PATHS = (
    "/moai/health",
    "/index.php/moai/health",
    "/v1/moai/health",
    "/index.php/v1/moai/health",
)

# The "service" field the MiniOrange Joomla MCP extension reports on its health endpoint.
PLUGIN_SERVICE = "moai"


async def probe_site(origin: str) -> dict:
    """Probe a Joomla site's health endpoint.

    Same return contract as magento_client.probe_site(): {"status": ..., "data": <health json or None>}
    where status is one of: ready | plugin_missing | not_joomla | unreachable | blocked
    """
    last_status = "plugin_missing"

    for path in HEALTH_PATHS:
        url = origin.rstrip("/") + path
        try:
            r = await _request("GET", url, retry=True)
        except SsrfError:
            return {"status": "blocked", "data": None}
        except ResponseTooLarge:
            log.warning("joomla_preflight_response_too_large", origin=origin)
            return {"status": "unreachable", "data": None}
        except httpx.HTTPError as exc:
            log.info("joomla_preflight_unreachable", origin=origin, path=path, error=str(exc))
            last_status = "unreachable"
            continue

        if r.status_code == 404:
            last_status = "plugin_missing"
            continue
        if r.status_code != 200:
            last_status = "unreachable"
            continue

        try:
            data = r.json()
        except ValueError:
            last_status = "not_joomla"
            continue

        if not isinstance(data, dict) or data.get("service") != PLUGIN_SERVICE:
            last_status = "not_joomla"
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
                log.warning("joomla_preflight_endpoint_host_mismatch", origin=origin, endpoint=ep)
                return {"status": "blocked", "data": None}

        return {"status": "ready", "data": data}

    return {"status": last_status, "data": None}
