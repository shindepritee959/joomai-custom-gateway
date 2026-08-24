"""B3 — POST /preflight: SSRF-validate a site URL, probe its health endpoint, branch.

Server-side (not browser) because the broker must reach the site for OAuth/proxy anyway, and
this is the choke point where SSRF validation runs. Results are cached briefly per site so the
're-check' button and the subsequent authorize step don't re-probe.
"""

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict

from app.broker import store
from app.broker.config import get_broker_settings
from app.broker.joomla_client import probe_site as joomla_probe_site
from app.broker.ssrf import SsrfError, validate_target

router = APIRouter()


class PreflightRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")  # reject unexpected fields

    site_url: str


@router.post("/preflight")
async def preflight(body: PreflightRequest):
    # Normalize + SSRF-validate first. Generic 'blocked' so we don't leak which rule tripped.
    try:
        origin = validate_target(body.site_url)
    except SsrfError:
        return {"status": "blocked"}

    cached = await store.get("preflight", origin)
    if cached:
        return cached

    probe = await joomla_probe_site(origin)
    result: dict = {"status": probe["status"], "site_url": origin}

    if probe["status"] == "ready":
        data = probe["data"] or {}
        oauth = data.get("oauth") or {}
        result.update(
            platform="joomla",
            version=data.get("version"),
            authorization_endpoint=oauth.get("authorization_endpoint"),
            token_endpoint=oauth.get("token_endpoint"),
            registration_endpoint=oauth.get("registration_endpoint"),
            mcp_endpoint=data.get("mcp_endpoint"),
        )

    await store.put("preflight", origin, result, get_broker_settings().preflight_cache_ttl)
    return result
