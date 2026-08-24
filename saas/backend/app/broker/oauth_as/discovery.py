"""OAuth discovery metadata: RFC 8414 (authorization server) + RFC 9728 (protected resource).

Also serves the OpenAI app domain-verification challenge at /.well-known/openai-apps-challenge.
"""

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

from app.broker.config import get_broker_settings

router = APIRouter()


@router.get("/.well-known/oauth-authorization-server")
async def authorization_server_metadata():
    base = get_broker_settings().broker_base_url.rstrip("/")
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "registration_endpoint": f"{base}/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["basic"],
        "authorization_response_iss_parameter_supported": True,
    }


@router.get("/.well-known/oauth-protected-resource")
async def protected_resource_metadata():
    base = get_broker_settings().broker_base_url.rstrip("/")
    return {
        "resource": f"{base}/mcp",
        "authorization_servers": [base],
    }


@router.get("/.well-known/openai-apps-challenge")
async def openai_apps_challenge():
    """Serve the OpenAI app domain-verification token verbatim (plain text).

    Returns 404 when no token is configured, so the endpoint only exists once set.
    """
    token = get_broker_settings().openai_apps_challenge.strip()
    if not token:
        raise HTTPException(status_code=404)
    return PlainTextResponse(token)
