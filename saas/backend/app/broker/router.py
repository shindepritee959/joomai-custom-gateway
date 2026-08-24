"""Assembles the broker's routes.

The broker owns its domain root (no /api prefix) so it can serve /.well-known/* discovery.
"""

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse

from app.broker import mcp_proxy, preflight
from app.broker.oauth_as import authorize, callback, discovery, register, token
from app.broker.ratelimit import rate_limit

broker_router = APIRouter()


@broker_router.get("/healthz", tags=["health"])
async def healthz():
    return {"status": "ok", "service": "miniorange-mcp-gateway"}


# OpenAI app/connector domain-ownership verification. The token is issued per submission,
# so it's specific to whichever domain OpenAI is verifying for this app.
@broker_router.get("/.well-known/openai-apps-challenge", tags=["health"])
async def openai_apps_challenge():
    return PlainTextResponse("_HCU54xxpQsjffu6a-Do8rtJJdNesPcPotLYqeK9yM4")


# OAuth Authorization Server (to marketplace clients). Discovery + callback are not rate-limited
# (discovery is polled; callback is bounded by the short-lived wpstate it consumes). The /mcp
# proxy rate-limits itself per (IP, token) inside its handler.
broker_router.include_router(discovery.router, tags=["oauth"])
broker_router.include_router(register.router, tags=["oauth"], dependencies=[Depends(rate_limit("register"))])
broker_router.include_router(authorize.router, tags=["oauth"], dependencies=[Depends(rate_limit("authorize"))])
broker_router.include_router(callback.router, tags=["oauth"])
broker_router.include_router(token.router, tags=["oauth"], dependencies=[Depends(rate_limit("token"))])

# Site preflight + WAYF support
broker_router.include_router(preflight.router, tags=["preflight"], dependencies=[Depends(rate_limit("preflight"))])

# MCP proxy
broker_router.include_router(mcp_proxy.router, tags=["mcp"])
