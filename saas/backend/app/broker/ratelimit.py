"""Redis-backed fixed-window rate limiting.

Per-IP limits on the unauthenticated, outbound-triggering endpoints (preflight, register,
authorize, token) — classic abuse vectors — and a per-(IP, token) limit on /mcp. Fixed window
(INCR + EXPIRE) is cheap and good enough here; swap for a sliding window if needed later.
"""

from fastapi import HTTPException, Request

from app.broker.config import get_broker_settings
from app.broker.util import hash_token
from app.core.redis_client import get_redis

# Leading chars of the token HASH used to fingerprint a caller in the /mcp rate-limit key
# (the raw token is never placed in a key).
_TOKEN_FINGERPRINT_LEN = 16


def get_client_ip(request: Request) -> str:
    """Best-effort client IP for rate limiting.

    Honors the first X-Forwarded-For hop ONLY when `trust_forwarded_for` is enabled (broker
    behind a trusted proxy/LB); otherwise uses the socket peer, since X-Forwarded-For is
    client-spoofable and would otherwise allow trivial rate-limit bypass.
    """
    if get_broker_settings().trust_forwarded_for:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


async def _hit(scope: str, ident: str, limit: int, window: int = 60) -> None:
    redis = get_redis()
    key = f"broker:rl:{scope}:{ident}"
    count = await redis.incr(key)
    if count == 1:
        await redis.expire(key, window)
    if count > limit:
        raise HTTPException(
            status_code=429, detail="rate_limited", headers={"Retry-After": str(window)}
        )


def rate_limit(scope: str):
    """FastAPI dependency: per-IP fixed-window limit, configured by `rl_<scope>_per_min`."""

    async def dep(request: Request) -> None:
        limit = getattr(get_broker_settings(), f"rl_{scope}_per_min")
        await _hit(scope, get_client_ip(request), limit)

    return dep


async def mcp_rate_limit(request: Request, token: str) -> None:
    """Per-(IP, token) limit for the MCP proxy (called from the handler once the token is known)."""
    limit = get_broker_settings().rl_mcp_per_min
    ident = f"{get_client_ip(request)}:{hash_token(token)[:_TOKEN_FINGERPRINT_LEN]}"
    await _hit("mcp", ident, limit)
