"""Redis-backed ephemeral state for the broker.

All short-lived broker state is namespaced under `broker:<ns>:<id>` with a TTL. Used for
OAuth authorize codes, PKCE verifiers, the OAuth session that carries the marketplace
client's params across the WAYF/login detour, broker access/refresh tokens, and the
preflight health-probe cache.

Conventions for namespaces (filled in by later milestones):
  session   — OAuth session (client_id, redirect_uri, code_challenge, state, site_url, ...)
  authcode  — broker-issued authorization code -> session/connection ref
  access    — broker access token -> {conn_id, ...}
  refresh   — broker refresh token -> {conn_id, ...}
  preflight — normalized site_url -> probe result
"""

import json

from app.core.redis_client import get_redis


def _key(ns: str, ident: str) -> str:
    return f"broker:{ns}:{ident}"


async def put(ns: str, ident: str, value: dict, ttl: int) -> None:
    await get_redis().set(_key(ns, ident), json.dumps(value), ex=ttl)


async def get(ns: str, ident: str) -> dict | None:
    raw = await get_redis().get(_key(ns, ident))
    return json.loads(raw) if raw else None


async def pop(ns: str, ident: str) -> dict | None:
    """Atomically read-and-delete (one-time use, e.g. authorization codes)."""
    redis = get_redis()
    key = _key(ns, ident)
    raw = await redis.getdel(key)
    return json.loads(raw) if raw else None


async def delete(ns: str, ident: str) -> None:
    await get_redis().delete(_key(ns, ident))
