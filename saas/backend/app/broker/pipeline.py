"""Integration seam for an EXTERNAL decision/policy engine.

The broker is a pure proxy and hosts **no** engine. Governance lives elsewhere by design —
plugin guardrails + the SaaS brain (a separate deployable). The policy engine, decision engine,
etc. are their own services; they do NOT live inside the broker.

This module is only the broker's *side* of an integration: a thin `McpHook` that, when wired,
calls out to a separate engine (e.g. a Policy Decision Point over HTTP, or the brain) and acts
on its verdict. With no hook registered — the default — traffic passes straight through and the
broker stays a plain proxy.

A hook (a thin adapter to an external engine) can, per MCP request:
  - observe it (ship to an external audit/observability service),
  - rewrite the request body (e.g. apply a redaction the engine returned), and/or
  - deny it (return a JSON-RPC error instead of forwarding to WP),
and can transform the response body on the way back.

To integrate an external engine later:
  1. Write a thin adapter `class MyEngineClient(McpHook)` whose `on_request` calls the separate
     engine service (httpx) and maps its verdict to a `Decision` — the decision LOGIC stays in
     that service, not here.
  2. Register it at startup (see broker_main.py) via `register_hook(MyEngineClient())`.

Keeping the adapter thin and the engine external is deliberate: the broker remains transport-only
and independently deployable.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class McpRequestContext:
    """Everything a hook needs about one MCP request, plus mutable forwarding state."""

    conn: Any                      # BrokerConnection (typed loosely to avoid import coupling)
    site_url: str
    mcp_endpoint: str
    raw_body: bytes                # forwarded as-is unless a hook rewrites it
    method: str | None = None      # parsed JSON-RPC method, e.g. "tools/call"
    rpc_id: Any = None
    params: dict = field(default_factory=dict)
    state: dict = field(default_factory=dict)  # scratch space shared across hooks

    @classmethod
    def from_body(cls, conn: Any, site_url: str, mcp_endpoint: str, raw_body: bytes) -> "McpRequestContext":
        method, rpc_id, params = None, None, {}
        try:
            payload = json.loads(raw_body)
            if isinstance(payload, dict):
                method = payload.get("method")
                rpc_id = payload.get("id")
                params = payload.get("params") or {}
        except (ValueError, TypeError):
            pass  # batch / non-JSON / notification — hooks generally skip these
        return cls(conn=conn, site_url=site_url, mcp_endpoint=mcp_endpoint,
                   raw_body=raw_body, method=method, rpc_id=rpc_id, params=params)

    def rewrite_body(self, new_body: bytes) -> None:
        self.raw_body = new_body


@dataclass
class Decision:
    """Result of the request pipeline."""

    allow: bool = True
    error_code: int = -32001          # MCP server-reserved range
    error_message: str = "Denied by broker policy."

    @classmethod
    def allowed(cls) -> "Decision":
        return cls(allow=True)

    @classmethod
    def denied(cls, message: str, code: int = -32001) -> "Decision":
        return cls(allow=False, error_code=code, error_message=message)


class McpHook:
    """Base hook. Subclass and override only what you need; defaults are pass-through."""

    async def on_request(self, ctx: McpRequestContext) -> Decision:  # noqa: D401
        return Decision.allowed()

    async def on_response(self, ctx: McpRequestContext, status: int, body: bytes) -> bytes:
        return body


_HOOKS: list[McpHook] = []


def register_hook(hook: McpHook) -> None:
    _HOOKS.append(hook)


def clear_hooks() -> None:
    _HOOKS.clear()


def get_hooks() -> list[McpHook]:
    return list(_HOOKS)


async def run_request_pipeline(ctx: McpRequestContext) -> Decision:
    """Run all hooks' on_request in order. First deny short-circuits."""
    for hook in _HOOKS:
        decision = await hook.on_request(ctx)
        if not decision.allow:
            return decision
    return Decision.allowed()


async def run_response_pipeline(ctx: McpRequestContext, status: int, body: bytes) -> bytes:
    """Run all hooks' on_response in order, threading the (possibly transformed) body."""
    for hook in _HOOKS:
        body = await hook.on_response(ctx, status, body)
    return body
