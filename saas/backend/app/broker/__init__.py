"""miniOrange MCP Gateway.

A standalone deployable (own ASGI app: `broker_main.py`) that bridges marketplace AI
clients (Claude, ChatGPT) to customer WordPress sites over MCP. It is a pure connectivity
proxy — it does not enforce or author governance policy (that lives in the WP plugin
guardrails and the SaaS brain). See BROKER_PLAN.md.

This release = Phase 1 only (user-based OAuth via the broker, capability-scoped, no agents).
"""
