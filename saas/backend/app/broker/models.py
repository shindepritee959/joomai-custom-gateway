"""Broker persistence models.

Share the core declarative `Base` so they live in the same Postgres and are created by the
broker's idempotent `create_all` at startup. Intentionally NO foreign keys to core tables —
the broker is decoupled from the control-plane schema.

Short-lived state (authorize codes, PKCE verifiers, OAuth sessions, broker tokens, preflight
cache) lives in Redis (see store.py), not here.
"""

import uuid
from datetime import datetime

from enum import Enum

from sqlalchemy import DateTime, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


class ConnectionStatus(str, Enum):
    """Lifecycle states for a broker connection."""

    ACTIVE = "active"
    REAUTH_REQUIRED = "reauth_required"  # WP refresh token dead -> user must re-run OAuth


class BrokerClient(Base):
    """A marketplace client (Claude/ChatGPT) registered via RFC 7591 DCR at the broker."""

    __tablename__ = "broker_clients"

    client_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), default="MCP Client")
    redirect_uris: Mapped[list] = mapped_column(JSONB, default=list)
    token_endpoint_auth_method: Mapped[str] = mapped_column(String(32), default="none")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class BrokerSiteRegistration(Base):
    """The broker's own DCR registration AT a WP site (cached, one per site).

    `site_url` is the normalized origin (scheme://host[:port]). Stores the OAuth + MCP
    endpoints resolved from the site's health/discovery so we don't re-discover per connect.
    """

    __tablename__ = "broker_site_registrations"

    site_url: Mapped[str] = mapped_column(String(512), primary_key=True)
    wp_client_id: Mapped[str] = mapped_column(String(255))
    authorization_endpoint: Mapped[str] = mapped_column(String(512))
    token_endpoint: Mapped[str] = mapped_column(String(512))
    registration_endpoint: Mapped[str | None] = mapped_column(String(512), nullable=True)
    mcp_endpoint: Mapped[str] = mapped_column(String(512))
    plugin_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    registered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class BrokerConnection(Base):
    """The join: a marketplace client connected to a WP site as a specific WP user.

    Holds the encrypted WP tokens (data plane). `agent_ids` is a list from Phase 1 onward —
    empty in Phase 1 (capability mode), populated in Phase 2 (multi-agent union). Built as a
    list now so Phase 2 is populate-only, no migration.
    """

    __tablename__ = "broker_connections"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    client_id: Mapped[str] = mapped_column(String(128), index=True)
    site_url: Mapped[str] = mapped_column(String(512), index=True)  # normalized origin
    wp_user_label: Mapped[str | None] = mapped_column(String(255), nullable=True)
    agent_ids: Mapped[list] = mapped_column(JSONB, default=list)
    wp_access_token_enc: Mapped[str] = mapped_column(Text)
    wp_refresh_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    wp_token_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default=ConnectionStatus.ACTIVE.value)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
