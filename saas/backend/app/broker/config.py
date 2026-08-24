"""Broker-specific settings.

Shared infrastructure (Postgres, Redis) is read from the core `app.core.config.Settings`;
this holds only the broker's own knobs. Reads the same `.env`.
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class BrokerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Public identity — the static URL published to marketplaces; becomes the OAuth `issuer`.
    broker_base_url: str = "http://localhost:8010"

    # Branding + the link shown on the "plugin not found" page.
    broker_product_name: str = "miniOrange MCP Gateway"
    plugin_install_url: str = "https://plugins.miniorange.com/configure-ai-assistant-for-joomla"

    # OpenAI app domain-verification token, served verbatim at
    # /.well-known/openai-apps-challenge. Empty = endpoint returns 404 (not configured).
    openai_apps_challenge: str = ""

    # Token-at-rest. Fernet key (urlsafe base64, 32 bytes). Required before any WP token is
    # stored; validated lazily in crypto.py so the app can boot without it during early dev.
    # Generate: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    broker_token_encryption_key: str = ""

    # Token TTLs (seconds) — tokens the broker issues to the marketplace client.
    broker_access_token_ttl: int = 3600
    broker_refresh_token_ttl: int = 30 * 24 * 3600

    # Proactively refresh the WP access token when it is within this many seconds of expiry
    # (before forwarding), instead of waiting for a 401.
    wp_refresh_skew_seconds: int = 60

    # Ephemeral state TTLs (seconds).
    broker_authcode_ttl: int = 300          # broker-issued authorization codes
    broker_oauth_session_ttl: int = 900     # WAYF/login session carrying the client's params
    preflight_cache_ttl: int = 120          # cached health-probe result per site
    tools_cache_ttl: int = 60               # cached tools/list result per connection

    # Outbound HTTP / SSRF.
    broker_http_timeout: float = 15.0  # self-hosted WordPress can be slow; keep generous headroom
    broker_max_redirects: int = 3
    broker_max_response_bytes: int = 1_048_576  # 1 MB cap on responses from WP sites
    ssrf_allow_http: bool = False           # allow http:// targets (dev only)
    ssrf_allow_private: bool = False        # allow private/loopback IPs + skip IP-pinning (dev only)

    # Trust X-Forwarded-For for the client IP (rate limiting). Enable ONLY when the broker runs
    # behind a trusted proxy/LB that sets it; otherwise the header is client-spoofable.
    trust_forwarded_for: bool = False

    # CORS: comma-separated allowlist of browser origins. Empty = no cross-origin browser access
    # (the OAuth/token/MCP endpoints are called server-side; the WAYF page posts same-origin).
    cors_allowed_origins: str = ""

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]

    # Rate limits (requests per minute). Unauthenticated + outbound-triggering endpoints are
    # stricter; /mcp is per (IP, token).
    rl_preflight_per_min: int = 20
    rl_register_per_min: int = 10
    rl_authorize_per_min: int = 30
    rl_token_per_min: int = 60
    rl_mcp_per_min: int = 240


@lru_cache
def get_broker_settings() -> BrokerSettings:
    return BrokerSettings()
