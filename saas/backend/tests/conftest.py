"""Shared test fixtures.

Forces deterministic broker settings (default-deny SSRF, a fresh encryption key) and clears the
relevant lru_caches so each test sees the intended config regardless of the ambient environment.
"""

import pytest
from cryptography.fernet import Fernet

from app.broker import crypto
from app.broker.config import get_broker_settings


@pytest.fixture(autouse=True)
def _broker_env(monkeypatch):
    monkeypatch.setenv("SSRF_ALLOW_HTTP", "false")
    monkeypatch.setenv("SSRF_ALLOW_PRIVATE", "false")
    monkeypatch.setenv("BROKER_TOKEN_ENCRYPTION_KEY", Fernet.generate_key().decode())
    get_broker_settings.cache_clear()
    crypto._fernet.cache_clear()
    yield
    get_broker_settings.cache_clear()
    crypto._fernet.cache_clear()
