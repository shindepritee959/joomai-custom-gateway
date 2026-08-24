from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Shared infrastructure settings used by the broker (Postgres + Redis).

    Broker-specific knobs live in app.broker.config.BrokerSettings.
    """

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: Literal["development", "production", "test"] = "development"

    # Postgres (SQLAlchemy async URL, e.g. postgresql+asyncpg://...)
    database_url: str

    # Redis
    redis_url: str


@lru_cache
def get_settings() -> Settings:
    return Settings()
