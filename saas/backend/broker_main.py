"""miniOrange MCP Gateway — ASGI entrypoint.

Separate deployable from the control-plane API (`main.py`): own process, port, and (in prod)
subdomain, sharing the same image and datastores. Mounts the broker router at root so it owns
`/.well-known/*` for OAuth discovery.

Run: uvicorn broker_main:app --host 0.0.0.0 --port 8010
"""

from contextlib import asynccontextmanager
from pathlib import Path

import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

import app.broker.models  # noqa: F401 — register broker tables on the shared Base
from app.broker.config import get_broker_settings
from app.broker.router import broker_router
from app.core.redis_client import close_redis, get_redis
from app.db.database import Base, engine

log = structlog.get_logger(__name__)


async def _run_migrations(conn) -> None:
    """Create broker tables. Idempotent — skips existing tables. No Alembic (matches main.py)."""
    log.info("broker_migrations_start")
    await conn.run_sync(Base.metadata.create_all)
    log.info("broker_migrations_done")


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("broker_starting")
    async with engine.begin() as conn:
        await _run_migrations(conn)
    get_redis()
    # Pure proxy — no engines wired. To integrate a SEPARATE decision/policy engine later,
    # register a thin adapter hook here, e.g.:
    #   from app.broker.pipeline import register_hook
    #   register_hook(MyExternalEngineClient())   # adapter calls the external engine service
    log.info("broker_ready")
    yield
    await close_redis()
    await engine.dispose()
    log.info("broker_stopped")


app = FastAPI(
    title="miniOrange MCP Gateway",
    description="Connectivity proxy: marketplace AI clients -> WordPress MCP. Phase 1.",
    version="0.1.0",
    lifespan=lifespan,
    # This is a machine-to-machine OAuth/MCP proxy, not a public API. Disable the
    # auto-generated interactive docs and schema (/docs, /redoc, /openapi.json) so the
    # full route/schema surface is not exposed.
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

_cors_origins = get_broker_settings().cors_origins
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,  # strict allowlist; never "*"
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

_STATIC_DIR = Path(__file__).resolve().parent / "app" / "broker" / "static"
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

app.include_router(broker_router)
