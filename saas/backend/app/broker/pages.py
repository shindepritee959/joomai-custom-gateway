"""Server-rendered browser pages (WAYF / consent / errors) via Jinja2.

Templates live in ./templates and static assets (shared design-system CSS + logo) in ./static,
mounted at /static by broker_main. Jinja2 autoescapes by default, so dynamic values (the session
token, error messages) are safe in HTML. Only same-origin, transient OAuth-flow pages live here —
not a dashboard (see BROKER_PLAN.md §13a-adjacent discussion).
"""

from pathlib import Path

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.broker.config import get_broker_settings

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))


def render_wayf(request: Request, session_id: str) -> HTMLResponse:
    settings = get_broker_settings()
    return templates.TemplateResponse(
        request,
        "wayf.html",
        {
            "session_id": session_id,
            "install_url": settings.plugin_install_url,
            "product_name": settings.broker_product_name,
        },
    )


def render_error(request: Request, message: str, status_code: int = 400) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "error.html",
        {"message": message, "product_name": get_broker_settings().broker_product_name},
        status_code=status_code,
    )
