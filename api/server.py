"""FastAPI application factory with secure static mounting and lifecycle init."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from api.routes import advanced_routes, auth_routes, events_routes, incidents_routes, intel_rules_routes, reports_routes
from soc import auth as soc_auth
from soc import database, incidents
from soc.config import settings


@asynccontextmanager
async def lifespan(app: FastAPI):
    database.init_db()
    soc_auth.ensure_default_users()
    incidents.sync_detection_rules()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="Mini-SOC Threat Detection Platform",
        version="2.0.0",
        description="Modern Security Operations Center (SOC) & SIEM Platform",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        return response

    app.include_router(auth_routes.router)
    app.include_router(events_routes.router)
    app.include_router(incidents_routes.router)
    app.include_router(intel_rules_routes.router)
    app.include_router(advanced_routes.router)
    app.include_router(reports_routes.router)

    web_dir = settings.base_dir / "web"
    if web_dir.is_dir():
        app.mount("/web", StaticFiles(directory=str(web_dir)), name="web")

    @app.get("/api/health")
    def health():
        return {"status": "ok", "integrations": settings.integration_status()}

    @app.get("/", include_in_schema=False)
    def root():
        index_file = web_dir / "index.html"
        if index_file.is_file():
            return FileResponse(str(index_file))
        return JSONResponse({"message": "Mini-SOC API is running. UI not found in /web."})

    return app


app = create_app()
