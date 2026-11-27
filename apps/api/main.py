"""Minimal FastAPI application stub for Phase 1 (/v1/health only)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from apps.api.config import ApiSettings


class HealthResponse(BaseModel):
    """Sanitized health status response without secrets or PII."""

    status: str
    service: str
    phase: str
    read_only_mode: bool
    ai_enabled: bool
    persist_raw_by_default: bool
    timestamp_utc: datetime


def create_app(settings: ApiSettings | None = None) -> FastAPI:
    """Create the hardened FastAPI application instance."""
    cfg = settings or ApiSettings()
    application = FastAPI(
        title="Orion Email Shield API",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_allow_origins,
        allow_credentials=False,
        allow_methods=["GET"],
        allow_headers=["Accept", "Content-Type"],
    )

    @application.middleware("http")
    async def add_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @application.exception_handler(Exception)
    async def generic_exception_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        del request, exc
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"},
        )

    @application.get("/v1/health", response_model=HealthResponse, tags=["health"])
    async def get_health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service="orion-email-shield-api",
            phase="phase-1-offline",
            read_only_mode=cfg.read_only_mode,
            ai_enabled=cfg.ai_enabled,
            persist_raw_by_default=cfg.persist_raw_by_default,
            timestamp_utc=datetime.now(UTC),
        )

    return application


app = create_app()
