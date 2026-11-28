"""Hardened FastAPI visibility, incident triage, allowlist, and PoC reporting API (T40-T41)."""

from __future__ import annotations

import csv
import hmac
import io
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session, sessionmaker

from apps.api.auth import (
    SESSION_COOKIE_NAME,
    LoginRateLimiter,
    SessionManager,
    SessionPayload,
    UserRole,
    parse_auth_users,
    role_satisfies,
    verify_password_scrypt,
)
from apps.api.config import ApiSettings
from apps.api.schemas import (
    AiMetricsSummary,
    AllowlistItemResponse,
    AuditEventItemResponse,
    CreateAllowlistRequest,
    CreateReviewRequest,
    HealthEventItemResponse,
    IncidentDetailResponse,
    IncidentListItem,
    IncidentListResponse,
    LoginRequest,
    MailboxStatusItem,
    OverviewResponse,
    PocReportResponse,
    ReviewItemResponse,
    RevokeAllowlistRequest,
    SessionInfoResponse,
    sanitize_csv_cell,
)
from apps.worker.daily_summary import render_daily_summary_markdown
from packages.analyzers.ai import AiTriageService
from packages.storage import StorageRepository, create_db_engine, create_session_factory
from packages.storage.models import IncidentRecord

_DECISION_TO_STATUS: dict[str, str] = {
    "true_positive": "confirmed_tp",
    "false_positive": "closed_fp",
    "benign_expected": "closed_benign",
    "escalated": "escalated",
}


class HealthResponse(BaseModel):
    """Sanitized health status response without secrets or PII."""

    status: str
    service: str
    phase: str
    read_only_mode: bool
    ai_enabled: bool
    persist_raw_by_default: bool
    timestamp_utc: datetime


def _compute_fp_rate(review_decisions: dict[str, int]) -> float | None:
    tp = review_decisions.get("true_positive", 0)
    fp = review_decisions.get("false_positive", 0) + review_decisions.get("benign_expected", 0)
    denom = tp + fp
    if denom == 0:
        return None
    return round(fp / denom, 4)


def create_app(
    settings: ApiSettings | None = None,
    *,
    session_factory: sessionmaker[Session] | None = None,
    ai_service: AiTriageService | None = None,
) -> FastAPI:
    """Create the hardened FastAPI application instance."""
    cfg = settings or ApiSettings()
    active_ai_service = ai_service or (
        AiTriageService(cfg.to_ai_config()) if cfg.ai_enabled else None
    )
    users_by_name = parse_auth_users(cfg.auth_users_json)
    session_mgr = SessionManager(cfg.session_secret, ttl_seconds=cfg.session_ttl_seconds)
    rate_limiter = LoginRateLimiter(
        max_attempts=cfg.login_rate_limit_max,
        window_seconds=cfg.login_rate_limit_window_seconds,
    )
    monitored_folders = tuple(
        item.strip() for item in cfg.monitored_folders.split(",") if item.strip()
    ) or ("Inbox",)

    owned_engine = None
    active_session_factory = session_factory
    if active_session_factory is None and cfg.database_url:
        owned_engine = create_db_engine(cfg.database_url)
        active_session_factory = create_session_factory(owned_engine)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owned_engine is not None:
                owned_engine.dispose()

    application = FastAPI(
        title="Orion Email Shield API",
        version="0.2.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_allow_origins,
        allow_credentials=bool(cfg.cors_allow_origins),
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Accept", "Content-Type", "X-CSRF-Token"],
    )

    @application.middleware("http")
    async def add_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        if request.url.path.startswith("/v1/"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
            )
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
                "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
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

    def _get_factory() -> sessionmaker[Session]:
        if active_session_factory is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database session factory is not configured.",
            )
        return active_session_factory

    def _authorize(request: Request, required: UserRole = "viewer") -> SessionPayload:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        payload = session_mgr.verify_token(token, expected_tenant_id=cfg.tenant_id)
        if payload is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required.",
            )
        if not role_satisfies(payload.role, required):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions.",
            )
        return payload

    def _require_csrf(request: Request, session_user: SessionPayload) -> None:
        csrf_header = request.headers.get("X-CSRF-Token")
        if not csrf_header or not hmac.compare_digest(csrf_header.strip(), session_user.csrf):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing CSRF token.",
            )

    @application.get("/v1/health", response_model=HealthResponse, tags=["health"])
    async def get_health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service="orion-email-shield-api",
            phase="phase-2-poc-visibility",
            read_only_mode=cfg.read_only_mode,
            ai_enabled=cfg.ai_enabled,
            persist_raw_by_default=cfg.persist_raw_by_default,
            timestamp_utc=datetime.now(UTC),
        )

    @application.post("/v1/auth/login", response_model=SessionInfoResponse, tags=["auth"])
    async def login(
        body: LoginRequest,
        request: Request,
        response: Response,
    ) -> SessionInfoResponse:
        client_ip = request.client.host if request.client else "unknown"
        norm_user = body.username.strip().lower()
        rate_key = f"{client_ip}:{norm_user}"
        if not rate_limiter.allow_and_record(rate_key):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Try again later.",
            )

        if not users_by_name or not session_mgr.is_configured:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Dashboard authentication is not configured.",
            )

        account = users_by_name.get(norm_user)
        if account is None or not verify_password_scrypt(body.password, account.password_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )

        rate_limiter.reset(rate_key)
        token, payload = session_mgr.issue_token(
            username=account.username,
            role=account.role,
            tenant_id=cfg.tenant_id,
        )
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=cfg.session_ttl_seconds,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="strict",
            path="/",
        )
        if active_session_factory is not None:
            with active_session_factory() as db_session:
                repo = StorageRepository(db_session, cfg.tenant_id)
                repo.record_audit_event(
                    actor=account.username,
                    action="auth_login_succeeded",
                    object_type="session",
                    object_id=account.username,
                    reason="Operator authenticated to visibility console.",
                    outcome="ok",
                    correlation_id=str(uuid.uuid4()),
                    metadata={"role": account.role},
                )
                db_session.commit()

        return SessionInfoResponse(
            username=payload.sub,
            role=payload.role,
            tenant_id=payload.tenant_id,
            csrf_token=payload.csrf,
            read_only_mode=cfg.read_only_mode,
            ai_enabled=cfg.ai_enabled,
            ai_deployment_mode=cfg.ai_deployment_mode if cfg.ai_enabled else None,
            ai_model=cfg.ai_model if cfg.ai_enabled else None,
        )

    @application.post("/v1/auth/logout", tags=["auth"])
    async def logout(request: Request, response: Response) -> dict[str, str]:
        session_user = _authorize(request, "viewer")
        _require_csrf(request, session_user)
        response.delete_cookie(
            key=SESSION_COOKIE_NAME,
            path="/",
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="strict",
        )
        return {"status": "logged_out"}

    @application.get("/v1/auth/me", response_model=SessionInfoResponse, tags=["auth"])
    async def get_me(request: Request) -> SessionInfoResponse:
        session_user = _authorize(request, "viewer")
        return SessionInfoResponse(
            username=session_user.sub,
            role=session_user.role,
            tenant_id=session_user.tenant_id,
            csrf_token=session_user.csrf,
            read_only_mode=cfg.read_only_mode,
            ai_enabled=cfg.ai_enabled,
            ai_deployment_mode=cfg.ai_deployment_mode if cfg.ai_enabled else None,
            ai_model=cfg.ai_model if cfg.ai_enabled else None,
        )

    @application.get("/v1/overview", response_model=OverviewResponse, tags=["visibility"])
    async def get_overview(
        request: Request,
        hours: int = Query(default=24, ge=1, le=720),
    ) -> OverviewResponse:
        session_user = _authorize(request, "viewer")
        show_address = role_satisfies(session_user.role, "analyst")
        factory = _get_factory()
        now = datetime.now(UTC)
        since = now - timedelta(hours=hours)
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            metrics = repo.get_daily_summary_metrics(since_utc=since, until_utc=now)
            mailboxes = [
                MailboxStatusItem(
                    **{
                        **item,
                        "mailbox_address": item.get("mailbox_address") if show_address else None,
                    }
                )
                for item in repo.list_mailboxes_overview()
            ]
            review_decisions = repo.get_review_decision_counts(since_utc=since)
            ai_metrics_raw = repo.get_ai_metrics_summary(since_utc=since, until_utc=now)
            db_session.commit()

        return OverviewResponse(
            tenant_id=cfg.tenant_id,
            window_hours=hours,
            window_start_utc=metrics.window_start_utc,
            window_end_utc=metrics.window_end_utc,
            read_only_mode=cfg.read_only_mode,
            ai_enabled=cfg.ai_enabled,
            monitored_folders=list(monitored_folders),
            messages_observed=metrics.messages_observed,
            messages_analyzed=metrics.messages_analyzed,
            messages_partial=metrics.messages_partial,
            messages_failed=metrics.messages_failed,
            messages_dead_lettered=metrics.messages_dead_lettered,
            coverage_ratio=metrics.coverage_ratio,
            incidents_by_severity=metrics.incidents_by_severity,
            incidents_by_label=metrics.incidents_by_label,
            top_matched_rules=metrics.top_matched_rules,
            pending_outbox_count=metrics.pending_outbox_count,
            dlq_outbox_count=metrics.dlq_outbox_count,
            review_decisions=review_decisions,
            false_positive_rate=_compute_fp_rate(review_decisions),
            mailboxes=mailboxes,
            recent_health_events=metrics.recent_health_events,
            ai_metrics=AiMetricsSummary.model_validate(ai_metrics_raw),
        )

    @application.get("/v1/incidents", response_model=IncidentListResponse, tags=["incidents"])
    async def list_incidents(
        request: Request,
        severity: str | None = Query(default=None, max_length=32),
        incident_status: str | None = Query(default=None, alias="status", max_length=32),
        classification: str | None = Query(default=None, max_length=32),
        mailbox_alias: str | None = Query(default=None, max_length=128),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=5000),
    ) -> IncidentListResponse:
        session_user = _authorize(request, "viewer")
        show_address = role_satisfies(session_user.role, "analyst")
        factory = _get_factory()
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            raw_items, total = repo.list_incidents(
                severity=severity,
                status=incident_status,
                classification=classification,
                mailbox_alias=mailbox_alias,
                limit=limit,
                offset=offset,
            )
            db_session.commit()
        return IncidentListResponse(
            total=total,
            limit=limit,
            offset=offset,
            items=[
                IncidentListItem(
                    **{
                        **item,
                        "mailbox_address": item.get("mailbox_address") if show_address else None,
                    }
                )
                for item in raw_items
            ],
        )

    @application.get(
        "/v1/incidents/{incident_id}",
        response_model=IncidentDetailResponse,
        tags=["incidents"],
    )
    async def get_incident_detail(
        request: Request,
        incident_id: uuid.UUID,
    ) -> IncidentDetailResponse:
        session_user = _authorize(request, "viewer")
        show_address = role_satisfies(session_user.role, "analyst")
        factory = _get_factory()
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            detail = repo.get_incident_detail(incident_id)
            db_session.commit()
        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Incident not found.",
            )
        if not show_address:
            detail["mailbox_address"] = None
        return IncidentDetailResponse.model_validate(detail)

    @application.post(
        "/v1/incidents/{incident_id}/reviews",
        response_model=ReviewItemResponse,
        tags=["incidents"],
    )
    async def create_incident_review(
        request: Request,
        incident_id: uuid.UUID,
        body: CreateReviewRequest,
    ) -> ReviewItemResponse:
        session_user = _authorize(request, "analyst")
        _require_csrf(request, session_user)
        factory = _get_factory()
        new_status = _DECISION_TO_STATUS[body.decision]
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            try:
                rev = repo.record_review(
                    incident_id=incident_id,
                    actor=session_user.sub,
                    decision=body.decision,
                    notes=body.notes,
                    new_status=new_status,
                    correlation_id=str(uuid.uuid4()),
                )
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Incident not found.",
                ) from exc
            except PermissionError as exc:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cross-tenant incident access denied.",
                ) from exc
            db_session.commit()

        return ReviewItemResponse(
            id=str(rev.id),
            actor=rev.actor,
            decision=rev.decision,
            notes_redacted=rev.notes_redacted,
            created_at_utc=rev.created_at_utc.isoformat(),
        )

    @application.post(
        "/v1/incidents/{incident_id}/ai-analyze",
        response_model=IncidentDetailResponse,
        tags=["incidents"],
    )
    async def analyze_incident_with_ai(
        request: Request,
        incident_id: uuid.UUID,
    ) -> IncidentDetailResponse:
        session_user = _authorize(request, "analyst")
        _require_csrf(request, session_user)
        if active_ai_service is None or not cfg.ai_enabled:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="AI triage is disabled for this instance.",
            )

        show_address = role_satisfies(session_user.role, "analyst")
        factory = _get_factory()
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            detail = repo.get_incident_detail(incident_id)
            if detail is None:
                other = db_session.get(IncidentRecord, incident_id)
                db_session.commit()
                if other is not None:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Cross-tenant incident access denied.",
                    )
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Incident not found.",
                )
            daily_calls = repo.count_ai_calls_since(datetime.now(UTC) - timedelta(hours=24))
            db_session.commit()

        if daily_calls >= cfg.ai_max_calls_per_day:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Daily AI analysis cap reached for this tenant.",
            )

        ai_result = active_ai_service.evaluate_incident_on_demand(
            detail,
            daily_calls_used=daily_calls,
        )
        ai_finding = active_ai_service.build_ai_rule_finding(ai_result)
        correlation_id = str(uuid.uuid4())
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            updated = repo.record_on_demand_ai_assessment(
                incident_id=incident_id,
                actor=session_user.sub,
                ai_finding=ai_finding,
                ai_result=ai_result,
                correlation_id=correlation_id,
            )
            db_session.commit()

        if not show_address:
            updated["mailbox_address"] = None
        return IncidentDetailResponse.model_validate(updated)

    @application.get(
        "/v1/allowlists",
        response_model=list[AllowlistItemResponse],
        tags=["allowlist"],
    )
    async def list_allowlists(
        request: Request,
        include_inactive: bool = Query(default=False),
    ) -> list[AllowlistItemResponse]:
        _authorize(request, "viewer")
        factory = _get_factory()
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            rows = repo.list_allowlists(include_inactive=include_inactive)
            db_session.commit()
        return [
            AllowlistItemResponse(
                id=str(r.id),
                scope_type=r.scope_type,
                scope_value=r.scope_value,
                justification=r.justification,
                created_by=r.created_by,
                expires_at_utc=r.expires_at_utc.isoformat(),
                cannot_override_malware=r.cannot_override_malware,
                is_active=r.is_active,
                created_at_utc=r.created_at_utc.isoformat(),
            )
            for r in rows
        ]

    @application.post("/v1/allowlists", response_model=AllowlistItemResponse, tags=["allowlist"])
    async def create_allowlist(
        request: Request,
        body: CreateAllowlistRequest,
    ) -> AllowlistItemResponse:
        session_user = _authorize(request, "admin")
        _require_csrf(request, session_user)
        factory = _get_factory()
        expires_at = datetime.now(UTC) + timedelta(days=body.expires_in_days)
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            try:
                rec = repo.create_allowlist(
                    scope_type=body.scope_type,
                    scope_value=body.scope_value,
                    justification=body.justification,
                    created_by=session_user.sub,
                    expires_at_utc=expires_at,
                    correlation_id=str(uuid.uuid4()),
                )
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=str(exc),
                ) from exc
            db_session.commit()
        return AllowlistItemResponse(
            id=str(rec.id),
            scope_type=rec.scope_type,
            scope_value=rec.scope_value,
            justification=rec.justification,
            created_by=rec.created_by,
            expires_at_utc=rec.expires_at_utc.isoformat(),
            cannot_override_malware=rec.cannot_override_malware,
            is_active=rec.is_active,
            created_at_utc=rec.created_at_utc.isoformat(),
        )

    @application.delete(
        "/v1/allowlists/{allowlist_id}",
        response_model=AllowlistItemResponse,
        tags=["allowlist"],
    )
    async def revoke_allowlist(
        request: Request,
        allowlist_id: uuid.UUID,
        body: RevokeAllowlistRequest | None = None,
    ) -> AllowlistItemResponse:
        session_user = _authorize(request, "admin")
        _require_csrf(request, session_user)
        reason = body.reason if body is not None else "Revoked by operator"
        factory = _get_factory()
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            try:
                rec = repo.revoke_allowlist(
                    allowlist_id=allowlist_id,
                    actor=session_user.sub,
                    reason=reason,
                    correlation_id=str(uuid.uuid4()),
                )
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Allowlist entry not found.",
                ) from exc
            except PermissionError as exc:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cross-tenant allowlist access denied.",
                ) from exc
            db_session.commit()
        return AllowlistItemResponse(
            id=str(rec.id),
            scope_type=rec.scope_type,
            scope_value=rec.scope_value,
            justification=rec.justification,
            created_by=rec.created_by,
            expires_at_utc=rec.expires_at_utc.isoformat(),
            cannot_override_malware=rec.cannot_override_malware,
            is_active=rec.is_active,
            created_at_utc=rec.created_at_utc.isoformat(),
        )

    @application.get(
        "/v1/health/events",
        response_model=list[HealthEventItemResponse],
        tags=["ops"],
    )
    async def list_health_events(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
    ) -> list[HealthEventItemResponse]:
        _authorize(request, "viewer")
        factory = _get_factory()
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            rows = repo.list_health_events(limit=limit)
            db_session.commit()
        return [
            HealthEventItemResponse(
                id=str(ev.id),
                component=ev.component,
                status=ev.status,
                detail_redacted=ev.detail_redacted,
                metrics_json=ev.metrics_json,
                recorded_at_utc=ev.recorded_at_utc.isoformat(),
            )
            for ev in rows
        ]

    @application.get("/v1/audit", response_model=list[AuditEventItemResponse], tags=["ops"])
    async def list_audit_events(
        request: Request,
        limit: int = Query(default=100, ge=1, le=200),
    ) -> list[AuditEventItemResponse]:
        _authorize(request, "viewer")
        factory = _get_factory()
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            rows = repo.list_audit_events(limit=limit)
            db_session.commit()
        return [
            AuditEventItemResponse(
                id=str(ev.id),
                occurred_at_utc=ev.occurred_at_utc.isoformat(),
                actor=ev.actor,
                action=ev.action,
                object_type=ev.object_type,
                object_id=ev.object_id,
                reason=ev.reason,
                outcome=ev.outcome,
                policy_version=ev.policy_version,
                correlation_id=ev.correlation_id,
                metadata_redacted_json=ev.metadata_redacted_json,
            )
            for ev in rows
        ]

    @application.get("/v1/reports/poc", response_model=None, tags=["reports"])
    async def export_poc_report(
        request: Request,
        hours: int = Query(default=168, ge=1, le=720),
        export_format: Literal["markdown", "json", "csv"] = Query(
            default="markdown", alias="format"
        ),
    ) -> Any:
        _authorize(request, "viewer")
        factory = _get_factory()
        now = datetime.now(UTC)
        since = now - timedelta(hours=hours)
        with factory() as db_session:
            repo = StorageRepository(db_session, cfg.tenant_id)
            metrics = repo.get_daily_summary_metrics(
                since_utc=since, until_utc=now, max_incidents=200
            )
            mailboxes = repo.list_mailboxes_overview()
            review_decisions = repo.get_review_decision_counts(since_utc=since)
            ai_metrics_raw = repo.get_ai_metrics_summary(since_utc=since, until_utc=now)
            db_session.commit()

        fp_rate = _compute_fp_rate(review_decisions)
        fp_display = f"{round(fp_rate * 100, 2)}%" if fp_rate is not None else "sin muestras aún"
        base_md = render_daily_summary_markdown(
            metrics,
            tenant_id=cfg.tenant_id,
            monitored_folders=monitored_folders,
            mailbox_count=len(mailboxes),
        )
        triage_section = (
            f"\n\n## Triage humano PoC\n"
            f"- **Decisiones:** `{review_decisions}`\n"
            f"- **Tasa de falsos positivos (FP / (TP+FP)):** `{fp_display}`\n"
        )
        ai_section = ""
        if cfg.ai_enabled or ai_metrics_raw["calls_total"] > 0:
            ai_mode_label = cfg.ai_deployment_mode if cfg.ai_enabled else "disabled"
            ai_model_label = ai_metrics_raw["last_model"] or cfg.ai_model
            c_tot = ai_metrics_raw["calls_total"]
            c_ok = ai_metrics_raw["calls_ok"]
            c_err = ai_metrics_raw["calls_error"]
            c_cas = ai_metrics_raw["calls_cascade"]
            c_od = ai_metrics_raw["calls_on_demand"]
            t_tot = ai_metrics_raw["total_tokens"]
            t_p = ai_metrics_raw["prompt_tokens"]
            t_c = ai_metrics_raw["completion_tokens"]
            ai_section = (
                f"\n## Capa IA y Dimensionamiento GPU (ADR-0009)\n"
                f"- **Estado / Modo:** `{ai_mode_label}` | **Modelo:** `{ai_model_label}`\n"
                f"- **Llamadas IA:** `{c_tot}` "
                f"(OK: `{c_ok}`, errores: `{c_err}`, cascada: `{c_cas}`, bajo demanda: `{c_od}`)\n"
                f"- **Tokens totales:** `{t_tot}` (prompt: `{t_p}`, completion: `{t_c}`)\n"
                f"- **Latencia media / p95:** `{ai_metrics_raw['avg_latency_ms']} ms` / "
                f"`{ai_metrics_raw['p95_latency_ms']} ms`\n"
                f"- **Veredictos IA:** `{ai_metrics_raw['verdict_counts']}`\n"
            )
        full_md = f"{base_md}{triage_section}{ai_section}"

        if export_format == "markdown":
            return PlainTextResponse(
                content=full_md,
                media_type="text/markdown; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="orion-poc-report.md"'
                },
            )

        if export_format == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "incident_id",
                    "created_at_utc",
                    "mailbox_alias",
                    "severity",
                    "score",
                    "classification_label",
                    "status",
                    "summary_redacted",
                ]
            )
            for row in metrics.incident_rows:
                writer.writerow(
                    [
                        sanitize_csv_cell(row["incident_id"]),
                        sanitize_csv_cell(row["created_at_utc"]),
                        sanitize_csv_cell(row["mailbox_alias"]),
                        sanitize_csv_cell(row["severity"]),
                        sanitize_csv_cell(row["score"]),
                        sanitize_csv_cell(row["classification_label"]),
                        sanitize_csv_cell(row["status"]),
                        sanitize_csv_cell(row["summary_redacted"]),
                    ]
                )
            return PlainTextResponse(
                content=buf.getvalue(),
                media_type="text/csv; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="orion-poc-incidents.csv"'
                },
            )

        return PocReportResponse(
            tenant_id=cfg.tenant_id,
            window_hours=hours,
            monitored_folders=list(monitored_folders),
            disclaimer=(
                "Post-delivery read-only report without raw bodies; "
                "heuristic suspicion is not confirmed fraud."
            ),
            metrics={
                "messages_observed": metrics.messages_observed,
                "messages_analyzed": metrics.messages_analyzed,
                "messages_partial": metrics.messages_partial,
                "messages_failed": metrics.messages_failed,
                "messages_dead_lettered": metrics.messages_dead_lettered,
                "coverage_ratio": metrics.coverage_ratio,
                "incidents_by_severity": metrics.incidents_by_severity,
                "incidents_by_label": metrics.incidents_by_label,
                "top_matched_rules": metrics.top_matched_rules,
                "pending_outbox_count": metrics.pending_outbox_count,
                "dlq_outbox_count": metrics.dlq_outbox_count,
                "ai_metrics": ai_metrics_raw,
                "mailboxes": [
                    {k: v for k, v in mbx.items() if k != "mailbox_address"}
                    for mbx in mailboxes
                ],
            },
            review_decisions=review_decisions,
            false_positive_rate=fp_rate,
            markdown=full_md,
        )

    # Mount compiled React SPA bundle ONLY when dist directory exists (preserves test routes).
    dist_raw = (cfg.dashboard_dist_dir or "").strip()
    if dist_raw:
        dist_path = Path(dist_raw).resolve()
        index_html = dist_path / "index.html"
        if index_html.is_file():
            assets_dir = dist_path / "assets"
            if assets_dir.is_dir():
                application.mount(
                    "/assets",
                    StaticFiles(directory=str(assets_dir)),
                    name="dashboard_assets",
                )

            @application.get("/", include_in_schema=False)
            async def serve_spa_root() -> FileResponse:
                return FileResponse(index_html)

            @application.get("/{spa_path:path}", include_in_schema=False)
            async def serve_spa_fallback(spa_path: str) -> FileResponse:
                clean = spa_path.lstrip("/")
                if clean.startswith(("v1/", "docs", "redoc", "openapi.json", "_")):
                    raise HTTPException(status_code=404, detail="Not found")
                candidate = (dist_path / clean).resolve()
                if (
                    clean
                    and candidate.is_file()
                    and candidate.is_relative_to(dist_path)
                ):
                    return FileResponse(candidate)
                return FileResponse(index_html)

    return application


app = create_app()
