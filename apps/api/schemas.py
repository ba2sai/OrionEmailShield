"""Strict Pydantic v2 request/response DTOs and CSV sanitization for the Visibility API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from packages.privacy.redaction import redact_sensitive_text

ReviewDecision = Literal["true_positive", "false_positive", "benign_expected", "escalated"]
AllowlistScope = Literal["registrable_domain", "sender_address"]

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: object) -> str:
    """Redact secrets, strip CR/LF, and neutralize spreadsheet formula prefixes (S07)."""
    text = redact_sensitive_text("" if value is None else str(value))
    clean = text.replace("\r", " ").replace("\n", " ").replace("\x00", " ").strip()
    if clean.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{clean}"
    return clean


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class SessionInfoResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    role: str
    tenant_id: str
    csrf_token: str
    read_only_mode: bool
    ai_enabled: bool
    ai_deployment_mode: str | None = None
    ai_model: str | None = None


class AiMetricsSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    calls_total: int
    calls_ok: int
    calls_error: int
    calls_cascade: int
    calls_on_demand: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    avg_latency_ms: float
    p95_latency_ms: int
    verdict_counts: dict[str, int]
    last_model: str | None = None
    last_deployment_mode: str | None = None


class MailboxStatusItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mailbox_alias: str
    mailbox_address: str | None = None
    provider: str
    folders: list[str]
    is_active: bool
    cursor_status: str
    last_synced_at_utc: str | None
    observed_count: int
    analyzed_count: int
    partial_count: int
    failed_count: int


class OverviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    window_hours: int
    window_start_utc: datetime
    window_end_utc: datetime
    read_only_mode: bool
    ai_enabled: bool
    monitored_folders: list[str]
    messages_observed: int
    messages_analyzed: int
    messages_partial: int
    messages_failed: int
    messages_dead_lettered: int
    coverage_ratio: float
    incidents_by_severity: dict[str, int]
    incidents_by_label: dict[str, int]
    top_matched_rules: list[tuple[str, int]]
    pending_outbox_count: int
    dlq_outbox_count: int
    review_decisions: dict[str, int]
    false_positive_rate: float | None
    mailboxes: list[MailboxStatusItem]
    recent_health_events: list[dict[str, Any]]
    ai_metrics: AiMetricsSummary | None = None


class IncidentListItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    analysis_id: str
    mailbox_alias: str
    mailbox_address: str | None = None
    provider: str
    folder_id: str
    received_at_utc: str
    created_at_utc: str
    severity: str
    score: int
    classification_label: str
    status: str
    summary_redacted: str
    review_count: int
    latest_decision: str | None


class IncidentListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int
    limit: int
    offset: int
    items: list[IncidentListItem]


class FindingItemResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    rule_id: str
    rule_version: str
    state: str
    weight: int
    confidence: float
    source: str
    observation_redacted: str
    evidence_redacted: dict[str, Any]
    observed_at_utc: str


class ReviewItemResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    actor: str
    decision: str
    notes_redacted: str
    created_at_utc: str


class AnalysisSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    parse_status: str
    parser_version: str
    policy_version: str
    raw_sha256: str
    text_sha256: str | None
    summary_json: dict[str, Any]
    created_at_utc: str


class IncidentDetailResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    analysis_id: str
    mailbox_alias: str
    mailbox_address: str | None = None
    provider: str
    folder_id: str
    received_at_utc: str
    created_at_utc: str
    updated_at_utc: str
    severity: str
    score: int
    classification_label: str
    status: str
    summary_redacted: str
    analysis: AnalysisSummaryResponse
    findings: list[FindingItemResponse]
    reviews: list[ReviewItemResponse]


class CreateReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: ReviewDecision
    notes: str = Field(default="", max_length=1000)


class AllowlistItemResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    scope_type: str
    scope_value: str
    justification: str
    created_by: str
    expires_at_utc: str
    cannot_override_malware: bool
    is_active: bool
    created_at_utc: str


class CreateAllowlistRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope_type: AllowlistScope
    scope_value: str = Field(min_length=2, max_length=256)
    justification: str = Field(min_length=3, max_length=512)
    expires_in_days: int = Field(default=30, ge=1, le=90)


class RevokeAllowlistRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="Revoked by operator", min_length=3, max_length=300)


class HealthEventItemResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    component: str
    status: str
    detail_redacted: str
    metrics_json: dict[str, Any]
    recorded_at_utc: str


class AuditEventItemResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    occurred_at_utc: str
    actor: str
    action: str
    object_type: str
    object_id: str
    reason: str
    outcome: str
    policy_version: str
    correlation_id: str
    metadata_redacted_json: dict[str, Any]


class PocReportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    window_hours: int
    monitored_folders: list[str]
    disclaimer: str
    metrics: dict[str, Any]
    review_decisions: dict[str, int]
    false_positive_rate: float | None
    markdown: str
