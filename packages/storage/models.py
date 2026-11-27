"""SQLAlchemy 2.0 ORM models for all 14 Orion Email Shield tables (T12)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from packages.storage.base import Base, UTCDateTime, utc_now


class InstanceConfigRecord(Base):
    """Dedicated single-tenant instance configuration (never stores secrets)."""

    __tablename__ = "instance_config"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    instance_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    environment: Mapped[str] = mapped_column(String(64), nullable=False, default="lab-offline")
    read_only_mode: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    ai_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    persist_raw_by_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at_utc: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class MailboxRecord(Base):
    """Authorized mailbox scoped to the instance tenant."""

    __tablename__ = "mailbox"
    __table_args__ = (
        UniqueConstraint("provider", "tenant_id", "mailbox_id", name="uq_mailbox_scope"),
        Index("ix_mailbox_tenant_active", "tenant_id", "is_active"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    mailbox_id: Mapped[str] = mapped_column(String(256), nullable=False)
    address_pseudonym: Mapped[str] = mapped_column(String(256), nullable=False)
    folders_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at_utc: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class SyncCursorRecord(Base):
    """Durable opaque synchronization cursor per mailbox and folder."""

    __tablename__ = "sync_cursor"
    __table_args__ = (
        UniqueConstraint(
            "provider",
            "tenant_id",
            "mailbox_id",
            "folder_id",
            name="uq_sync_cursor_scope",
        ),
        Index("ix_sync_cursor_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    mailbox_pk: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("mailbox.id", ondelete="SET NULL"), nullable=True
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    mailbox_id: Mapped[str] = mapped_column(String(256), nullable=False)
    folder_id: Mapped[str] = mapped_column(String(256), nullable=False)
    opaque_token_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    last_synced_at_utc: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now
    )
    updated_at_utc: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )

    def __repr__(self) -> str:
        return (
            f"SyncCursorRecord(provider={self.provider!r}, tenant_id={self.tenant_id!r}, "
            f"mailbox_id={self.mailbox_id!r}, folder_id={self.folder_id!r}, "
            f"status={self.status!r}, opaque_token_encrypted='***REDACTED***')"
        )


class MessageRefRecord(Base):
    """Unique message pointer deduplicating ingestion across sync replays."""

    __tablename__ = "message_ref"
    __table_args__ = (
        UniqueConstraint(
            "provider",
            "tenant_id",
            "mailbox_id",
            "immutable_id",
            name="uq_message_ref_identity",
        ),
        Index("ix_message_ref_tenant_status_rcv", "tenant_id", "status", "received_at_utc"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    mailbox_pk: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("mailbox.id", ondelete="SET NULL"), nullable=True
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    mailbox_id: Mapped[str] = mapped_column(String(256), nullable=False)
    folder_id: Mapped[str] = mapped_column(String(256), nullable=False)
    immutable_id: Mapped[str] = mapped_column(String(512), nullable=False)
    received_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    raw_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    first_seen_at_utc: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now
    )
    updated_at_utc: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class JobRecord(Base):
    """Durable background job record supporting leases, exponential retry, and DLQ."""

    __tablename__ = "job"
    __table_args__ = (
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_job_idempotency"),
        Index("ix_job_due_lookup", "tenant_id", "status", "next_run_at_utc"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    message_ref_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("message_ref.id", ondelete="CASCADE"), nullable=False
    )
    job_type: Mapped[str] = mapped_column(String(64), nullable=False, default="analyze_message")
    idempotency_key: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    next_run_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    leased_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    leased_until_utc: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_error_redacted: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at_utc: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class RuleVersionRecord(Base):
    """Versioned detection rule definition for reproducible scoring."""

    __tablename__ = "rule_version"
    __table_args__ = (UniqueConstraint("rule_id", "version", name="uq_rule_version"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str] = mapped_column(String(512), nullable=False)
    default_weight: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)


class AnalysisRecord(Base):
    """Minimized message analysis summary (never stores raw body or attachment bytes)."""

    __tablename__ = "analysis"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "message_ref_id",
            "parser_version",
            "policy_version",
            name="uq_analysis_message_version",
        ),
        Index("ix_analysis_tenant_created", "tenant_id", "created_at_utc"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    message_ref_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("message_ref.id", ondelete="CASCADE"), nullable=False
    )
    parser_version: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    parse_status: Mapped[str] = mapped_column(String(32), nullable=False)
    raw_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    text_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)


class FindingRecord(Base):
    """Individual explainable rule evaluation linked to an analysis."""

    __tablename__ = "finding"
    __table_args__ = (Index("ix_finding_tenant_analysis", "tenant_id", "analysis_id"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("analysis.id", ondelete="CASCADE"), nullable=False
    )
    rule_version_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("rule_version.id", ondelete="SET NULL"), nullable=True
    )
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_version_str: Mapped[str] = mapped_column(String(32), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    weight: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    observation_redacted: Mapped[str] = mapped_column(String(512), nullable=False)
    evidence_redacted_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    observed_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)


class IncidentRecord(Base):
    """Deduplicated alert/incident queued for human review."""

    __tablename__ = "incident"
    __table_args__ = (
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_incident_idempotency"),
        Index("ix_incident_tenant_status_sev", "tenant_id", "status", "severity", "created_at_utc"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    message_ref_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("message_ref.id", ondelete="CASCADE"), nullable=False
    )
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("analysis.id", ondelete="CASCADE"), nullable=False
    )
    idempotency_key: Mapped[str] = mapped_column(String(512), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    classification_label: Mapped[str] = mapped_column(
        String(32), nullable=False, default="suspicion"
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    summary_redacted: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at_utc: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class ReviewRecord(Base):
    """Human analyst review decision linked to an incident."""

    __tablename__ = "review"
    __table_args__ = (Index("ix_review_tenant_incident", "tenant_id", "incident_id"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("incident.id", ondelete="CASCADE"), nullable=False
    )
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    notes_redacted: Mapped[str] = mapped_column(String(1024), nullable=False, default="")
    created_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)


class AllowlistRecord(Base):
    """Narrow, expiring exception entry (never overrides confirmed malware)."""

    __tablename__ = "allowlist"
    __table_args__ = (
        Index("ix_allowlist_tenant_expiry", "tenant_id", "is_active", "expires_at_utc"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    scope_type: Mapped[str] = mapped_column(String(32), nullable=False)
    scope_value: Mapped[str] = mapped_column(String(256), nullable=False)
    justification: Mapped[str] = mapped_column(String(512), nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    cannot_override_malware: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)


class AuditEventRecord(Base):
    """Correlatable UTC audit trail without raw mail content or tokens (S11)."""

    __tablename__ = "audit_event"
    __table_args__ = (
        Index("ix_audit_tenant_time_action", "tenant_id", "occurred_at_utc", "action"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    occurred_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    object_type: Mapped[str] = mapped_column(String(64), nullable=False)
    object_id: Mapped[str] = mapped_column(String(256), nullable=False)
    reason: Mapped[str] = mapped_column(String(512), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False, default="0.1.0")
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    metadata_redacted_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )


class NotificationOutboxRecord(Base):
    """Transactional outbox for sanitized operator alerts with retry and DLQ."""

    __tablename__ = "notification_outbox"
    __table_args__ = (
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_outbox_idempotency"),
        Index("ix_outbox_due_lookup", "tenant_id", "status", "next_attempt_at_utc"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(512), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    aggregate_type: Mapped[str] = mapped_column(String(64), nullable=False)
    aggregate_id: Mapped[str] = mapped_column(String(256), nullable=False)
    payload_redacted_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    next_attempt_at_utc: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now
    )
    last_error_redacted: Mapped[str | None] = mapped_column(String(512), nullable=True)
    dispatched_at_utc: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at_utc: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class HealthEventRecord(Base):
    """Observable component health, lag, and error telemetry without PII."""

    __tablename__ = "health_event"
    __table_args__ = (
        Index("ix_health_event_tenant_comp_time", "tenant_id", "component", "recorded_at_utc"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    component: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    detail_redacted: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    recorded_at_utc: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
