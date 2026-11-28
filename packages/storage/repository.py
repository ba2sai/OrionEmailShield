"""Tenant-isolated, parameterized repository for idempotent persistence, leases, DLQ, and outbox."""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, delete, desc, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from packages.analyzers.ai.models import AiAssessmentResult
from packages.connectors.base.models import RawMessageRef, SyncCursor
from packages.normalization.dto import NormalizedEmailDTO
from packages.privacy.redaction import redact_mapping, redact_sensitive_text
from packages.rules.models import RuleFinding
from packages.rules.policy import classify_score
from packages.storage.base import utc_now
from packages.storage.models import (
    AllowlistRecord,
    AnalysisRecord,
    AuditEventRecord,
    FindingRecord,
    HealthEventRecord,
    IncidentRecord,
    JobRecord,
    MailboxRecord,
    MessageRefRecord,
    NotificationOutboxRecord,
    ReviewRecord,
    SyncCursorRecord,
)


class TenantIsolationError(PermissionError):
    """Raised whenever an operation attempts to access or write across tenant boundaries (S02)."""


@dataclass(frozen=True, slots=True)
class RetentionPurgeReport:
    """Summary of tenant-scoped expired records removed under retention policy (S10)."""

    analyses_deleted: int
    findings_deleted: int
    incidents_deleted: int
    health_events_deleted: int
    outbox_events_deleted: int
    audit_events_deleted: int
    purged_at_utc: datetime


@dataclass(frozen=True, slots=True)
class DailySummaryMetrics:
    """Tenant-scoped daily operational & incident summary metrics without raw content."""

    window_start_utc: datetime
    window_end_utc: datetime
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
    recent_health_events: list[dict[str, Any]]
    incident_rows: list[dict[str, Any]]


class StorageRepository:
    """Repository enforcing tenant isolation, parameterized SQL, idempotency, and log redaction."""

    def __init__(self, session: Session, tenant_id: str) -> None:
        clean_tenant = tenant_id.strip()
        if not clean_tenant:
            raise ValueError("tenant_id must be non-empty.")
        self.session = session
        self.tenant_id = clean_tenant

    def _assert_tenant(self, candidate_tenant_id: str) -> None:
        if candidate_tenant_id != self.tenant_id:
            raise TenantIsolationError(
                f"Cross-tenant access denied: expected '{self.tenant_id}', "
                f"got '{candidate_tenant_id}'."
            )

    def upsert_mailbox(
        self,
        *,
        provider: str,
        tenant_id: str,
        mailbox_id: str,
        address_pseudonym: str,
        folders: tuple[str, ...] = ("Inbox",),
        is_active: bool = True,
    ) -> MailboxRecord:
        self._assert_tenant(tenant_id)
        stmt = select(MailboxRecord).where(
            MailboxRecord.provider == provider,
            MailboxRecord.tenant_id == self.tenant_id,
            MailboxRecord.mailbox_id == mailbox_id,
        )
        existing = self.session.scalar(stmt)
        if existing is not None:
            existing.address_pseudonym = address_pseudonym[:256]
            existing.folders_json = list(folders)
            existing.is_active = is_active
            existing.updated_at_utc = utc_now()
            self.session.flush()
            return existing

        record = MailboxRecord(
            provider=provider,
            tenant_id=self.tenant_id,
            mailbox_id=mailbox_id,
            address_pseudonym=address_pseudonym[:256],
            folders_json=list(folders),
            is_active=is_active,
        )
        self.session.add(record)
        self.session.flush()
        return record

    def get_sync_cursor(
        self,
        *,
        provider: str,
        mailbox_id: str,
        folder_id: str,
    ) -> SyncCursorRecord | None:
        stmt = select(SyncCursorRecord).where(
            SyncCursorRecord.provider == provider,
            SyncCursorRecord.tenant_id == self.tenant_id,
            SyncCursorRecord.mailbox_id == mailbox_id,
            SyncCursorRecord.folder_id == folder_id,
        )
        return self.session.scalar(stmt)

    def save_sync_cursor(
        self,
        cursor: SyncCursor,
        *,
        status: str = "active",
        mailbox_pk: uuid.UUID | None = None,
    ) -> SyncCursorRecord:
        self._assert_tenant(cursor.tenant_id)
        existing = self.get_sync_cursor(
            provider=cursor.provider.value,
            mailbox_id=cursor.mailbox_id,
            folder_id=cursor.folder_id,
        )
        if existing is not None:
            existing.opaque_token_encrypted = cursor.opaque_token
            existing.status = status
            existing.last_synced_at_utc = cursor.updated_at_utc
            existing.updated_at_utc = utc_now()
            if mailbox_pk is not None:
                existing.mailbox_pk = mailbox_pk
            self.session.flush()
            return existing

        record = SyncCursorRecord(
            mailbox_pk=mailbox_pk,
            provider=cursor.provider.value,
            tenant_id=self.tenant_id,
            mailbox_id=cursor.mailbox_id,
            folder_id=cursor.folder_id,
            opaque_token_encrypted=cursor.opaque_token,
            status=status,
            last_synced_at_utc=cursor.updated_at_utc,
        )
        self.session.add(record)
        self.session.flush()
        return record

    def set_sync_cursor_status(
        self,
        *,
        provider: str,
        mailbox_id: str,
        folder_id: str,
        status: str,
    ) -> SyncCursorRecord:
        existing = self.get_sync_cursor(
            provider=provider,
            mailbox_id=mailbox_id,
            folder_id=folder_id,
        )
        if existing is not None:
            existing.status = status
            existing.updated_at_utc = utc_now()
            self.session.flush()
            return existing

        record = SyncCursorRecord(
            provider=provider,
            tenant_id=self.tenant_id,
            mailbox_id=mailbox_id,
            folder_id=folder_id,
            opaque_token_encrypted=None,
            status=status,
        )
        self.session.add(record)
        self.session.flush()
        return record

    def register_message_and_job_idempotent(
        self,
        message_ref: RawMessageRef,
        *,
        max_attempts: int = 5,
        mailbox_pk: uuid.UUID | None = None,
    ) -> tuple[MessageRefRecord, JobRecord, bool]:
        """Insert message_ref + job once; return (msg_ref, job, created_new) on replay."""
        self._assert_tenant(message_ref.tenant_id)
        provider_val = message_ref.provider.value
        idempotency_key = (
            f"analyze:{provider_val}:{message_ref.mailbox_id}:{message_ref.immutable_id}"
        )

        existing_msg = self.session.scalar(
            select(MessageRefRecord).where(
                MessageRefRecord.provider == provider_val,
                MessageRefRecord.tenant_id == self.tenant_id,
                MessageRefRecord.mailbox_id == message_ref.mailbox_id,
                MessageRefRecord.immutable_id == message_ref.immutable_id,
            )
        )
        if existing_msg is not None:
            existing_job = self.session.scalar(
                select(JobRecord).where(
                    JobRecord.tenant_id == self.tenant_id,
                    JobRecord.idempotency_key == idempotency_key,
                )
            )
            if existing_job is not None:
                return existing_msg, existing_job, False
            job = JobRecord(
                tenant_id=self.tenant_id,
                message_ref_id=existing_msg.id,
                job_type="analyze_message",
                idempotency_key=idempotency_key,
                status="pending",
                max_attempts=max_attempts,
            )
            self.session.add(job)
            self.session.flush()
            return existing_msg, job, True

        try:
            with self.session.begin_nested():
                msg_record = MessageRefRecord(
                    mailbox_pk=mailbox_pk,
                    provider=provider_val,
                    tenant_id=self.tenant_id,
                    mailbox_id=message_ref.mailbox_id,
                    folder_id=message_ref.folder_id,
                    immutable_id=message_ref.immutable_id,
                    received_at_utc=message_ref.received_at_utc,
                    status="queued",
                )
                self.session.add(msg_record)
                self.session.flush()

                job_record = JobRecord(
                    tenant_id=self.tenant_id,
                    message_ref_id=msg_record.id,
                    job_type="analyze_message",
                    idempotency_key=idempotency_key,
                    status="pending",
                    max_attempts=max_attempts,
                )
                self.session.add(job_record)
                self.session.flush()
                return msg_record, job_record, True
        except IntegrityError:
            msg_retry = self.session.scalar(
                select(MessageRefRecord).where(
                    MessageRefRecord.provider == provider_val,
                    MessageRefRecord.tenant_id == self.tenant_id,
                    MessageRefRecord.mailbox_id == message_ref.mailbox_id,
                    MessageRefRecord.immutable_id == message_ref.immutable_id,
                )
            )
            job_retry = self.session.scalar(
                select(JobRecord).where(
                    JobRecord.tenant_id == self.tenant_id,
                    JobRecord.idempotency_key == idempotency_key,
                )
            )
            if msg_retry is None or job_retry is None:
                raise
            return msg_retry, job_retry, False

    def get_job(self, job_id: uuid.UUID) -> JobRecord | None:
        return self.session.scalar(
            select(JobRecord).where(
                JobRecord.id == job_id,
                JobRecord.tenant_id == self.tenant_id,
            )
        )

    def get_message_ref(self, message_ref_id: uuid.UUID) -> MessageRefRecord | None:
        return self.session.scalar(
            select(MessageRefRecord).where(
                MessageRefRecord.id == message_ref_id,
                MessageRefRecord.tenant_id == self.tenant_id,
            )
        )

    def get_analysis(self, analysis_id: uuid.UUID) -> AnalysisRecord | None:
        return self.session.scalar(
            select(AnalysisRecord).where(
                AnalysisRecord.id == analysis_id,
                AnalysisRecord.tenant_id == self.tenant_id,
            )
        )

    def get_incident(self, incident_id: uuid.UUID) -> IncidentRecord | None:
        return self.session.scalar(
            select(IncidentRecord).where(
                IncidentRecord.id == incident_id,
                IncidentRecord.tenant_id == self.tenant_id,
            )
        )

    def list_findings_for_analysis(self, analysis_id: uuid.UUID) -> list[FindingRecord]:
        return list(
            self.session.scalars(
                select(FindingRecord)
                .where(
                    FindingRecord.analysis_id == analysis_id,
                    FindingRecord.tenant_id == self.tenant_id,
                )
                .order_by(FindingRecord.rule_id.asc())
            )
        )

    def lease_next_due_job(
        self,
        *,
        worker_id: str,
        lease_seconds: int = 300,
        now_utc: datetime | None = None,
        job_id: uuid.UUID | None = None,
    ) -> JobRecord | None:
        """Atomically lease one due pending/retry_scheduled job for processing."""
        now = now_utc or utc_now()
        conditions = [
            JobRecord.tenant_id == self.tenant_id,
            JobRecord.status.in_(("pending", "retry_scheduled")),
            JobRecord.next_run_at_utc <= now,
            or_(JobRecord.leased_until_utc.is_(None), JobRecord.leased_until_utc <= now),
        ]
        if job_id is not None:
            conditions.append(JobRecord.id == job_id)

        stmt = (
            select(JobRecord)
            .where(and_(*conditions))
            .order_by(JobRecord.next_run_at_utc.asc(), JobRecord.created_at_utc.asc())
            .limit(1)
        )
        if self.session.bind is not None and self.session.bind.dialect.name == "postgresql":
            stmt = stmt.with_for_update(skip_locked=True)

        job = self.session.scalar(stmt)
        if job is None:
            return None

        job.status = "leased"
        job.leased_by = worker_id[:128]
        job.leased_until_utc = now + timedelta(seconds=lease_seconds)
        job.updated_at_utc = now

        msg_ref = self.get_message_ref(job.message_ref_id)
        if msg_ref is not None and msg_ref.status == "queued":
            msg_ref.status = "processing"
            msg_ref.updated_at_utc = now

        self.session.flush()
        return job

    def reclaim_stale_leases(
        self,
        *,
        now_utc: datetime | None = None,
    ) -> int:
        """Return expired worker leases back to retry_scheduled so crashed jobs recover."""
        now = now_utc or utc_now()
        stmt = select(JobRecord).where(
            JobRecord.tenant_id == self.tenant_id,
            JobRecord.status == "leased",
            JobRecord.leased_until_utc.is_not(None),
            JobRecord.leased_until_utc <= now,
        )
        stale_jobs = list(self.session.scalars(stmt))
        for job in stale_jobs:
            job.status = "retry_scheduled"
            job.leased_by = None
            job.leased_until_utc = None
            job.next_run_at_utc = now
            job.last_error_code = "lease_expired"
            job.last_error_redacted = "Worker lease expired before completion; job rescheduled."
            job.updated_at_utc = now
        if stale_jobs:
            self.session.flush()
        return len(stale_jobs)

    def mark_job_succeeded(
        self,
        job: JobRecord,
        *,
        message_status: str,
        raw_sha256: str | None = None,
        now_utc: datetime | None = None,
    ) -> None:
        self._assert_tenant(job.tenant_id)
        now = now_utc or utc_now()
        job.status = "succeeded"
        job.leased_by = None
        job.leased_until_utc = None
        job.last_error_code = None
        job.last_error_redacted = None
        job.updated_at_utc = now

        msg_ref = self.get_message_ref(job.message_ref_id)
        if msg_ref is not None:
            msg_ref.status = message_status
            if raw_sha256 is not None:
                msg_ref.raw_sha256 = raw_sha256
            msg_ref.updated_at_utc = now
        self.session.flush()

    def fail_job_with_retry_or_dlq(
        self,
        job: JobRecord,
        *,
        error_code: str,
        error_detail: str,
        retry_delay_seconds: float,
        correlation_id: str,
        now_utc: datetime | None = None,
    ) -> bool:
        """Increment attempts; schedule retry or move to DLQ (returns True if dead-lettered)."""
        self._assert_tenant(job.tenant_id)
        now = now_utc or utc_now()
        redacted_detail = redact_sensitive_text(error_detail)[:512]
        job.attempt_count += 1
        job.leased_by = None
        job.leased_until_utc = None
        job.last_error_code = error_code[:64]
        job.last_error_redacted = redacted_detail
        job.updated_at_utc = now

        dead_lettered = job.attempt_count >= job.max_attempts
        msg_ref = self.get_message_ref(job.message_ref_id)

        if dead_lettered:
            job.status = "dead_lettered"
            if msg_ref is not None:
                msg_ref.status = "dead_lettered"
                msg_ref.updated_at_utc = now

            self.enqueue_outbox_idempotent(
                idempotency_key=f"dlq:{job.id}",
                event_type="job_dead_lettered",
                aggregate_type="job",
                aggregate_id=str(job.id),
                payload={
                    "job_id": str(job.id),
                    "message_ref_id": str(job.message_ref_id),
                    "error_code": job.last_error_code,
                    "detail": redacted_detail,
                    "attempts": job.attempt_count,
                },
            )
            self.record_health_event(
                component="worker",
                status="error",
                detail=f"Job dead-lettered ({job.last_error_code}): {redacted_detail}",
                metrics={"job_id": str(job.id), "attempts": job.attempt_count},
            )
            self.record_audit_event(
                actor="worker",
                action="job_dead_lettered",
                object_type="job",
                object_id=str(job.id),
                reason=redacted_detail,
                outcome="dead_lettered",
                correlation_id=correlation_id,
                metadata={"error_code": job.last_error_code, "attempts": job.attempt_count},
            )
        else:
            job.status = "retry_scheduled"
            job.next_run_at_utc = now + timedelta(seconds=max(0.0, retry_delay_seconds))
            if msg_ref is not None:
                msg_ref.status = "failed"
                msg_ref.updated_at_utc = now

            self.record_audit_event(
                actor="worker",
                action="job_retry_scheduled",
                object_type="job",
                object_id=str(job.id),
                reason=redacted_detail,
                outcome="retry_scheduled",
                correlation_id=correlation_id,
                metadata={
                    "error_code": job.last_error_code,
                    "attempt": job.attempt_count,
                    "delay_seconds": round(retry_delay_seconds, 2),
                },
            )

        self.session.flush()
        return dead_lettered

    def record_analysis_and_incident_idempotent(
        self,
        *,
        message_ref_id: uuid.UUID,
        dto: NormalizedEmailDTO,
        policy_version: str,
        correlation_id: str,
        incident_severity: str | None = None,
        incident_score: int = 0,
        classification_label: str = "suspicion",
        incident_summary: str | None = None,
        outbox_extra_payload: Mapping[str, Any] | None = None,
    ) -> tuple[AnalysisRecord, IncidentRecord | None]:
        """Persist minimized analysis and optional deduplicated incident/outbox idempotently."""
        self._assert_tenant(dto.tenant_id)
        if self.get_message_ref(message_ref_id) is None:
            other_msg = self.session.get(MessageRefRecord, message_ref_id)
            if other_msg is not None:
                raise TenantIsolationError("Cross-tenant message_ref access denied.")
            raise ValueError("Referenced message_ref does not exist for tenant.")
        existing_analysis = self.session.scalar(
            select(AnalysisRecord).where(
                AnalysisRecord.tenant_id == self.tenant_id,
                AnalysisRecord.message_ref_id == message_ref_id,
                AnalysisRecord.parser_version == dto.parser_version,
                AnalysisRecord.policy_version == policy_version,
            )
        )
        if existing_analysis is None:
            summary_payload = redact_mapping(
                {
                    "provider": dto.provider.value,
                    "parse_status": dto.parse_status,
                    "parts_inspected": dto.parts_inspected,
                    "max_depth_seen": dto.max_depth_seen,
                    "anomalies": list(dto.anomalies),
                    "unique_domains_ascii": list(dto.unique_domains_ascii),
                    "registrable_domains": list(dto.registrable_domains),
                    "attachments_count": len(dto.attachments),
                    "attachment_sha256s": [a.sha256 for a in dto.attachments],
                    "archive_statuses": [a.archive_inspection_status for a in dto.attachments],
                    "trusted_auth": dto.trusted_upstream_auth.model_dump(mode="json"),
                    "raw_persisted": dto.raw_persisted,
                }
            )
            existing_analysis = AnalysisRecord(
                tenant_id=self.tenant_id,
                message_ref_id=message_ref_id,
                parser_version=dto.parser_version,
                policy_version=policy_version,
                parse_status=dto.parse_status,
                raw_sha256=dto.raw_sha256,
                text_sha256=dto.text_sha256,
                summary_json=summary_payload,
            )
            self.session.add(existing_analysis)
            self.session.flush()

        incident: IncidentRecord | None = None
        if incident_severity is not None:
            inc_key = f"incident:{message_ref_id}:{policy_version}"
            incident = self.session.scalar(
                select(IncidentRecord).where(
                    IncidentRecord.tenant_id == self.tenant_id,
                    IncidentRecord.idempotency_key == inc_key,
                )
            )
            if incident is None:
                redacted_summary = redact_sensitive_text(
                    incident_summary or f"Anomalies detected ({dto.parse_status})"
                )[:512]
                incident = IncidentRecord(
                    tenant_id=self.tenant_id,
                    message_ref_id=message_ref_id,
                    analysis_id=existing_analysis.id,
                    idempotency_key=inc_key,
                    severity=incident_severity,
                    score=incident_score,
                    classification_label=classification_label,
                    status="open",
                    summary_redacted=redacted_summary,
                )
                self.session.add(incident)
                self.session.flush()

                outbox_payload: dict[str, Any] = {}
                if outbox_extra_payload:
                    outbox_payload.update(dict(outbox_extra_payload))
                outbox_payload.update(
                    {
                        "incident_id": str(incident.id),
                        "message_ref_id": str(message_ref_id),
                        "severity": incident.severity,
                        "classification": incident.classification_label,
                        "anomalies": list(dto.anomalies),
                    }
                )
                self.enqueue_outbox_idempotent(
                    idempotency_key=f"alert:{inc_key}",
                    event_type="incident_opened",
                    aggregate_type="incident",
                    aggregate_id=str(incident.id),
                    payload=outbox_payload,
                )
                self.record_audit_event(
                    actor="worker",
                    action="incident_created",
                    object_type="incident",
                    object_id=str(incident.id),
                    reason=redacted_summary,
                    outcome="open",
                    policy_version=policy_version,
                    correlation_id=correlation_id,
                    metadata={"severity": incident.severity, "score": incident.score},
                )

        return existing_analysis, incident

    def record_findings(
        self,
        *,
        analysis_id: uuid.UUID,
        findings: tuple[RuleFinding, ...] | list[RuleFinding],
    ) -> list[FindingRecord]:
        """Persist redacted explainable rule findings linked to an analysis."""
        if self.get_analysis(analysis_id) is None:
            other_analysis = self.session.get(AnalysisRecord, analysis_id)
            if other_analysis is not None:
                raise TenantIsolationError("Cross-tenant analysis access denied.")
            raise ValueError("Referenced analysis does not exist for tenant.")
        created: list[FindingRecord] = []
        for item in findings:
            rec = FindingRecord(
                tenant_id=self.tenant_id,
                analysis_id=analysis_id,
                rule_id=item.rule_id,
                rule_version_str=item.rule_version,
                state=item.state,
                weight=item.weight,
                confidence=item.confidence,
                source=item.source,
                observation_redacted=redact_sensitive_text(item.observation_redacted)[:512],
                evidence_redacted_json=redact_mapping(item.evidence_redacted),
                observed_at_utc=item.observed_at_utc,
            )
            self.session.add(rec)
            created.append(rec)
        if created:
            self.session.flush()
        return created

    def enqueue_outbox_idempotent(
        self,
        *,
        idempotency_key: str,
        event_type: str,
        aggregate_type: str,
        aggregate_id: str,
        payload: Mapping[str, Any],
        max_attempts: int = 5,
    ) -> tuple[NotificationOutboxRecord, bool]:
        existing = self.session.scalar(
            select(NotificationOutboxRecord).where(
                NotificationOutboxRecord.tenant_id == self.tenant_id,
                NotificationOutboxRecord.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing, False

        record = NotificationOutboxRecord(
            tenant_id=self.tenant_id,
            idempotency_key=idempotency_key,
            event_type=event_type[:64],
            aggregate_type=aggregate_type[:64],
            aggregate_id=aggregate_id[:256],
            payload_redacted_json=redact_mapping(payload),
            status="pending",
            max_attempts=max_attempts,
        )
        self.session.add(record)
        self.session.flush()
        return record, True

    def list_due_outbox(
        self,
        *,
        limit: int = 50,
        now_utc: datetime | None = None,
    ) -> list[NotificationOutboxRecord]:
        now = now_utc or utc_now()
        stmt = (
            select(NotificationOutboxRecord)
            .where(
                NotificationOutboxRecord.tenant_id == self.tenant_id,
                NotificationOutboxRecord.status.in_(("pending", "retry_scheduled")),
                NotificationOutboxRecord.next_attempt_at_utc <= now,
            )
            .order_by(NotificationOutboxRecord.created_at_utc.asc())
            .limit(limit)
        )
        return list(self.session.scalars(stmt))

    def mark_outbox_dispatched(
        self,
        event: NotificationOutboxRecord,
        *,
        now_utc: datetime | None = None,
    ) -> None:
        self._assert_tenant(event.tenant_id)
        now = now_utc or utc_now()
        event.status = "dispatched"
        event.dispatched_at_utc = now
        event.last_error_redacted = None
        event.updated_at_utc = now
        self.session.flush()

    def fail_outbox_with_retry_or_dlq(
        self,
        event: NotificationOutboxRecord,
        *,
        error_detail: str,
        retry_delay_seconds: float,
        now_utc: datetime | None = None,
    ) -> bool:
        self._assert_tenant(event.tenant_id)
        now = now_utc or utc_now()
        event.attempt_count += 1
        event.last_error_redacted = redact_sensitive_text(error_detail)[:512]
        event.updated_at_utc = now
        dead = event.attempt_count >= event.max_attempts
        if dead:
            event.status = "dead_lettered"
        else:
            event.status = "retry_scheduled"
            event.next_attempt_at_utc = now + timedelta(seconds=max(0.0, retry_delay_seconds))
        self.session.flush()
        return dead

    def record_audit_event(
        self,
        *,
        actor: str,
        action: str,
        object_type: str,
        object_id: str,
        reason: str,
        outcome: str,
        correlation_id: str,
        policy_version: str = "0.1.0",
        metadata: Mapping[str, Any] | None = None,
    ) -> AuditEventRecord:
        record = AuditEventRecord(
            tenant_id=self.tenant_id,
            actor=actor[:128],
            action=action[:128],
            object_type=object_type[:64],
            object_id=object_id[:256],
            reason=redact_sensitive_text(reason)[:512],
            outcome=outcome[:32],
            policy_version=policy_version[:32],
            correlation_id=correlation_id[:128],
            metadata_redacted_json=redact_mapping(metadata or {}),
        )
        self.session.add(record)
        self.session.flush()
        return record

    def record_health_event(
        self,
        *,
        component: str,
        status: str,
        detail: str = "",
        metrics: Mapping[str, Any] | None = None,
    ) -> HealthEventRecord:
        record = HealthEventRecord(
            tenant_id=self.tenant_id,
            component=component[:64],
            status=status[:32],
            detail_redacted=redact_sensitive_text(detail)[:512],
            metrics_json=redact_mapping(metrics or {}),
        )
        self.session.add(record)
        self.session.flush()
        return record

    def get_observed_message_states(
        self,
        *,
        provider: str,
        mailbox_id: str,
        since_utc: datetime,
    ) -> dict[str, str]:
        """Return mapping of immutable_id -> status for mailbox reconciliation."""
        stmt = select(MessageRefRecord.immutable_id, MessageRefRecord.status).where(
            MessageRefRecord.provider == provider,
            MessageRefRecord.tenant_id == self.tenant_id,
            MessageRefRecord.mailbox_id == mailbox_id,
            MessageRefRecord.received_at_utc >= since_utc,
        )
        return {row[0]: row[1] for row in self.session.execute(stmt).all()}

    def get_mailbox_pseudonym(self, *, provider: str, mailbox_id: str) -> str | None:
        """Return configured pseudonym for an authorized mailbox within this tenant."""
        stmt = select(MailboxRecord.address_pseudonym).where(
            MailboxRecord.provider == provider,
            MailboxRecord.tenant_id == self.tenant_id,
            MailboxRecord.mailbox_id == mailbox_id,
        )
        return self.session.scalar(stmt)

    def list_active_allowlist_entries(
        self,
        *,
        now_utc: datetime | None = None,
    ) -> list[AllowlistRecord]:
        """Return active, unexpired allowlist rules strictly scoped to this tenant."""
        now = now_utc or utc_now()
        stmt = select(AllowlistRecord).where(
            AllowlistRecord.tenant_id == self.tenant_id,
            AllowlistRecord.is_active.is_(True),
            AllowlistRecord.expires_at_utc > now,
        )
        return list(self.session.scalars(stmt))

    def get_daily_summary_metrics(
        self,
        *,
        since_utc: datetime,
        until_utc: datetime | None = None,
        max_incidents: int = 50,
    ) -> DailySummaryMetrics:
        """Aggregate sanitized daily operational & incident metrics for this tenant (S10)."""
        start = (
            since_utc.replace(tzinfo=UTC)
            if since_utc.tzinfo is None
            else since_utc.astimezone(UTC)
        )
        raw_end = until_utc or utc_now()
        end = raw_end.replace(tzinfo=UTC) if raw_end.tzinfo is None else raw_end.astimezone(UTC)

        msg_rows = self.session.execute(
            select(MessageRefRecord.status).where(
                MessageRefRecord.tenant_id == self.tenant_id,
                MessageRefRecord.first_seen_at_utc >= start,
                MessageRefRecord.first_seen_at_utc <= end,
            )
        ).all()
        msg_counts: Counter[str] = Counter(row[0] for row in msg_rows)
        observed = len(msg_rows)
        analyzed = msg_counts.get("analyzed", 0)
        partial = msg_counts.get("partial_limit_exceeded", 0)
        failed = msg_counts.get("failed", 0)
        dead_lettered = msg_counts.get("dead_lettered", 0)
        coverage = round((analyzed + partial) / observed, 4) if observed > 0 else 1.0

        inc_stmt = (
            select(IncidentRecord, MessageRefRecord, MailboxRecord)
            .join(MessageRefRecord, IncidentRecord.message_ref_id == MessageRefRecord.id)
            .outerjoin(MailboxRecord, MessageRefRecord.mailbox_pk == MailboxRecord.id)
            .where(
                IncidentRecord.tenant_id == self.tenant_id,
                IncidentRecord.created_at_utc >= start,
                IncidentRecord.created_at_utc <= end,
            )
            .order_by(desc(IncidentRecord.score), desc(IncidentRecord.created_at_utc))
        )
        inc_joined = self.session.execute(inc_stmt).all()
        by_sev: Counter[str] = Counter()
        by_label: Counter[str] = Counter()
        incident_rows: list[dict[str, Any]] = []
        for idx, (inc, msg_ref, mbx) in enumerate(inc_joined):
            by_sev[inc.severity] += 1
            by_label[inc.classification_label] += 1
            if idx < max_incidents:
                alias = (
                    mbx.address_pseudonym
                    if mbx is not None
                    else f"mbx-{msg_ref.mailbox_id[:8]}"
                )
                incident_rows.append(
                    {
                        "incident_id": str(inc.id),
                        "created_at_utc": inc.created_at_utc.isoformat(),
                        "mailbox_alias": alias,
                        "severity": inc.severity,
                        "score": inc.score,
                        "classification_label": inc.classification_label,
                        "status": inc.status,
                        "summary_redacted": inc.summary_redacted,
                    }
                )

        finding_rules = self.session.scalars(
            select(FindingRecord.rule_id).where(
                FindingRecord.tenant_id == self.tenant_id,
                FindingRecord.state == "match",
                FindingRecord.observed_at_utc >= start,
                FindingRecord.observed_at_utc <= end,
            )
        ).all()
        top_rules = Counter(finding_rules).most_common(10)

        outbox_statuses = self.session.scalars(
            select(NotificationOutboxRecord.status).where(
                NotificationOutboxRecord.tenant_id == self.tenant_id,
            )
        ).all()
        outbox_counts = Counter(outbox_statuses)
        pending_outbox = outbox_counts.get("pending", 0) + outbox_counts.get("retry_scheduled", 0)
        dlq_outbox = outbox_counts.get("dead_lettered", 0)

        health_recs = self.session.scalars(
            select(HealthEventRecord)
            .where(HealthEventRecord.tenant_id == self.tenant_id)
            .order_by(desc(HealthEventRecord.recorded_at_utc))
            .limit(10)
        ).all()
        health_rows = [
            {
                "component": ev.component,
                "status": ev.status,
                "detail_redacted": ev.detail_redacted,
                "recorded_at_utc": ev.recorded_at_utc.isoformat(),
            }
            for ev in health_recs
        ]

        return DailySummaryMetrics(
            window_start_utc=start,
            window_end_utc=end,
            messages_observed=observed,
            messages_analyzed=analyzed,
            messages_partial=partial,
            messages_failed=failed,
            messages_dead_lettered=dead_lettered,
            coverage_ratio=coverage,
            incidents_by_severity=dict(by_sev),
            incidents_by_label=dict(by_label),
            top_matched_rules=top_rules,
            pending_outbox_count=pending_outbox,
            dlq_outbox_count=dlq_outbox,
            recent_health_events=health_rows,
            incident_rows=incident_rows,
        )

    def list_mailboxes_overview(self) -> list[dict[str, Any]]:
        """Return pseudonymized authorized mailboxes, cursor health, and message counts."""
        mailboxes = list(
            self.session.scalars(
                select(MailboxRecord)
                .where(MailboxRecord.tenant_id == self.tenant_id)
                .order_by(MailboxRecord.address_pseudonym.asc())
            )
        )
        cursors = list(
            self.session.scalars(
                select(SyncCursorRecord).where(SyncCursorRecord.tenant_id == self.tenant_id)
            )
        )
        cursor_by_mbx: dict[str, SyncCursorRecord] = {
            c.mailbox_id: c for c in cursors
        }
        msg_rows = self.session.execute(
            select(MessageRefRecord.mailbox_id, MessageRefRecord.status).where(
                MessageRefRecord.tenant_id == self.tenant_id
            )
        ).all()
        counts_by_mbx: dict[str, Counter[str]] = {}
        for mbx_id, st in msg_rows:
            counts_by_mbx.setdefault(mbx_id, Counter())[st] += 1

        results: list[dict[str, Any]] = []
        for mbx in mailboxes:
            cur = cursor_by_mbx.get(mbx.mailbox_id)
            st_counts = counts_by_mbx.get(mbx.mailbox_id, Counter())
            observed = sum(st_counts.values())
            analyzed = st_counts.get("analyzed", 0)
            partial = st_counts.get("partial_limit_exceeded", 0)
            failed = st_counts.get("failed", 0) + st_counts.get("dead_lettered", 0)
            results.append(
                {
                    "mailbox_alias": mbx.address_pseudonym,
                    "mailbox_address": mbx.mailbox_id,
                    "provider": mbx.provider,
                    "folders": list(mbx.folders_json),
                    "is_active": mbx.is_active,
                    "cursor_status": cur.status if cur is not None else "uninitialized",
                    "last_synced_at_utc": (
                        cur.last_synced_at_utc.isoformat() if cur is not None else None
                    ),
                    "observed_count": observed,
                    "analyzed_count": analyzed,
                    "partial_count": partial,
                    "failed_count": failed,
                }
            )
        return results

    def list_incidents(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        classification: str | None = None,
        mailbox_alias: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """List tenant-scoped pseudonymized incidents with optional filters."""
        stmt = (
            select(IncidentRecord, MessageRefRecord, MailboxRecord)
            .join(MessageRefRecord, IncidentRecord.message_ref_id == MessageRefRecord.id)
            .outerjoin(MailboxRecord, MessageRefRecord.mailbox_pk == MailboxRecord.id)
            .where(IncidentRecord.tenant_id == self.tenant_id)
        )
        if severity:
            stmt = stmt.where(IncidentRecord.severity == severity.strip().lower())
        if status:
            stmt = stmt.where(IncidentRecord.status == status.strip().lower())
        if classification:
            stmt = stmt.where(
                IncidentRecord.classification_label == classification.strip().lower()
            )
        if mailbox_alias:
            stmt = stmt.where(MailboxRecord.address_pseudonym == mailbox_alias.strip())

        stmt = stmt.order_by(desc(IncidentRecord.created_at_utc), desc(IncidentRecord.score))
        rows = self.session.execute(stmt).all()
        total = len(rows)
        sliced = rows[offset : offset + limit]

        inc_ids = [inc.id for inc, _, _ in sliced]
        review_by_inc: dict[uuid.UUID, list[ReviewRecord]] = {}
        if inc_ids:
            revs = list(
                self.session.scalars(
                    select(ReviewRecord)
                    .where(
                        ReviewRecord.tenant_id == self.tenant_id,
                        ReviewRecord.incident_id.in_(inc_ids),
                    )
                    .order_by(desc(ReviewRecord.created_at_utc))
                )
            )
            for rev in revs:
                review_by_inc.setdefault(rev.incident_id, []).append(rev)

        items: list[dict[str, Any]] = []
        for inc, msg_ref, mbx in sliced:
            alias = mbx.address_pseudonym if mbx is not None else f"mbx-{msg_ref.mailbox_id[:8]}"
            revs_for_inc = review_by_inc.get(inc.id, [])
            items.append(
                {
                    "incident_id": str(inc.id),
                    "analysis_id": str(inc.analysis_id),
                    "mailbox_alias": alias,
                    "mailbox_address": msg_ref.mailbox_id,
                    "provider": msg_ref.provider,
                    "folder_id": msg_ref.folder_id,
                    "received_at_utc": msg_ref.received_at_utc.isoformat(),
                    "created_at_utc": inc.created_at_utc.isoformat(),
                    "severity": inc.severity,
                    "score": inc.score,
                    "classification_label": inc.classification_label,
                    "status": inc.status,
                    "summary_redacted": inc.summary_redacted,
                    "review_count": len(revs_for_inc),
                    "latest_decision": revs_for_inc[0].decision if revs_for_inc else None,
                }
            )
        return items, total

    def get_incident_detail(self, incident_id: uuid.UUID) -> dict[str, Any] | None:
        """Return full tenant-scoped incident detail without raw mail body or real PII."""
        row = self.session.execute(
            select(IncidentRecord, MessageRefRecord, MailboxRecord, AnalysisRecord)
            .join(MessageRefRecord, IncidentRecord.message_ref_id == MessageRefRecord.id)
            .join(AnalysisRecord, IncidentRecord.analysis_id == AnalysisRecord.id)
            .outerjoin(MailboxRecord, MessageRefRecord.mailbox_pk == MailboxRecord.id)
            .where(
                IncidentRecord.id == incident_id,
                IncidentRecord.tenant_id == self.tenant_id,
            )
        ).first()
        if row is None:
            return None

        inc, msg_ref, mbx, analysis = row
        alias = mbx.address_pseudonym if mbx is not None else f"mbx-{msg_ref.mailbox_id[:8]}"
        findings = self.list_findings_for_analysis(analysis.id)
        reviews = list(
            self.session.scalars(
                select(ReviewRecord)
                .where(
                    ReviewRecord.tenant_id == self.tenant_id,
                    ReviewRecord.incident_id == inc.id,
                )
                .order_by(desc(ReviewRecord.created_at_utc))
            )
        )
        return {
            "incident_id": str(inc.id),
            "analysis_id": str(analysis.id),
            "mailbox_alias": alias,
            "mailbox_address": msg_ref.mailbox_id,
            "provider": msg_ref.provider,
            "folder_id": msg_ref.folder_id,
            "received_at_utc": msg_ref.received_at_utc.isoformat(),
            "created_at_utc": inc.created_at_utc.isoformat(),
            "updated_at_utc": inc.updated_at_utc.isoformat(),
            "severity": inc.severity,
            "score": inc.score,
            "classification_label": inc.classification_label,
            "status": inc.status,
            "summary_redacted": inc.summary_redacted,
            "analysis": {
                "parse_status": analysis.parse_status,
                "parser_version": analysis.parser_version,
                "policy_version": analysis.policy_version,
                "raw_sha256": analysis.raw_sha256,
                "text_sha256": analysis.text_sha256,
                "summary_json": redact_mapping(analysis.summary_json),
                "created_at_utc": analysis.created_at_utc.isoformat(),
            },
            "findings": [
                {
                    "id": str(f.id),
                    "rule_id": f.rule_id,
                    "rule_version": f.rule_version_str,
                    "state": f.state,
                    "weight": f.weight,
                    "confidence": f.confidence,
                    "source": f.source,
                    "observation_redacted": f.observation_redacted,
                    "evidence_redacted": redact_mapping(f.evidence_redacted_json),
                    "observed_at_utc": f.observed_at_utc.isoformat(),
                }
                for f in findings
            ],
            "reviews": [
                {
                    "id": str(r.id),
                    "actor": r.actor,
                    "decision": r.decision,
                    "notes_redacted": r.notes_redacted,
                    "created_at_utc": r.created_at_utc.isoformat(),
                }
                for r in reviews
            ],
        }

    def record_review(
        self,
        *,
        incident_id: uuid.UUID,
        actor: str,
        decision: str,
        notes: str,
        new_status: str,
        correlation_id: str,
    ) -> ReviewRecord:
        """Persist human analyst review, update incident status, and write audit_event."""
        incident = self.get_incident(incident_id)
        if incident is None:
            other = self.session.get(IncidentRecord, incident_id)
            if other is not None:
                raise TenantIsolationError("Cross-tenant incident review denied.")
            raise ValueError("Incident not found for tenant.")

        redacted_notes = redact_sensitive_text(notes)[:1024]
        review = ReviewRecord(
            tenant_id=self.tenant_id,
            incident_id=incident.id,
            actor=actor[:128],
            decision=decision[:32],
            notes_redacted=redacted_notes,
        )
        self.session.add(review)
        incident.status = new_status[:32]
        incident.updated_at_utc = utc_now()

        self.record_audit_event(
            actor=actor,
            action="incident_reviewed",
            object_type="incident",
            object_id=str(incident.id),
            reason=redacted_notes or f"Decision recorded: {decision}",
            outcome=new_status,
            correlation_id=correlation_id,
            metadata={"decision": decision, "new_status": new_status},
        )
        self.session.flush()
        return review

    def get_review_decision_counts(self, *, since_utc: datetime | None = None) -> dict[str, int]:
        """Return counts of analyst review decisions scoped to this tenant."""
        stmt = select(ReviewRecord.decision).where(ReviewRecord.tenant_id == self.tenant_id)
        if since_utc is not None:
            start = (
                since_utc.replace(tzinfo=UTC)
                if since_utc.tzinfo is None
                else since_utc.astimezone(UTC)
            )
            stmt = stmt.where(ReviewRecord.created_at_utc >= start)
        decisions = self.session.scalars(stmt).all()
        return dict(Counter(decisions))

    def list_allowlists(self, *, include_inactive: bool = False) -> list[AllowlistRecord]:
        """List allowlist entries strictly scoped to this tenant."""
        stmt = select(AllowlistRecord).where(AllowlistRecord.tenant_id == self.tenant_id)
        if not include_inactive:
            stmt = stmt.where(AllowlistRecord.is_active.is_(True))
        stmt = stmt.order_by(desc(AllowlistRecord.created_at_utc))
        return list(self.session.scalars(stmt))

    def create_allowlist(
        self,
        *,
        scope_type: str,
        scope_value: str,
        justification: str,
        created_by: str,
        expires_at_utc: datetime,
        correlation_id: str,
    ) -> AllowlistRecord:
        """Create an expiring allowlist entry (never overrides confirmed malware)."""
        exp = (
            expires_at_utc.replace(tzinfo=UTC)
            if expires_at_utc.tzinfo is None
            else expires_at_utc.astimezone(UTC)
        )
        if exp <= utc_now():
            raise ValueError("expires_at_utc must be in the future.")

        clean_val = scope_value.strip().lower()[:256]
        if not clean_val:
            raise ValueError("scope_value must be non-empty.")
        clean_just = redact_sensitive_text(justification.strip())[:512]
        if len(clean_just) < 3:
            raise ValueError("justification must be at least 3 characters.")

        rec = AllowlistRecord(
            tenant_id=self.tenant_id,
            scope_type=scope_type[:32],
            scope_value=clean_val,
            justification=clean_just,
            created_by=created_by[:128],
            expires_at_utc=exp,
            cannot_override_malware=True,
            is_active=True,
        )
        self.session.add(rec)
        self.session.flush()

        self.record_audit_event(
            actor=created_by,
            action="allowlist_created",
            object_type="allowlist",
            object_id=str(rec.id),
            reason=clean_just,
            outcome="active",
            correlation_id=correlation_id,
            metadata={"scope_type": rec.scope_type, "expires_at_utc": exp.isoformat()},
        )
        self.session.flush()
        return rec

    def revoke_allowlist(
        self,
        *,
        allowlist_id: uuid.UUID,
        actor: str,
        reason: str,
        correlation_id: str,
    ) -> AllowlistRecord:
        """Deactivate a tenant-scoped allowlist entry and emit audit trail."""
        rec = self.session.scalar(
            select(AllowlistRecord).where(
                AllowlistRecord.id == allowlist_id,
                AllowlistRecord.tenant_id == self.tenant_id,
            )
        )
        if rec is None:
            other = self.session.get(AllowlistRecord, allowlist_id)
            if other is not None:
                raise TenantIsolationError("Cross-tenant allowlist revocation denied.")
            raise ValueError("Allowlist entry not found for tenant.")

        rec.is_active = False
        self.record_audit_event(
            actor=actor,
            action="allowlist_revoked",
            object_type="allowlist",
            object_id=str(rec.id),
            reason=redact_sensitive_text(reason),
            outcome="revoked",
            correlation_id=correlation_id,
            metadata={"scope_type": rec.scope_type},
        )
        self.session.flush()
        return rec

    def count_ai_calls_since(self, since_utc: datetime) -> int:
        """Count tenant-scoped AI invocations since `since_utc` for daily cap checks."""
        start = (
            since_utc.replace(tzinfo=UTC)
            if since_utc.tzinfo is None
            else since_utc.astimezone(UTC)
        )
        rows = list(
            self.session.scalars(
                select(HealthEventRecord).where(
                    HealthEventRecord.tenant_id == self.tenant_id,
                    HealthEventRecord.component == "ai_analyzer",
                    HealthEventRecord.recorded_at_utc >= start,
                )
            )
        )
        return sum(1 for row in rows if bool((row.metrics_json or {}).get("invoked", False)))

    def get_ai_metrics_summary(
        self,
        *,
        since_utc: datetime,
        until_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Aggregate AI telemetry metrics (tokens, latency, verdicts) for GPU sizing."""
        start = (
            since_utc.replace(tzinfo=UTC)
            if since_utc.tzinfo is None
            else since_utc.astimezone(UTC)
        )
        end = until_utc or utc_now()
        if end.tzinfo is None:
            end = end.replace(tzinfo=UTC)

        rows = list(
            self.session.scalars(
                select(HealthEventRecord)
                .where(
                    HealthEventRecord.tenant_id == self.tenant_id,
                    HealthEventRecord.component == "ai_analyzer",
                    HealthEventRecord.recorded_at_utc >= start,
                    HealthEventRecord.recorded_at_utc <= end,
                )
                .order_by(desc(HealthEventRecord.recorded_at_utc))
            )
        )

        calls_total = 0
        calls_ok = 0
        calls_error = 0
        calls_cascade = 0
        calls_on_demand = 0
        prompt_tokens = 0
        completion_tokens = 0
        total_tokens = 0
        latencies: list[int] = []
        verdict_counts: Counter[str] = Counter()
        last_model: str | None = None
        last_deployment_mode: str | None = None

        for row in rows:
            metrics = row.metrics_json or {}
            if not bool(metrics.get("invoked", False)):
                continue
            calls_total += 1
            if str(metrics.get("status") or "") == "ok":
                calls_ok += 1
            else:
                calls_error += 1
            trigger_mode = str(metrics.get("trigger_mode") or "")
            if trigger_mode == "cascade":
                calls_cascade += 1
            elif trigger_mode == "on_demand":
                calls_on_demand += 1
            p_tok = metrics.get("prompt_tok_count", metrics.get("prompt_tokens"))
            c_tok = metrics.get("completion_tok_count", metrics.get("completion_tokens"))
            t_tok = metrics.get("total_tok_count", metrics.get("total_tokens"))
            if isinstance(p_tok, int) and not isinstance(p_tok, bool):
                prompt_tokens += p_tok
            if isinstance(c_tok, int) and not isinstance(c_tok, bool):
                completion_tokens += c_tok
            if isinstance(t_tok, int) and not isinstance(t_tok, bool):
                total_tokens += t_tok
            lat = metrics.get("latency_ms")
            if isinstance(lat, int) and not isinstance(lat, bool) and lat > 0:
                latencies.append(lat)
            verdict = metrics.get("verdict")
            if isinstance(verdict, str) and verdict:
                verdict_counts[verdict] += 1
            if last_model is None and isinstance(metrics.get("model"), str):
                last_model = str(metrics["model"])
            if last_deployment_mode is None and isinstance(metrics.get("deployment_mode"), str):
                last_deployment_mode = str(metrics["deployment_mode"])

        avg_latency = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
        p95_latency = 0
        if latencies:
            sorted_lat = sorted(latencies)
            p95_idx = min(len(sorted_lat) - 1, max(0, int(0.95 * (len(sorted_lat) - 1))))
            p95_latency = sorted_lat[p95_idx]

        return {
            "calls_total": calls_total,
            "calls_ok": calls_ok,
            "calls_error": calls_error,
            "calls_cascade": calls_cascade,
            "calls_on_demand": calls_on_demand,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": total_tokens,
            "avg_latency_ms": avg_latency,
            "p95_latency_ms": p95_latency,
            "verdict_counts": dict(verdict_counts),
            "last_model": last_model,
            "last_deployment_mode": last_deployment_mode,
        }

    def record_on_demand_ai_assessment(
        self,
        *,
        incident_id: uuid.UUID,
        actor: str,
        ai_finding: RuleFinding,
        ai_result: AiAssessmentResult,
        correlation_id: str,
    ) -> dict[str, Any]:
        """Persist on-demand AI finding & non-downgrading score update, returning detail."""
        incident = self.get_incident(incident_id)
        if incident is None:
            other = self.session.get(IncidentRecord, incident_id)
            if other is not None:
                raise TenantIsolationError("Cross-tenant incident AI assessment denied.")
            raise ValueError("Incident not found for tenant.")

        sev_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}

        prev_ai = list(
            self.session.scalars(
                select(FindingRecord).where(
                    FindingRecord.tenant_id == self.tenant_id,
                    FindingRecord.analysis_id == incident.analysis_id,
                    FindingRecord.rule_id == ai_finding.rule_id,
                )
            )
        )
        if prev_ai:
            stored_base = (prev_ai[0].evidence_redacted_json or {}).get(
                "baseline_deterministic_score"
            )
            if isinstance(stored_base, int):
                baseline_score = max(0, min(100, stored_base))
            else:
                baseline_score = max(0, incident.score - prev_ai[0].weight)
            self.session.execute(
                delete(FindingRecord).where(
                    FindingRecord.tenant_id == self.tenant_id,
                    FindingRecord.analysis_id == incident.analysis_id,
                    FindingRecord.rule_id == ai_finding.rule_id,
                )
            )
        else:
            baseline_score = incident.score

        evidence = dict(ai_finding.evidence_redacted)
        evidence["baseline_deterministic_score"] = baseline_score

        new_finding = FindingRecord(
            tenant_id=self.tenant_id,
            analysis_id=incident.analysis_id,
            rule_id=ai_finding.rule_id,
            rule_version_str=ai_finding.rule_version,
            state=ai_finding.state,
            weight=ai_finding.weight,
            confidence=ai_finding.confidence,
            source=ai_finding.source,
            observation_redacted=redact_sensitive_text(ai_finding.observation_redacted)[:512],
            evidence_redacted_json=redact_mapping(evidence),
            observed_at_utc=ai_finding.observed_at_utc,
        )
        self.session.add(new_finding)

        if ai_result.status == "ok":
            new_score = max(baseline_score, min(100, baseline_score + ai_result.additive_weight))
            incident.score = new_score
            candidate_sev = classify_score(new_score)
            cur_rank = sev_order.get(incident.severity, 0)
            if (
                incident.classification_label not in {"confirmed_malware", "unanalyzable"}
                and sev_order.get(candidate_sev, 0) > cur_rank
            ):
                incident.severity = candidate_sev
            incident.updated_at_utc = utc_now()

        verdict_val = ai_result.output.verdict if ai_result.output is not None else None
        self.record_health_event(
            component="ai_analyzer",
            status="ok" if ai_result.status == "ok" else "degraded",
            detail=(
                f"AI on-demand {ai_result.status}: verdict={verdict_val or 'none'} "
                f"delta=+{ai_result.additive_weight}"
            ),
            metrics={
                "invoked": True,
                "status": ai_result.status,
                "trigger_mode": ai_result.trigger_mode,
                "trigger_reason": ai_result.trigger_reason,
                "deployment_mode": ai_result.deployment_mode,
                "model": ai_result.model,
                "verdict": verdict_val,
                "additive_weight": ai_result.additive_weight,
                "prompt_tok_count": ai_result.prompt_tokens,
                "completion_tok_count": ai_result.completion_tokens,
                "total_tok_count": ai_result.total_tokens,
                "latency_ms": ai_result.latency_ms,
            },
        )
        self.record_audit_event(
            actor=actor,
            action="ai_on_demand_analyzed",
            object_type="incident",
            object_id=str(incident.id),
            reason=(
                f"On-demand AI {ai_result.status}: verdict={verdict_val or 'none'} "
                f"delta=+{ai_result.additive_weight}"
            ),
            outcome=ai_result.status,
            correlation_id=correlation_id,
            metadata={
                "model": ai_result.model,
                "verdict": verdict_val,
                "total_tok_count": ai_result.total_tokens,
            },
        )
        self.session.flush()
        detail = self.get_incident_detail(incident.id)
        if detail is None:
            raise RuntimeError("Incident disappeared after AI assessment update.")
        return detail

    def list_audit_events(self, *, limit: int = 100) -> list[AuditEventRecord]:
        """List recent tenant-scoped redacted audit events."""
        return list(
            self.session.scalars(
                select(AuditEventRecord)
                .where(AuditEventRecord.tenant_id == self.tenant_id)
                .order_by(desc(AuditEventRecord.occurred_at_utc))
                .limit(limit)
            )
        )

    def list_health_events(self, *, limit: int = 100) -> list[HealthEventRecord]:
        """List recent tenant-scoped health telemetry events."""
        return list(
            self.session.scalars(
                select(HealthEventRecord)
                .where(HealthEventRecord.tenant_id == self.tenant_id)
                .order_by(desc(HealthEventRecord.recorded_at_utc))
                .limit(limit)
            )
        )

    def purge_expired_records(
        self,
        *,
        now_utc: datetime | None = None,
        findings_retention_days: int = 90,
        audit_retention_days: int = 180,
        health_retention_days: int = 90,
        outbox_retention_days: int = 90,
        correlation_id: str | None = None,
    ) -> RetentionPurgeReport:
        """Delete expired records strictly scoped to this tenant and emit an audit trail (S10)."""
        for name, days in (
            ("findings_retention_days", findings_retention_days),
            ("audit_retention_days", audit_retention_days),
            ("health_retention_days", health_retention_days),
            ("outbox_retention_days", outbox_retention_days),
        ):
            if days < 1:
                raise ValueError(f"{name} must be >= 1.")

        now = now_utc or utc_now()
        findings_cutoff = now - timedelta(days=findings_retention_days)
        audit_cutoff = now - timedelta(days=audit_retention_days)
        health_cutoff = now - timedelta(days=health_retention_days)
        outbox_cutoff = now - timedelta(days=outbox_retention_days)

        expired_analysis_ids = list(
            self.session.scalars(
                select(AnalysisRecord.id).where(
                    AnalysisRecord.tenant_id == self.tenant_id,
                    AnalysisRecord.created_at_utc < findings_cutoff,
                )
            )
        )

        incidents_deleted = 0
        findings_deleted = 0
        analyses_deleted = 0
        if expired_analysis_ids:
            inc_res = self.session.execute(
                delete(IncidentRecord).where(
                    IncidentRecord.tenant_id == self.tenant_id,
                    IncidentRecord.analysis_id.in_(expired_analysis_ids),
                )
            )
            incidents_deleted += int(getattr(inc_res, "rowcount", 0) or 0)

            fnd_linked_res = self.session.execute(
                delete(FindingRecord).where(
                    FindingRecord.tenant_id == self.tenant_id,
                    FindingRecord.analysis_id.in_(expired_analysis_ids),
                )
            )
            findings_deleted += int(getattr(fnd_linked_res, "rowcount", 0) or 0)

            an_res = self.session.execute(
                delete(AnalysisRecord).where(
                    AnalysisRecord.tenant_id == self.tenant_id,
                    AnalysisRecord.id.in_(expired_analysis_ids),
                )
            )
            analyses_deleted += int(getattr(an_res, "rowcount", 0) or 0)

        fnd_extra_res = self.session.execute(
            delete(FindingRecord).where(
                FindingRecord.tenant_id == self.tenant_id,
                FindingRecord.observed_at_utc < findings_cutoff,
            )
        )
        findings_deleted += int(getattr(fnd_extra_res, "rowcount", 0) or 0)

        health_res = self.session.execute(
            delete(HealthEventRecord).where(
                HealthEventRecord.tenant_id == self.tenant_id,
                HealthEventRecord.recorded_at_utc < health_cutoff,
            )
        )
        health_events_deleted = int(getattr(health_res, "rowcount", 0) or 0)

        outbox_res = self.session.execute(
            delete(NotificationOutboxRecord).where(
                NotificationOutboxRecord.tenant_id == self.tenant_id,
                NotificationOutboxRecord.status.in_(("dispatched", "dead_lettered")),
                NotificationOutboxRecord.updated_at_utc < outbox_cutoff,
            )
        )
        outbox_events_deleted = int(getattr(outbox_res, "rowcount", 0) or 0)

        audit_res = self.session.execute(
            delete(AuditEventRecord).where(
                AuditEventRecord.tenant_id == self.tenant_id,
                AuditEventRecord.occurred_at_utc < audit_cutoff,
            )
        )
        audit_events_deleted = int(getattr(audit_res, "rowcount", 0) or 0)

        self.record_audit_event(
            actor="retention_job",
            action="retention_purge_executed",
            object_type="tenant",
            object_id=self.tenant_id,
            reason="Scheduled tenant retention purge completed.",
            outcome="ok",
            correlation_id=correlation_id or str(uuid.uuid4()),
            metadata={
                "analyses_deleted": analyses_deleted,
                "findings_deleted": findings_deleted,
                "incidents_deleted": incidents_deleted,
                "health_events_deleted": health_events_deleted,
                "outbox_events_deleted": outbox_events_deleted,
                "audit_events_deleted": audit_events_deleted,
            },
        )
        self.session.flush()

        return RetentionPurgeReport(
            analyses_deleted=analyses_deleted,
            findings_deleted=findings_deleted,
            incidents_deleted=incidents_deleted,
            health_events_deleted=health_events_deleted,
            outbox_events_deleted=outbox_events_deleted,
            audit_events_deleted=audit_events_deleted,
            purged_at_utc=now,
        )
