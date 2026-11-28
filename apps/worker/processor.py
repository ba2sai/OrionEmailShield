"""Idempotent message ingestion, bounded worker execution, DLQ, outbox, and reconciliation."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session, sessionmaker

from apps.worker.queue import JobQueue
from apps.worker.retry import BackoffPolicy, compute_retry_delay
from packages.analyzers.ai import AiTriageService
from packages.analyzers.blacklists import DomainBlacklistService
from packages.analyzers.rdap_dns import DomainIntelService
from packages.analyzers.scanners import ClamAvScanner, RspamdScanner
from packages.connectors.base.errors import (
    ConnectorAuthError,
    ConnectorCursorExpiredError,
    ConnectorError,
    ConnectorLimitExceededError,
    ConnectorRateLimitError,
    ConnectorTransientError,
)
from packages.connectors.base.interface import ProviderConnector
from packages.connectors.base.models import (
    AuthorizedMailbox,
    ProviderType,
    RawMessageRef,
    SyncCursor,
)
from packages.normalization.dto import NormalizedEmailDTO
from packages.normalization.mime_parser import BoundedMimeParser
from packages.privacy.redaction import redact_sensitive_text
from packages.rules import AllowlistEntry, RuleEngine, RuleEvaluationContext
from packages.rules.policy import classify_score
from packages.storage.base import utc_now
from packages.storage.models import NotificationOutboxRecord
from packages.storage.repository import StorageRepository

_RISK_ORDER: dict[str, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


class ReconciliationReport(BaseModel):
    """Coverage and gap summary produced by mailbox reconciliation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: ProviderType
    tenant_id: str
    mailbox_id: str
    observed_count: int = Field(ge=0)
    already_persisted_count: int = Field(ge=0)
    missing_enqueued_count: int = Field(ge=0)
    analyzed_count: int = Field(ge=0)
    failed_or_dlq_count: int = Field(ge=0)
    coverage_ratio: float = Field(ge=0.0, le=1.0)


def _classify_dto_incident(dto: NormalizedEmailDTO) -> tuple[str | None, str]:
    """Derive fail-closed incident severity & classification without false confirmations."""
    high_anomalies = {
        "raw_size_limit_exceeded",
        "mime_parse_exception",
        "archive_suspicious_zip_bomb",
        "archive_unanalyzable_encrypted",
        "archive_error",
    }
    if dto.parse_status == "failed" or any(a in high_anomalies for a in dto.anomalies):
        return "high", "unanalyzable"
    if dto.parse_status == "partial_limit_exceeded":
        return "medium", "unanalyzable"
    if dto.anomalies:
        return "medium", "suspicion"
    return None, "clean_observed"


class MessageJobWorker:
    """Orchestrates durable sync checkpoints, idempotent job processing, DLQ, and reconciliation."""

    POLICY_VERSION = "0.1.0"

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        tenant_id: str,
        queue: JobQueue,
        parser: BoundedMimeParser | None = None,
        backoff_policy: BackoffPolicy | None = None,
        max_mime_bytes: int = 25_000_000,
        domain_intel_service: DomainIntelService | None = None,
        blacklist_service: DomainBlacklistService | None = None,
        rspamd_scanner: RspamdScanner | None = None,
        clamav_scanner: ClamAvScanner | None = None,
        rule_engine: RuleEngine | None = None,
        ai_service: AiTriageService | None = None,
        protected_domains: tuple[str, ...] = (),
    ) -> None:
        self.session_factory = session_factory
        self.tenant_id = tenant_id
        self.queue = queue
        self.parser = parser or BoundedMimeParser()
        self.backoff_policy = backoff_policy or BackoffPolicy()
        self.max_mime_bytes = max_mime_bytes
        self.domain_intel_service = domain_intel_service
        self.blacklist_service = blacklist_service
        self.rspamd_scanner = rspamd_scanner
        self.clamav_scanner = clamav_scanner
        self.rule_engine = rule_engine
        self.ai_service = ai_service
        self.protected_domains = protected_domains

    def ingest_sync_batch(
        self,
        connector: ProviderConnector,
        mailbox: AuthorizedMailbox,
        *,
        cutoff_utc: datetime | None = None,
        cursor: SyncCursor | None = None,
        folder_id: str = "Inbox",
        max_items: int = 100,
    ) -> int:
        """Sync one batch, persist & enqueue durably, and ONLY THEN advance the cursor."""
        correlation_id = str(uuid.uuid4())
        try:
            if cursor is not None:
                batch = connector.sync(mailbox, cursor, max_items=max_items)
            else:
                if cutoff_utc is None:
                    raise ValueError("cutoff_utc is required when cursor is None.")
                batch = connector.initial_sync(mailbox, cutoff_utc, max_items=max_items)
        except ConnectorAuthError as exc:
            with self.session_factory() as session:
                repo = StorageRepository(session, self.tenant_id)
                repo.set_sync_cursor_status(
                    provider=mailbox.provider.value,
                    mailbox_id=mailbox.mailbox_id,
                    folder_id=folder_id,
                    status="disconnected",
                )
                repo.record_health_event(
                    component="connector",
                    status="disconnected",
                    detail=f"Provider auth failure: {exc}",
                    metrics={"provider": mailbox.provider.value, "mailbox_id": mailbox.mailbox_id},
                )
                repo.enqueue_outbox_idempotent(
                    idempotency_key=f"provider_disconnected:{mailbox.provider.value}:{mailbox.mailbox_id}:{correlation_id}",
                    event_type="provider_disconnected",
                    aggregate_type="mailbox",
                    aggregate_id=mailbox.mailbox_id,
                    payload={
                        "provider": mailbox.provider.value,
                        "mailbox_id": mailbox.mailbox_id,
                        "detail": redact_sensitive_text(str(exc)),
                    },
                )
                repo.record_audit_event(
                    actor="worker",
                    action="connector_auth_failed",
                    object_type="mailbox",
                    object_id=mailbox.mailbox_id,
                    reason=str(exc),
                    outcome="disconnected",
                    correlation_id=correlation_id,
                )
                session.commit()
            raise
        except ConnectorCursorExpiredError as exc:
            with self.session_factory() as session:
                repo = StorageRepository(session, self.tenant_id)
                repo.set_sync_cursor_status(
                    provider=mailbox.provider.value,
                    mailbox_id=mailbox.mailbox_id,
                    folder_id=folder_id,
                    status="cursor_expired",
                )
                repo.record_health_event(
                    component="connector",
                    status="degraded",
                    detail=f"Cursor expired; bounded resync required: {exc}",
                    metrics={"provider": mailbox.provider.value, "mailbox_id": mailbox.mailbox_id},
                )
                repo.record_audit_event(
                    actor="worker",
                    action="sync_cursor_expired",
                    object_type="mailbox",
                    object_id=mailbox.mailbox_id,
                    reason=str(exc),
                    outcome="cursor_expired",
                    correlation_id=correlation_id,
                )
                session.commit()
            raise
        except ConnectorRateLimitError as exc:
            with self.session_factory() as session:
                repo = StorageRepository(session, self.tenant_id)
                repo.record_health_event(
                    component="connector",
                    status="degraded",
                    detail=f"Provider throttled (429): {exc}",
                    metrics={"retry_after_seconds": exc.retry_after_seconds},
                )
                session.commit()
            raise

        created_job_ids: list[uuid.UUID] = []
        with self.session_factory() as session:
            repo = StorageRepository(session, self.tenant_id)
            mailbox_rec = repo.upsert_mailbox(
                provider=mailbox.provider.value,
                tenant_id=mailbox.tenant_id,
                mailbox_id=mailbox.mailbox_id,
                address_pseudonym=mailbox.address_pseudonym,
                folders=mailbox.folders,
                is_active=mailbox.is_active,
            )
            for item in batch.items:
                _, job, created_new = repo.register_message_and_job_idempotent(
                    item,
                    max_attempts=self.backoff_policy.max_attempts,
                    mailbox_pk=mailbox_rec.id,
                )
                if created_new or job.status in {"pending", "retry_scheduled"}:
                    created_job_ids.append(job.id)
            session.commit()

        # Enqueue durably BEFORE advancing the sync cursor checkpoint
        for job_id in created_job_ids:
            self.queue.enqueue(job_id)

        if batch.next_cursor is not None:
            with self.session_factory() as session:
                repo = StorageRepository(session, self.tenant_id)
                mailbox_rec = repo.upsert_mailbox(
                    provider=mailbox.provider.value,
                    tenant_id=mailbox.tenant_id,
                    mailbox_id=mailbox.mailbox_id,
                    address_pseudonym=mailbox.address_pseudonym,
                    folders=mailbox.folders,
                    is_active=mailbox.is_active,
                )
                repo.save_sync_cursor(
                    batch.next_cursor,
                    status="active",
                    mailbox_pk=mailbox_rec.id,
                )
                repo.record_audit_event(
                    actor="worker",
                    action="sync_cursor_advanced",
                    object_type="mailbox",
                    object_id=mailbox.mailbox_id,
                    reason=f"Batch persisted and enqueued ({len(batch.items)} observed).",
                    outcome="ok",
                    correlation_id=correlation_id,
                    metadata={"items_observed": len(batch.items), "enqueued": len(created_job_ids)},
                )
                session.commit()

        return len(created_job_ids)

    def process_next_job(
        self,
        connector: ProviderConnector,
        *,
        worker_id: str = "worker-1",
        lease_seconds: int = 300,
        ephemeral_dir: Path | None = None,
        prefer_queue: bool = True,
    ) -> str | None:
        """Dequeue/lease one due job, parse MIME ephemerally, persist analysis, or retry/DLQ."""
        queued_job_id = self.queue.dequeue() if prefer_queue else None
        correlation_id = str(uuid.uuid4())

        with self.session_factory() as session:
            repo = StorageRepository(session, self.tenant_id)
            job = repo.lease_next_due_job(
                worker_id=worker_id,
                lease_seconds=lease_seconds,
                job_id=queued_job_id,
            )
            if job is None and queued_job_id is not None:
                job = repo.lease_next_due_job(
                    worker_id=worker_id,
                    lease_seconds=lease_seconds,
                )
            if job is None:
                session.commit()
                return None

            msg_ref = repo.get_message_ref(job.message_ref_id)
            if msg_ref is None:
                repo.fail_job_with_retry_or_dlq(
                    job,
                    error_code="missing_message_ref",
                    error_detail="Referenced message_ref record does not exist.",
                    retry_delay_seconds=0.0,
                    correlation_id=correlation_id,
                )
                session.commit()
                return "dead_lettered" if job.status == "dead_lettered" else "retry_scheduled"

            raw_ref = RawMessageRef(
                provider=ProviderType(msg_ref.provider),
                tenant_id=msg_ref.tenant_id,
                mailbox_id=msg_ref.mailbox_id,
                folder_id=msg_ref.folder_id,
                immutable_id=msg_ref.immutable_id,
                received_at_utc=msg_ref.received_at_utc,
            )
            session.commit()

        try:
            raw_mime = connector.fetch_message_mime(raw_ref, max_bytes=self.max_mime_bytes)
            dto, proof = self.parser.parse_ephemeral(
                raw_mime,
                provider=raw_ref.provider,
                tenant_id=raw_ref.tenant_id,
                mailbox_id=raw_ref.mailbox_id,
                immutable_id=raw_ref.immutable_id,
                received_at_utc=raw_ref.received_at_utc,
                ephemeral_dir=ephemeral_dir,
            )
            if not proof.verified_absent:
                raise RuntimeError("Ephemeral raw MIME deletion proof failed.")

            msg_status = "analyzed" if dto.parse_status == "ok" else dto.parse_status

            if self.rule_engine is not None:
                primary_domain = (
                    dto.headers.from_addresses[0].domain_ascii
                    if dto.headers.from_addresses
                    else ""
                )
                domain_intel = (
                    self.domain_intel_service.lookup_domain(primary_domain)
                    if self.domain_intel_service is not None and primary_domain
                    else None
                )
                blacklist_res = None
                if self.blacklist_service is not None:
                    candidate_domains: list[str] = []
                    if primary_domain:
                        candidate_domains.append(primary_domain)
                    url_cap = self.blacklist_service.policy.max_url_domains_per_message
                    url_domains: list[str] = []
                    for url_item in dto.extracted_urls:
                        dom = url_item.registrable_domain or url_item.host_ascii
                        if dom and dom not in candidate_domains and dom not in url_domains:
                            url_domains.append(dom)
                        if len(url_domains) >= url_cap:
                            break
                    candidate_domains.extend(url_domains)
                    if candidate_domains:
                        blacklist_res = self.blacklist_service.check_domains(candidate_domains)
                rspamd_res = (
                    self.rspamd_scanner.scan_mime(raw_mime)
                    if self.rspamd_scanner is not None
                    else None
                )
                clam_results = (
                    (self.clamav_scanner.scan_bytes(raw_mime),)
                    if self.clamav_scanner is not None
                    else ()
                )

                with self.session_factory() as session:
                    repo = StorageRepository(session, self.tenant_id)
                    leased_job = repo.get_job(job.id)
                    if leased_job is None:
                        session.commit()
                        return None

                    mailbox_alias = (
                        repo.get_mailbox_pseudonym(
                            provider=raw_ref.provider.value,
                            mailbox_id=raw_ref.mailbox_id,
                        )
                        or f"mbx-{raw_ref.mailbox_id[:8]}"
                    )
                    db_allowlists = repo.list_active_allowlist_entries()
                    allow_entries = tuple(
                        AllowlistEntry(
                            scope_type=entry.scope_type,
                            scope_value=entry.scope_value,
                            justification=entry.justification,
                            expires_at_utc=entry.expires_at_utc,
                        )
                        for entry in db_allowlists
                        if entry.scope_type in {"registrable_domain", "sender_address"}
                    )
                    risk = self.rule_engine.evaluate(
                        RuleEvaluationContext(
                            dto=dto,
                            domain_intel=domain_intel,
                            blacklist_result=blacklist_res,
                            clamav_results=clam_results,
                            rspamd_result=rspamd_res,
                            sender_is_new=None,
                            protected_domains=self.protected_domains,
                            allowlist_entries=allow_entries,
                        )
                    )
                    persisted_findings = list(risk.findings)
                    final_score = risk.score
                    effective_risk_level = risk.risk_level
                    effective_label = risk.classification_label
                    ai_summary_redacted: str | None = None

                    if self.ai_service is not None and self.ai_service.config.enabled:
                        daily_calls = repo.count_ai_calls_since(utc_now() - timedelta(hours=24))
                        ai_result = self.ai_service.evaluate_dto_cascade(
                            dto=dto,
                            risk=risk,
                            daily_calls_used=daily_calls,
                        )
                        if ai_result.status not in {"skipped_disabled", "skipped_not_eligible"}:
                            verdict_val = (
                                ai_result.output.verdict if ai_result.output is not None else None
                            )
                            repo.record_health_event(
                                component="ai_analyzer",
                                status=(
                                    "ok"
                                    if ai_result.status in {"ok", "skipped_daily_cap"}
                                    else "degraded"
                                ),
                                detail=(
                                    f"AI cascade {ai_result.status}: verdict="
                                    f"{verdict_val or 'none'} delta=+{ai_result.additive_weight}"
                                ),
                                metrics={
                                    "invoked": ai_result.status != "skipped_daily_cap",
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
                            repo.record_audit_event(
                                actor="worker",
                                action="ai_triage_executed",
                                object_type="message_ref",
                                object_id=str(msg_ref.id),
                                reason=(
                                    f"{ai_result.trigger_reason} ({ai_result.status}, "
                                    f"delta=+{ai_result.additive_weight})"
                                ),
                                outcome=ai_result.status,
                                policy_version=risk.policy_version,
                                correlation_id=correlation_id,
                                metadata={
                                    "model": ai_result.model,
                                    "verdict": verdict_val,
                                    "total_tok_count": ai_result.total_tokens,
                                },
                            )
                            ai_finding = self.ai_service.build_ai_rule_finding(ai_result)
                            persisted_findings.append(ai_finding)
                            if ai_result.status == "ok" and ai_result.output is not None:
                                final_score = min(100, risk.score + ai_result.additive_weight)
                                candidate_level = classify_score(final_score)
                                if _RISK_ORDER[candidate_level] > _RISK_ORDER[effective_risk_level]:
                                    effective_risk_level = candidate_level
                                if (
                                    effective_label == "low_risk_observed"
                                    and effective_risk_level in {"medium", "high", "critical"}
                                ):
                                    effective_label = "suspicion"
                                ai_summary_redacted = (
                                    f"{ai_result.output.verdict} (+{ai_result.additive_weight}): "
                                    f"{ai_result.output.explanation_es}"
                                )[:220]

                    if effective_label == "confirmed_malware":
                        severity: str | None = "critical"
                    elif effective_label == "unanalyzable":
                        severity = (
                            "medium" if effective_risk_level == "low" else effective_risk_level
                        )
                    elif effective_risk_level in {"medium", "high", "critical"}:
                        severity = effective_risk_level
                    else:
                        severity = None

                    matched_rules = [
                        finding.rule_id
                        for finding in persisted_findings
                        if finding.state == "match" and not finding.suppressed_by_allowlist
                    ]
                    incident_summary = (
                        f"score={final_score} label={effective_label} "
                        f"rules={','.join(matched_rules) or 'none'}"
                    )
                    outbox_extra: dict[str, object] = {
                        "score": final_score,
                        "matched_rules": matched_rules,
                        "mailbox_alias": mailbox_alias,
                        "summary_redacted": incident_summary,
                        "disclaimer": risk.disclaimer,
                    }
                    if ai_summary_redacted:
                        outbox_extra["ai_summary_redacted"] = ai_summary_redacted
                    analysis_rec, _ = repo.record_analysis_and_incident_idempotent(
                        message_ref_id=msg_ref.id,
                        dto=dto,
                        policy_version=risk.policy_version,
                        correlation_id=correlation_id,
                        incident_severity=severity,
                        incident_score=final_score,
                        classification_label=effective_label,
                        incident_summary=incident_summary if severity is not None else None,
                        outbox_extra_payload=outbox_extra if severity is not None else None,
                    )
                    if not repo.list_findings_for_analysis(analysis_rec.id):
                        repo.record_findings(
                            analysis_id=analysis_rec.id,
                            findings=persisted_findings,
                        )
                    repo.mark_job_succeeded(
                        leased_job,
                        message_status=msg_status,
                        raw_sha256=dto.raw_sha256,
                    )
                    session.commit()
                return "succeeded"

            severity, classification = _classify_dto_incident(dto)
            score = 65 if severity == "high" else (35 if severity == "medium" else 0)

            with self.session_factory() as session:
                repo = StorageRepository(session, self.tenant_id)
                leased_job = repo.get_job(job.id)
                if leased_job is None:
                    session.commit()
                    return None
                repo.record_analysis_and_incident_idempotent(
                    message_ref_id=msg_ref.id,
                    dto=dto,
                    policy_version=self.POLICY_VERSION,
                    correlation_id=correlation_id,
                    incident_severity=severity,
                    incident_score=score,
                    classification_label=classification,
                    incident_summary=(
                        f"Parser status={dto.parse_status}; anomalies={','.join(dto.anomalies)}"
                        if severity is not None
                        else None
                    ),
                )
                repo.mark_job_succeeded(
                    leased_job,
                    message_status=msg_status,
                    raw_sha256=dto.raw_sha256,
                )
                session.commit()
            return "succeeded"

        except ConnectorRateLimitError as exc:
            error_code = "rate_limited"
            retry_after = exc.retry_after_seconds
            error_detail = str(exc)
        except ConnectorAuthError as exc:
            error_code = "connector_auth_error"
            retry_after = None
            error_detail = str(exc)
        except ConnectorLimitExceededError as exc:
            error_code = "mime_fetch_limit_exceeded"
            retry_after = None
            error_detail = str(exc)
        except ConnectorTransientError as exc:
            error_code = "connector_transient_error"
            retry_after = None
            error_detail = str(exc)
        except ConnectorError as exc:
            error_code = "connector_error"
            retry_after = None
            error_detail = str(exc)
        except Exception as exc:
            error_code = "worker_processing_error"
            retry_after = None
            error_detail = str(exc)

        with self.session_factory() as session:
            repo = StorageRepository(session, self.tenant_id)
            failed_job = repo.get_job(job.id)
            if failed_job is None:
                session.commit()
                return None

            delay = compute_retry_delay(
                failed_job.attempt_count + 1,
                self.backoff_policy,
                retry_after_seconds=retry_after,
            )
            dead_lettered = repo.fail_job_with_retry_or_dlq(
                failed_job,
                error_code=error_code,
                error_detail=error_detail,
                retry_delay_seconds=delay,
                correlation_id=correlation_id,
            )
            session.commit()

        if dead_lettered:
            self.queue.push_dlq(job.id, reason_code=error_code)
            return "dead_lettered"
        return "retry_scheduled"

    def reconcile_mailbox(
        self,
        connector: ProviderConnector,
        mailbox: AuthorizedMailbox,
        *,
        cutoff_utc: datetime,
        max_items: int = 500,
    ) -> ReconciliationReport:
        """Compare connector-observed messages against DB state and enqueue any gaps."""
        correlation_id = str(uuid.uuid4())
        batch = connector.initial_sync(mailbox, cutoff_utc, max_items=max_items)
        observed_ids = {item.immutable_id for item in batch.items}

        missing_job_ids: list[uuid.UUID] = []
        with self.session_factory() as session:
            repo = StorageRepository(session, self.tenant_id)
            existing_states = repo.get_observed_message_states(
                provider=mailbox.provider.value,
                mailbox_id=mailbox.mailbox_id,
                since_utc=cutoff_utc,
            )
            mailbox_rec = repo.upsert_mailbox(
                provider=mailbox.provider.value,
                tenant_id=mailbox.tenant_id,
                mailbox_id=mailbox.mailbox_id,
                address_pseudonym=mailbox.address_pseudonym,
                folders=mailbox.folders,
                is_active=mailbox.is_active,
            )
            for item in batch.items:
                if item.immutable_id not in existing_states:
                    _, job, _ = repo.register_message_and_job_idempotent(
                        item,
                        max_attempts=self.backoff_policy.max_attempts,
                        mailbox_pk=mailbox_rec.id,
                    )
                    missing_job_ids.append(job.id)

            final_states = repo.get_observed_message_states(
                provider=mailbox.provider.value,
                mailbox_id=mailbox.mailbox_id,
                since_utc=cutoff_utc,
            )
            analyzed_count = sum(
                1
                for mid in observed_ids
                if final_states.get(mid) in {"analyzed", "partial_limit_exceeded"}
            )
            failed_or_dlq_count = sum(
                1
                for mid in observed_ids
                if final_states.get(mid) in {"failed", "dead_lettered"}
            )
            observed_count = len(observed_ids)
            coverage_ratio = (
                round(analyzed_count / observed_count, 4) if observed_count > 0 else 1.0
            )

            if missing_job_ids:
                repo.enqueue_outbox_idempotent(
                    idempotency_key=f"reconcile_gap:{mailbox.mailbox_id}:{cutoff_utc.isoformat()}",
                    event_type="reconciliation_gap",
                    aggregate_type="mailbox",
                    aggregate_id=mailbox.mailbox_id,
                    payload={
                        "mailbox_id": mailbox.mailbox_id,
                        "observed_count": observed_count,
                        "missing_enqueued_count": len(missing_job_ids),
                    },
                )
            repo.record_health_event(
                component="reconciliation",
                status="degraded" if missing_job_ids or failed_or_dlq_count else "ok",
                detail=(
                    f"observed={observed_count} analyzed={analyzed_count} "
                    f"missing={len(missing_job_ids)} failed={failed_or_dlq_count}"
                ),
                metrics={"coverage_ratio": coverage_ratio},
            )
            repo.record_audit_event(
                actor="worker",
                action="mailbox_reconciled",
                object_type="mailbox",
                object_id=mailbox.mailbox_id,
                reason=f"Reconciliation completed with coverage={coverage_ratio}",
                outcome="ok",
                correlation_id=correlation_id,
                metadata={
                    "observed": observed_count,
                    "missing_enqueued": len(missing_job_ids),
                    "analyzed": analyzed_count,
                },
            )
            session.commit()

        for job_id in missing_job_ids:
            self.queue.enqueue(job_id)

        return ReconciliationReport(
            provider=mailbox.provider,
            tenant_id=mailbox.tenant_id,
            mailbox_id=mailbox.mailbox_id,
            observed_count=observed_count,
            already_persisted_count=observed_count - len(missing_job_ids),
            missing_enqueued_count=len(missing_job_ids),
            analyzed_count=analyzed_count,
            failed_or_dlq_count=failed_or_dlq_count,
            coverage_ratio=coverage_ratio,
        )

    def dispatch_outbox(
        self,
        sender_fn: Callable[[NotificationOutboxRecord], object],
        *,
        limit: int = 50,
    ) -> tuple[int, int]:
        """Deliver due sanitized outbox alerts with retry/DLQ on sender failure."""
        dispatched = 0
        failed = 0
        with self.session_factory() as session:
            repo = StorageRepository(session, self.tenant_id)
            events = repo.list_due_outbox(limit=limit)
            for event in events:
                try:
                    sender_fn(event)
                    repo.mark_outbox_dispatched(event)
                    dispatched += 1
                except Exception as exc:
                    delay = compute_retry_delay(event.attempt_count + 1, self.backoff_policy)
                    repo.fail_outbox_with_retry_or_dlq(
                        event,
                        error_detail=str(exc),
                        retry_delay_seconds=delay,
                    )
                    failed += 1
            session.commit()
        return dispatched, failed
