"""End-to-end bounded M365 PoC cycle runner (sync -> analyze -> alert -> health/TTL)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from apps.worker.processor import MessageJobWorker
from packages.analyzers.scanners import ClamAvScanner, RspamdScanner
from packages.connectors.base.errors import ConnectorCursorExpiredError, ConnectorError
from packages.connectors.base.interface import ProviderConnector
from packages.connectors.base.models import AuthorizedMailbox, SyncCursor
from packages.notifications import CompositeAlertDispatcher
from packages.privacy import purge_expired_ephemeral_files
from packages.privacy.redaction import redact_sensitive_text
from packages.storage import StorageRepository


class PocCycleSummary(BaseModel):
    """Sanitized telemetry summary returned after one PoC execution cycle."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mailboxes_attempted: int
    mailboxes_synced: int
    mailboxes_errored: int
    jobs_enqueued: int
    jobs_processed: int
    jobs_succeeded: int
    jobs_retried: int
    jobs_dead_lettered: int
    outbox_dispatched: int
    outbox_failed: int
    reconciliation_reports: int
    retention_purged: bool
    scanner_health: dict[str, str]


class M365PocRunner:
    """Orchestrates one bounded, fail-closed M365 PoC cycle across authorized mailboxes."""

    def __init__(
        self,
        *,
        worker: MessageJobWorker,
        connector: ProviderConnector,
        mailboxes: tuple[AuthorizedMailbox, ...],
        cutoff_utc: datetime,
        dispatcher: CompositeAlertDispatcher | None = None,
        ephemeral_dir: Path | None = None,
        clamav_scanner: ClamAvScanner | None = None,
        rspamd_scanner: RspamdScanner | None = None,
    ) -> None:
        self.worker = worker
        self.connector = connector
        self.mailboxes = mailboxes
        self.cutoff_utc = cutoff_utc
        self.dispatcher = dispatcher
        self.ephemeral_dir = ephemeral_dir
        self.clamav_scanner = clamav_scanner
        self.rspamd_scanner = rspamd_scanner

    def check_scanner_health(self) -> dict[str, str]:
        """Record ClamAV signature freshness and Rspamd ping health into PostgreSQL."""
        statuses: dict[str, str] = {}
        with self.worker.session_factory() as session:
            repo = StorageRepository(session, self.worker.tenant_id)
            if self.clamav_scanner is not None:
                ver = self.clamav_scanner.check_version()
                if ver.healthy and not ver.signatures_stale:
                    clam_status = "ok"
                    clam_detail = f"clamd ok; db={ver.database_version or 'unknown'}"
                elif ver.healthy and ver.signatures_stale:
                    clam_status = "degraded"
                    clam_detail = f"clamd ok but signatures stale ({ver.detail_redacted})"
                else:
                    clam_status = "error"
                    clam_detail = f"clamd unhealthy ({ver.detail_redacted})"
                statuses["clamav"] = clam_status
                repo.record_health_event(
                    component="clamav",
                    status=clam_status,
                    detail=clam_detail,
                    metrics={"signatures_stale": ver.signatures_stale},
                )

            if self.rspamd_scanner is not None:
                ok = self.rspamd_scanner.healthcheck()
                rsp_status = "ok" if ok else "degraded"
                statuses["rspamd"] = rsp_status
                repo.record_health_event(
                    component="rspamd",
                    status=rsp_status,
                    detail="rspamd /ping ok" if ok else "rspamd /ping failed",
                )
            session.commit()
        return statuses

    def run_cycle(
        self,
        *,
        max_items_per_mailbox: int = 100,
        max_jobs: int = 200,
        run_reconcile: bool = False,
        run_retention_purge: bool = False,
        purge_only: bool = False,
        findings_retention_days: int = 90,
        audit_retention_days: int = 180,
        ephemeral_ttl_hours: float = 24.0,
    ) -> PocCycleSummary:
        """Execute lease reclaim, sync, analysis jobs, outbox delivery, and optional TTL purge."""
        with self.worker.session_factory() as session:
            repo = StorageRepository(session, self.worker.tenant_id)
            repo.reclaim_stale_leases()
            session.commit()

        scanner_health: dict[str, str] = {}
        mailboxes_attempted = 0
        mailboxes_synced = 0
        mailboxes_errored = 0
        jobs_enqueued = 0
        jobs_processed = 0
        jobs_succeeded = 0
        jobs_retried = 0
        jobs_dead_lettered = 0
        reconciliation_reports = 0

        if not purge_only:
            scanner_health = self.check_scanner_health()

            for mailbox in self.mailboxes:
                if not mailbox.is_active:
                    continue
                mailboxes_attempted += 1
                folders = mailbox.folders or ("Inbox",)
                mbx_ok = True

                for folder_id in folders:
                    cursor_obj: SyncCursor | None = None
                    with self.worker.session_factory() as session:
                        repo = StorageRepository(session, self.worker.tenant_id)
                        rec = repo.get_sync_cursor(
                            provider=mailbox.provider.value,
                            mailbox_id=mailbox.mailbox_id,
                            folder_id=folder_id,
                        )
                        if (
                            rec is not None
                            and rec.status == "active"
                            and rec.opaque_token_encrypted
                        ):
                            cursor_obj = SyncCursor(
                                provider=mailbox.provider,
                                tenant_id=mailbox.tenant_id,
                                mailbox_id=mailbox.mailbox_id,
                                folder_id=folder_id,
                                opaque_token=rec.opaque_token_encrypted,
                                updated_at_utc=rec.last_synced_at_utc,
                            )
                        session.commit()

                    try:
                        enqueued = self.worker.ingest_sync_batch(
                            self.connector,
                            mailbox,
                            cutoff_utc=self.cutoff_utc if cursor_obj is None else None,
                            cursor=cursor_obj,
                            folder_id=folder_id,
                            max_items=max_items_per_mailbox,
                        )
                        jobs_enqueued += enqueued
                    except ConnectorCursorExpiredError:
                        fallback_cutoff = max(
                            self.cutoff_utc,
                            datetime.now(UTC) - timedelta(hours=24),
                        )
                        try:
                            enqueued = self.worker.ingest_sync_batch(
                                self.connector,
                                mailbox,
                                cutoff_utc=fallback_cutoff,
                                cursor=None,
                                folder_id=folder_id,
                                max_items=max_items_per_mailbox,
                            )
                            jobs_enqueued += enqueued
                        except ConnectorError as exc:
                            mbx_ok = False
                            self._record_mailbox_sync_error(mailbox.mailbox_id, str(exc))
                    except ConnectorError as exc:
                        mbx_ok = False
                        self._record_mailbox_sync_error(mailbox.mailbox_id, str(exc))

                if mbx_ok:
                    mailboxes_synced += 1
                else:
                    mailboxes_errored += 1

            for _ in range(max_jobs):
                outcome = self.worker.process_next_job(
                    self.connector,
                    ephemeral_dir=self.ephemeral_dir,
                )
                if outcome is None:
                    break
                jobs_processed += 1
                if outcome == "succeeded":
                    jobs_succeeded += 1
                elif outcome == "retry_scheduled":
                    jobs_retried += 1
                elif outcome == "dead_lettered":
                    jobs_dead_lettered += 1

            if run_reconcile:
                for mailbox in self.mailboxes:
                    if not mailbox.is_active:
                        continue
                    try:
                        self.worker.reconcile_mailbox(
                            self.connector,
                            mailbox,
                            cutoff_utc=self.cutoff_utc,
                        )
                        reconciliation_reports += 1
                    except ConnectorError as exc:
                        self._record_mailbox_sync_error(mailbox.mailbox_id, str(exc))

        outbox_dispatched = 0
        outbox_failed = 0
        if self.dispatcher is not None and not purge_only:
            outbox_dispatched, outbox_failed = self.worker.dispatch_outbox(self.dispatcher)

        retention_purged = False
        if run_retention_purge or purge_only:
            with self.worker.session_factory() as session:
                repo = StorageRepository(session, self.worker.tenant_id)
                repo.purge_expired_records(
                    findings_retention_days=findings_retention_days,
                    audit_retention_days=audit_retention_days,
                )
                session.commit()
            if self.ephemeral_dir is not None and self.ephemeral_dir.exists():
                purge_expired_ephemeral_files(
                    self.ephemeral_dir,
                    max_age_hours=ephemeral_ttl_hours,
                )
            retention_purged = True

        return PocCycleSummary(
            mailboxes_attempted=mailboxes_attempted,
            mailboxes_synced=mailboxes_synced,
            mailboxes_errored=mailboxes_errored,
            jobs_enqueued=jobs_enqueued,
            jobs_processed=jobs_processed,
            jobs_succeeded=jobs_succeeded,
            jobs_retried=jobs_retried,
            jobs_dead_lettered=jobs_dead_lettered,
            outbox_dispatched=outbox_dispatched,
            outbox_failed=outbox_failed,
            reconciliation_reports=reconciliation_reports,
            retention_purged=retention_purged,
            scanner_health=scanner_health,
        )

    def _record_mailbox_sync_error(self, mailbox_id: str, detail: str) -> None:
        with self.worker.session_factory() as session:
            repo = StorageRepository(session, self.worker.tenant_id)
            repo.record_health_event(
                component="poc_runner",
                status="error",
                detail=f"Mailbox sync failed: {redact_sensitive_text(detail)}",
                metrics={"mailbox_id": mailbox_id},
            )
            session.commit()
