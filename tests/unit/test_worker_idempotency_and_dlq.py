"""Unit tests for worker idempotency, cursor safety, retry/DLQ, outbox, and reconciliation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import select

from apps.worker.processor import MessageJobWorker
from apps.worker.queue import InMemoryJobQueue
from apps.worker.retry import BackoffPolicy
from packages.connectors.base.errors import (
    ConnectorAuthError,
    ConnectorCursorExpiredError,
    ConnectorRateLimitError,
    ConnectorTransientError,
)
from packages.connectors.base.interface import ProviderConnector
from packages.connectors.base.models import (
    AttachmentRef,
    AuthorizedMailbox,
    ConnectorHealth,
    ProviderType,
    RawMessageRef,
    SyncBatch,
    SyncCursor,
)
from packages.storage.base import create_db_engine, create_session_factory
from packages.storage.models import (
    AnalysisRecord,
    AuditEventRecord,
    HealthEventRecord,
    IncidentRecord,
    JobRecord,
    MessageRefRecord,
    NotificationOutboxRecord,
    SyncCursorRecord,
)
from packages.storage.repository import StorageRepository

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "mime"


class _MockConnector(ProviderConnector):
    def __init__(self, mailbox: AuthorizedMailbox) -> None:
        self.mailbox = mailbox
        self.items: list[RawMessageRef] = []
        self.mime_by_id: dict[str, bytes] = {}
        self.sync_error: Exception | None = None
        self.fetch_error: Exception | None = None
        self.next_cursor_token = "cursor-token-v1"

    def list_authorized_mailboxes(self, tenant_id: str) -> list[AuthorizedMailbox]:
        del tenant_id
        return [self.mailbox]

    def initial_sync(
        self,
        mailbox: AuthorizedMailbox,
        cutoff_utc: datetime,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        del mailbox, cutoff_utc, max_items
        if self.sync_error is not None:
            raise self.sync_error
        return SyncBatch(
            items=tuple(self.items),
            next_cursor=SyncCursor(
                provider=self.mailbox.provider,
                tenant_id=self.mailbox.tenant_id,
                mailbox_id=self.mailbox.mailbox_id,
                folder_id="Inbox",
                opaque_token=self.next_cursor_token,
                updated_at_utc=datetime(2026, 11, 27, 13, 0, tzinfo=UTC),
            ),
            has_more=False,
        )

    def sync(
        self,
        mailbox: AuthorizedMailbox,
        cursor: SyncCursor,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        del cursor
        return self.initial_sync(
            mailbox,
            datetime(2026, 11, 27, 0, 0, tzinfo=UTC),
            max_items=max_items,
        )

    def fetch_message_mime(self, message_ref: RawMessageRef, *, max_bytes: int) -> bytes:
        del max_bytes
        if self.fetch_error is not None:
            raise self.fetch_error
        return self.mime_by_id[message_ref.immutable_id]

    def fetch_attachment(self, attachment_ref: AttachmentRef, *, max_bytes: int) -> bytes:
        del attachment_ref, max_bytes
        return b""

    def healthcheck(self, tenant_id: str) -> ConnectorHealth:
        del tenant_id
        return ConnectorHealth(
            provider=self.mailbox.provider,
            healthy=self.sync_error is None,
            checked_at_utc=datetime(2026, 11, 27, 13, 0, tzinfo=UTC),
            status_code="ok" if self.sync_error is None else "error",
        )

    def revoke(self, tenant_id: str) -> bool:
        del tenant_id
        return True


def _setup_worker(
    tmp_path: Path,
    *,
    max_attempts: int = 3,
) -> tuple[MessageJobWorker, object, InMemoryJobQueue]:
    db_url = f"sqlite:///{(tmp_path / 'worker_t12.db').as_posix()}"
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    session_factory = create_session_factory(engine)
    queue = InMemoryJobQueue("tenant-law")
    worker = MessageJobWorker(
        session_factory=session_factory,
        tenant_id="tenant-law",
        queue=queue,
        backoff_policy=BackoffPolicy(
            base_delay_seconds=0.0,
            multiplier=2.0,
            max_delay_seconds=60.0,
            jitter_ratio=0.0,
            max_attempts=max_attempts,
        ),
    )
    return worker, engine, queue


def test_ingest_replay_does_not_duplicate_incidents_or_outbox(tmp_path: Path) -> None:
    worker, engine, queue = _setup_worker(tmp_path)
    mailbox = AuthorizedMailbox(
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-law",
        mailbox_id="mbx-intake",
        address_pseudonym="intake@despacho-prueba.example",
    )
    ref = RawMessageRef(
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-law",
        mailbox_id="mbx-intake",
        folder_id="Inbox",
        immutable_id="msg-04-suspect",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    connector = _MockConnector(mailbox)
    connector.items = [ref]
    connector.mime_by_id["msg-04-suspect"] = (
        FIXTURES_DIR / "04_suspect_lawyer_pattern.eml"
    ).read_bytes()

    cutoff = datetime(2026, 11, 27, 0, 0, tzinfo=UTC)
    assert worker.ingest_sync_batch(connector, mailbox, cutoff_utc=cutoff) == 1
    assert queue.queue_length() == 1
    assert worker.process_next_job(connector, ephemeral_dir=tmp_path / "ephemeral") == "succeeded"

    # Replay the exact same batch a second time
    assert worker.ingest_sync_batch(connector, mailbox, cutoff_utc=cutoff) == 0
    assert worker.process_next_job(connector, ephemeral_dir=tmp_path / "ephemeral") is None

    with worker.session_factory() as session:
        assert len(list(session.scalars(select(MessageRefRecord)))) == 1
        assert len(list(session.scalars(select(JobRecord)))) == 1
        assert len(list(session.scalars(select(AnalysisRecord)))) == 1
        assert len(list(session.scalars(select(IncidentRecord)))) == 1
        assert len(list(session.scalars(select(NotificationOutboxRecord)))) == 1

    # Outbox dispatch succeeds cleanly
    delivered: list[str] = []
    dispatched, failed = worker.dispatch_outbox(lambda ev: delivered.append(ev.event_type))
    assert (dispatched, failed) == (1, 0)
    assert delivered == ["incident_opened"]
    engine.dispose()  # type: ignore[attr-defined]


def test_enqueue_failure_never_advances_sync_cursor(tmp_path: Path) -> None:
    class _FailingQueue(InMemoryJobQueue):
        def enqueue(self, job_id: uuid.UUID) -> None:
            del job_id
            raise RuntimeError("Redis unreachable")

    worker, engine, _ = _setup_worker(tmp_path)
    worker.queue = _FailingQueue("tenant-law")
    mailbox = AuthorizedMailbox(
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-law",
        mailbox_id="mbx-intake",
        address_pseudonym="intake@despacho-prueba.example",
    )
    connector = _MockConnector(mailbox)
    connector.items = [
        RawMessageRef(
            provider=ProviderType.SYNTHETIC,
            tenant_id="tenant-law",
            mailbox_id="mbx-intake",
            folder_id="Inbox",
            immutable_id="msg-no-cursor-advance",
            received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
        )
    ]

    with pytest.raises(RuntimeError, match="Redis unreachable"):
        worker.ingest_sync_batch(
            connector,
            mailbox,
            cutoff_utc=datetime(2026, 11, 27, 0, 0, tzinfo=UTC),
        )

    with worker.session_factory() as session:
        repo = StorageRepository(session, "tenant-law")
        assert (
            repo.get_sync_cursor(
                provider="synthetic",
                mailbox_id="mbx-intake",
                folder_id="Inbox",
            )
            is None
        )
    engine.dispose()  # type: ignore[attr-defined]


def test_connector_errors_retry_after_and_dlq_fail_closed(tmp_path: Path) -> None:
    worker, engine, queue = _setup_worker(tmp_path, max_attempts=2)
    mailbox = AuthorizedMailbox(
        provider=ProviderType.M365,
        tenant_id="tenant-law",
        mailbox_id="mbx-m365",
        address_pseudonym="socio@despacho-prueba.example",
    )
    connector = _MockConnector(mailbox)
    cutoff = datetime(2026, 11, 27, 0, 0, tzinfo=UTC)

    # 1. Disconnected provider (401/403) alerts and records disconnected cursor
    connector.sync_error = ConnectorAuthError("401 invalid token Bearer secret_tok_abc")
    with pytest.raises(ConnectorAuthError):
        worker.ingest_sync_batch(connector, mailbox, cutoff_utc=cutoff)

    # 2. Expired cursor (404/410) marks cursor_expired
    connector.sync_error = ConnectorCursorExpiredError("410 SyncStateNotFound")
    with pytest.raises(ConnectorCursorExpiredError):
        worker.ingest_sync_batch(connector, mailbox, cutoff_utc=cutoff)

    with worker.session_factory() as session:
        cursor = session.scalar(select(SyncCursorRecord))
        assert cursor is not None
        assert cursor.status == "cursor_expired"
        outbox_events = list(session.scalars(select(NotificationOutboxRecord)))
        assert any(ev.event_type == "provider_disconnected" for ev in outbox_events)

    # 3. Rate limit (429) during fetch -> retry_scheduled, then second failure -> dead_lettered
    connector.sync_error = None
    ref = RawMessageRef(
        provider=ProviderType.M365,
        tenant_id="tenant-law",
        mailbox_id="mbx-m365",
        folder_id="Inbox",
        immutable_id="msg-dlq-1",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    connector.items = [ref]
    assert worker.ingest_sync_batch(connector, mailbox, cutoff_utc=cutoff) == 1

    connector.fetch_error = ConnectorRateLimitError("429 throttled", retry_after_seconds=0.0)
    assert worker.process_next_job(connector) == "retry_scheduled"

    connector.fetch_error = ConnectorTransientError("503 upstream failure")
    assert worker.process_next_job(connector, prefer_queue=False) == "dead_lettered"
    assert queue.dlq_length() == 1

    with worker.session_factory() as session:
        msg = session.scalar(
            select(MessageRefRecord).where(MessageRefRecord.immutable_id == "msg-dlq-1")
        )
        job = session.scalar(select(JobRecord))
        assert msg is not None and msg.status == "dead_lettered"
        assert job is not None and job.status == "dead_lettered"
        assert any(
            ev.event_type == "job_dead_lettered"
            for ev in session.scalars(select(NotificationOutboxRecord))
        )
        assert len(list(session.scalars(select(HealthEventRecord)))) >= 3
        assert len(list(session.scalars(select(AuditEventRecord)))) >= 4
    engine.dispose()  # type: ignore[attr-defined]


def test_reconcile_mailbox_enqueues_missing_and_computes_coverage(tmp_path: Path) -> None:
    worker, engine, queue = _setup_worker(tmp_path)
    mailbox = AuthorizedMailbox(
        provider=ProviderType.GMAIL,
        tenant_id="tenant-law",
        mailbox_id="mbx-gmail",
        address_pseudonym="legal@despacho-prueba.example",
    )
    connector = _MockConnector(mailbox)
    raw_ok = (FIXTURES_DIR / "01_legit_es_consulta.eml").read_bytes()
    ref1 = RawMessageRef(
        provider=ProviderType.GMAIL,
        tenant_id="tenant-law",
        mailbox_id="mbx-gmail",
        folder_id="Inbox",
        immutable_id="msg-rec-1",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    ref2 = RawMessageRef(
        provider=ProviderType.GMAIL,
        tenant_id="tenant-law",
        mailbox_id="mbx-gmail",
        folder_id="Inbox",
        immutable_id="msg-rec-2",
        received_at_utc=datetime(2026, 11, 27, 12, 1, tzinfo=UTC),
    )
    connector.items = [ref1]
    connector.mime_by_id["msg-rec-1"] = raw_ok
    connector.mime_by_id["msg-rec-2"] = raw_ok

    cutoff = datetime(2026, 11, 27, 0, 0, tzinfo=UTC)
    worker.ingest_sync_batch(connector, mailbox, cutoff_utc=cutoff)
    assert worker.process_next_job(connector) == "succeeded"

    # Provider later exposes a missed item
    connector.items = [ref1, ref2]
    report = worker.reconcile_mailbox(connector, mailbox, cutoff_utc=cutoff)
    assert report.observed_count == 2
    assert report.already_persisted_count == 1
    assert report.missing_enqueued_count == 1
    assert report.analyzed_count == 1
    assert report.coverage_ratio == 0.5
    assert queue.queue_length() == 1

    assert worker.process_next_job(connector) == "succeeded"
    report2 = worker.reconcile_mailbox(connector, mailbox, cutoff_utc=cutoff)
    assert report2.missing_enqueued_count == 0
    assert report2.analyzed_count == 2
    assert report2.coverage_ratio == 1.0
    engine.dispose()  # type: ignore[attr-defined]
