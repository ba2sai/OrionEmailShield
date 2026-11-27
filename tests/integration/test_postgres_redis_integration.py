"""Live PostgreSQL 16 + Redis 7.4 integration tests (enabled when ORION_RUN_INTEGRATION_TESTS=1)."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
import redis
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select

from apps.worker.processor import MessageJobWorker
from apps.worker.queue import RedisJobQueue
from apps.worker.retry import BackoffPolicy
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
from packages.storage.models import AnalysisRecord, IncidentRecord, JobRecord, MessageRefRecord

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "mime"

pytestmark = pytest.mark.integration


class _LiveSyntheticConnector(ProviderConnector):
    def __init__(self, mailbox: AuthorizedMailbox) -> None:
        self.mailbox = mailbox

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
        return SyncBatch(
            items=(
                RawMessageRef(
                    provider=ProviderType.SYNTHETIC,
                    tenant_id="tenant-live-int",
                    mailbox_id="mbx-live-1",
                    folder_id="Inbox",
                    immutable_id="live-msg-04",
                    received_at_utc=datetime(2026, 11, 27, 15, 0, tzinfo=UTC),
                ),
            ),
            next_cursor=SyncCursor(
                provider=ProviderType.SYNTHETIC,
                tenant_id="tenant-live-int",
                mailbox_id="mbx-live-1",
                folder_id="Inbox",
                opaque_token="live-cursor-token",
                updated_at_utc=datetime(2026, 11, 27, 15, 1, tzinfo=UTC),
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
        del message_ref, max_bytes
        return (FIXTURES_DIR / "04_suspect_lawyer_pattern.eml").read_bytes()

    def fetch_attachment(self, attachment_ref: AttachmentRef, *, max_bytes: int) -> bytes:
        del attachment_ref, max_bytes
        return b""

    def healthcheck(self, tenant_id: str) -> ConnectorHealth:
        del tenant_id
        return ConnectorHealth(
            provider=ProviderType.SYNTHETIC,
            healthy=True,
            checked_at_utc=datetime(2026, 11, 27, 15, 1, tzinfo=UTC),
            status_code="ok",
        )

    def revoke(self, tenant_id: str) -> bool:
        del tenant_id
        return True


@pytest.mark.skipif(
    os.environ.get("ORION_RUN_INTEGRATION_TESTS") != "1",
    reason="Set ORION_RUN_INTEGRATION_TESTS=1 with live PostgreSQL and Redis to run.",
)
def test_live_postgres_alembic_and_redis_worker_end_to_end(tmp_path: Path) -> None:
    db_url = os.environ["ORION_DATABASE_URL"]
    redis_url = os.environ["ORION_REDIS_URL"]

    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")

    engine = create_db_engine(db_url)
    assert "notification_outbox" in inspect(engine).get_table_names()

    redis_client = redis.Redis.from_url(redis_url, decode_responses=True)
    queue = RedisJobQueue(redis_client, "tenant-live-int")
    redis_client.delete(queue.jobs_key, queue.dlq_key)
    assert queue.healthcheck() is True

    mailbox = AuthorizedMailbox(
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-live-int",
        mailbox_id="mbx-live-1",
        address_pseudonym="intake@despacho-prueba.example",
    )
    connector = _LiveSyntheticConnector(mailbox)
    worker = MessageJobWorker(
        session_factory=create_session_factory(engine),
        tenant_id="tenant-live-int",
        queue=queue,
        backoff_policy=BackoffPolicy(max_attempts=2, jitter_ratio=0.0),
    )

    cutoff = datetime(2026, 11, 27, 0, 0, tzinfo=UTC)
    assert worker.ingest_sync_batch(connector, mailbox, cutoff_utc=cutoff) == 1
    assert queue.queue_length() == 1

    assert worker.process_next_job(connector, ephemeral_dir=tmp_path / "eph") == "succeeded"
    assert queue.queue_length() == 0

    # Replay batch on live Postgres + Redis should remain idempotent
    assert worker.ingest_sync_batch(connector, mailbox, cutoff_utc=cutoff) == 0

    with worker.session_factory() as session:
        assert len(list(session.scalars(select(MessageRefRecord)))) == 1
        assert len(list(session.scalars(select(JobRecord)))) == 1
        assert len(list(session.scalars(select(AnalysisRecord)))) == 1
        assert len(list(session.scalars(select(IncidentRecord)))) == 1

    report = worker.reconcile_mailbox(connector, mailbox, cutoff_utc=cutoff)
    assert report.coverage_ratio == 1.0
    redis_client.delete(queue.jobs_key, queue.dlq_key)
    engine.dispose()
