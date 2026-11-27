"""Security tests for tenant isolation (S02), parameterized SQL (S07), and DB redaction (S03)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import select

from packages.connectors.base.models import ProviderType, RawMessageRef
from packages.storage.base import create_db_engine, create_session_factory
from packages.storage.models import (
    AuditEventRecord,
    HealthEventRecord,
    MessageRefRecord,
    NotificationOutboxRecord,
)
from packages.storage.repository import StorageRepository, TenantIsolationError

REPO_ROOT = Path(__file__).resolve().parents[2]


def _setup_repo_db(tmp_path: Path) -> tuple[object, object]:
    db_url = f"sqlite:///{(tmp_path / 'sec_t12.db').as_posix()}"
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    return engine, create_session_factory(engine)


def test_cross_tenant_write_raises_tenant_isolation_error(tmp_path: Path) -> None:
    engine, session_factory = _setup_repo_db(tmp_path)
    foreign_ref = RawMessageRef(
        provider=ProviderType.M365,
        tenant_id="tenant-beta",
        mailbox_id="mbx-beta",
        folder_id="Inbox",
        immutable_id="imm-1",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )

    with session_factory() as session:  # type: ignore[operator]
        repo = StorageRepository(session, "tenant-alpha")
        with pytest.raises(TenantIsolationError, match="Cross-tenant access denied"):
            repo.register_message_and_job_idempotent(foreign_ref)
    engine.dispose()  # type: ignore[attr-defined]


def test_sqli_strings_are_safely_parameterized_and_secrets_redacted(tmp_path: Path) -> None:
    engine, session_factory = _setup_repo_db(tmp_path)
    sqli_payload = "'; DROP TABLE message_ref; --"
    secret_reason = "Auth error Bearer SECRET_TOKEN_SHOULD_NOT_PERSIST ?access_token=TOPSECRET"

    with session_factory() as session:  # type: ignore[operator]
        repo = StorageRepository(session, "tenant-alpha")
        ref = RawMessageRef(
            provider=ProviderType.SYNTHETIC,
            tenant_id="tenant-alpha",
            mailbox_id="mbx-1",
            folder_id="Inbox",
            immutable_id=sqli_payload,
            received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
        )
        msg, job, _ = repo.register_message_and_job_idempotent(ref)
        repo.fail_job_with_retry_or_dlq(
            job,
            error_code="auth_fail",
            error_detail=secret_reason,
            retry_delay_seconds=10.0,
            correlation_id="corr-sqli-1",
        )
        repo.enqueue_outbox_idempotent(
            idempotency_key="outbox-sec-1",
            event_type="security_test",
            aggregate_type="job",
            aggregate_id=str(job.id),
            payload={"refresh_token": "RAW_REFRESH_SECRET", "note": secret_reason},
        )
        repo.record_health_event(
            component="connector",
            status="error",
            detail=secret_reason,
        )
        session.commit()

        saved_msg = session.scalar(select(MessageRefRecord).where(MessageRefRecord.id == msg.id))
        assert saved_msg is not None
        assert saved_msg.immutable_id == sqli_payload
        assert "SECRET_TOKEN_SHOULD_NOT_PERSIST" not in (job.last_error_redacted or "")
        assert "TOPSECRET" not in (job.last_error_redacted or "")

        audit = session.scalar(select(AuditEventRecord))
        health = session.scalar(select(HealthEventRecord))
        outbox = session.scalar(select(NotificationOutboxRecord))
        assert audit is not None and "SECRET_TOKEN_SHOULD_NOT_PERSIST" not in audit.reason
        assert health is not None and "TOPSECRET" not in health.detail_redacted
        assert outbox is not None
        assert outbox.payload_redacted_json["refresh_token"] == "***REDACTED***"
        assert "SECRET_TOKEN_SHOULD_NOT_PERSIST" not in str(outbox.payload_redacted_json)
    engine.dispose()  # type: ignore[attr-defined]
