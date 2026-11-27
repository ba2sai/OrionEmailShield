"""Unit tests for Alembic migrations (upgrade/downgrade) and StorageRepository idempotency."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select

from packages.connectors.base.models import ProviderType, RawMessageRef
from packages.storage.base import create_db_engine, create_session_factory
from packages.storage.models import JobRecord, MessageRefRecord
from packages.storage.repository import StorageRepository

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_alembic_upgrade_downgrade_upgrade_creates_all_14_tables(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    tables_after_up = set(inspect(engine).get_table_names())
    expected_tables = {
        "instance_config",
        "mailbox",
        "sync_cursor",
        "message_ref",
        "job",
        "rule_version",
        "analysis",
        "finding",
        "incident",
        "review",
        "allowlist",
        "audit_event",
        "notification_outbox",
        "health_event",
        "alembic_version",
    }
    assert expected_tables.issubset(tables_after_up)
    engine.dispose()

    command.downgrade(cfg, "base")
    engine_down = create_db_engine(db_url)
    tables_after_down = set(inspect(engine_down).get_table_names())
    assert "message_ref" not in tables_after_down
    assert "job" not in tables_after_down
    engine_down.dispose()

    command.upgrade(cfg, "head")
    engine_reup = create_db_engine(db_url)
    assert expected_tables.issubset(set(inspect(engine_reup).get_table_names()))
    engine_reup.dispose()


def test_idempotent_registration_and_stale_lease_recovery(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'repo.db').as_posix()}"
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    engine = create_db_engine(db_url)
    session_factory = create_session_factory(engine)
    ref = RawMessageRef(
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-t12",
        mailbox_id="mbx-1",
        folder_id="Inbox",
        immutable_id="imm-replay-1",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )

    with session_factory() as session:
        repo = StorageRepository(session, "tenant-t12")
        m1, j1, created1 = repo.register_message_and_job_idempotent(ref)
        m2, j2, created2 = repo.register_message_and_job_idempotent(ref)
        session.commit()
        assert created1 is True
        assert created2 is False
        assert m1.id == m2.id
        assert j1.id == j2.id

        assert len(list(session.scalars(select(MessageRefRecord)))) == 1
        assert len(list(session.scalars(select(JobRecord)))) == 1

    # Simulate worker crash leaving a stale lease
    t0 = datetime.now(UTC) + timedelta(seconds=1)
    with session_factory() as session:
        repo = StorageRepository(session, "tenant-t12")
        leased = repo.lease_next_due_job(worker_id="crashed-worker", lease_seconds=60, now_utc=t0)
        session.commit()
        assert leased is not None
        assert leased.status == "leased"

    with session_factory() as session:
        repo = StorageRepository(session, "tenant-t12")
        reclaimed = repo.reclaim_stale_leases(now_utc=t0 + timedelta(seconds=61))
        session.commit()
        assert reclaimed == 1

        re_leased = repo.lease_next_due_job(
            worker_id="healthy-worker",
            lease_seconds=60,
            now_utc=t0 + timedelta(seconds=62),
        )
        session.commit()
        assert re_leased is not None
        assert re_leased.id == j1.id
        assert re_leased.leased_by == "healthy-worker"

    engine.dispose()
