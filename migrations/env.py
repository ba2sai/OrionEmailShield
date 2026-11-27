"""Alembic migration environment configured for PostgreSQL and SQLite test parity."""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from packages.storage.base import Base
from packages.storage.models import (  # noqa: F401
    AllowlistRecord,
    AnalysisRecord,
    AuditEventRecord,
    FindingRecord,
    HealthEventRecord,
    IncidentRecord,
    InstanceConfigRecord,
    JobRecord,
    MailboxRecord,
    MessageRefRecord,
    NotificationOutboxRecord,
    ReviewRecord,
    RuleVersionRecord,
    SyncCursorRecord,
)

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_database_url() -> str:
    x_args = context.get_x_argument(as_dictionary=True)
    return (
        x_args.get("db_url")
        or os.environ.get("ORION_DATABASE_URL")
        or os.environ.get("DATABASE_URL")
        or config.get_main_option("sqlalchemy.url")
        or "sqlite:///./tmp/alembic_placeholder.db"
    )


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode without a DBAPI connection."""
    url = _resolve_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=url.startswith("sqlite"),
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode with a DBAPI engine."""
    section = config.get_section(config.config_ini_section, {})
    url = _resolve_database_url()
    section["sqlalchemy.url"] = url

    connectable = engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=url.startswith("sqlite"),
            compare_type=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
