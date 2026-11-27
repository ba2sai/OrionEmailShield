"""Initial Phase 1 schema (14 core tables for Orion Email Shield).

Revision ID: 0001_initial_phase1_schema
Revises:
Create Date: 2026-11-27 16:35:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_phase1_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "instance_config",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("instance_id", sa.String(length=128), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("environment", sa.String(length=64), nullable=False),
        sa.Column("read_only_mode", sa.Boolean(), nullable=False),
        sa.Column("ai_enabled", sa.Boolean(), nullable=False),
        sa.Column("persist_raw_by_default", sa.Boolean(), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_instance_config"),
        sa.UniqueConstraint("instance_id", name="uq_instance_config_instance_id"),
        sa.UniqueConstraint("tenant_id", name="uq_instance_config_tenant_id"),
    )

    op.create_table(
        "mailbox",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("mailbox_id", sa.String(length=256), nullable=False),
        sa.Column("address_pseudonym", sa.String(length=256), nullable=False),
        sa.Column("folders_json", sa.JSON(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_mailbox"),
        sa.UniqueConstraint("provider", "tenant_id", "mailbox_id", name="uq_mailbox_scope"),
    )
    op.create_index("ix_mailbox_tenant_active", "mailbox", ["tenant_id", "is_active"])

    op.create_table(
        "rule_version",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("description", sa.String(length=512), nullable=False),
        sa.Column("default_weight", sa.Integer(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_rule_version"),
        sa.UniqueConstraint("rule_id", "version", name="uq_rule_version"),
    )

    op.create_table(
        "allowlist",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("scope_type", sa.String(length=32), nullable=False),
        sa.Column("scope_value", sa.String(length=256), nullable=False),
        sa.Column("justification", sa.String(length=512), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("expires_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cannot_override_malware", sa.Boolean(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_allowlist"),
    )
    op.create_index(
        "ix_allowlist_tenant_expiry",
        "allowlist",
        ["tenant_id", "is_active", "expires_at_utc"],
    )

    op.create_table(
        "audit_event",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("occurred_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("object_type", sa.String(length=64), nullable=False),
        sa.Column("object_id", sa.String(length=256), nullable=False),
        sa.Column("reason", sa.String(length=512), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=False),
        sa.Column("metadata_redacted_json", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_audit_event"),
    )
    op.create_index(
        "ix_audit_tenant_time_action",
        "audit_event",
        ["tenant_id", "occurred_at_utc", "action"],
    )

    op.create_table(
        "notification_outbox",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=512), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("aggregate_type", sa.String(length=64), nullable=False),
        sa.Column("aggregate_id", sa.String(length=256), nullable=False),
        sa.Column("payload_redacted_json", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_error_redacted", sa.String(length=512), nullable=True),
        sa.Column("dispatched_at_utc", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_notification_outbox"),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_outbox_idempotency"),
    )
    op.create_index(
        "ix_outbox_due_lookup",
        "notification_outbox",
        ["tenant_id", "status", "next_attempt_at_utc"],
    )

    op.create_table(
        "health_event",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("component", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("detail_redacted", sa.String(length=512), nullable=False),
        sa.Column("metrics_json", sa.JSON(), nullable=False),
        sa.Column("recorded_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_health_event"),
    )
    op.create_index(
        "ix_health_event_tenant_comp_time",
        "health_event",
        ["tenant_id", "component", "recorded_at_utc"],
    )

    op.create_table(
        "sync_cursor",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("mailbox_pk", sa.Uuid(), nullable=True),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("mailbox_id", sa.String(length=256), nullable=False),
        sa.Column("folder_id", sa.String(length=256), nullable=False),
        sa.Column("opaque_token_encrypted", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("last_synced_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["mailbox_pk"],
            ["mailbox.id"],
            name="fk_sync_cursor_mailbox_pk_mailbox",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_sync_cursor"),
        sa.UniqueConstraint(
            "provider",
            "tenant_id",
            "mailbox_id",
            "folder_id",
            name="uq_sync_cursor_scope",
        ),
    )
    op.create_index("ix_sync_cursor_tenant_status", "sync_cursor", ["tenant_id", "status"])

    op.create_table(
        "message_ref",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("mailbox_pk", sa.Uuid(), nullable=True),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("mailbox_id", sa.String(length=256), nullable=False),
        sa.Column("folder_id", sa.String(length=256), nullable=False),
        sa.Column("immutable_id", sa.String(length=512), nullable=False),
        sa.Column("received_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("raw_sha256", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("first_seen_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["mailbox_pk"],
            ["mailbox.id"],
            name="fk_message_ref_mailbox_pk_mailbox",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_message_ref"),
        sa.UniqueConstraint(
            "provider",
            "tenant_id",
            "mailbox_id",
            "immutable_id",
            name="uq_message_ref_identity",
        ),
    )
    op.create_index(
        "ix_message_ref_tenant_status_rcv",
        "message_ref",
        ["tenant_id", "status", "received_at_utc"],
    )

    op.create_table(
        "job",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("message_ref_id", sa.Uuid(), nullable=False),
        sa.Column("job_type", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=512), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("next_run_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("leased_by", sa.String(length=128), nullable=True),
        sa.Column("leased_until_utc", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
        sa.Column("last_error_redacted", sa.String(length=512), nullable=True),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["message_ref_id"],
            ["message_ref.id"],
            name="fk_job_message_ref_id_message_ref",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_job"),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_job_idempotency"),
    )
    op.create_index("ix_job_due_lookup", "job", ["tenant_id", "status", "next_run_at_utc"])

    op.create_table(
        "analysis",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("message_ref_id", sa.Uuid(), nullable=False),
        sa.Column("parser_version", sa.String(length=32), nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("parse_status", sa.String(length=32), nullable=False),
        sa.Column("raw_sha256", sa.String(length=64), nullable=False),
        sa.Column("text_sha256", sa.String(length=64), nullable=True),
        sa.Column("summary_json", sa.JSON(), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["message_ref_id"],
            ["message_ref.id"],
            name="fk_analysis_message_ref_id_message_ref",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_analysis"),
        sa.UniqueConstraint(
            "tenant_id",
            "message_ref_id",
            "parser_version",
            "policy_version",
            name="uq_analysis_message_version",
        ),
    )
    op.create_index("ix_analysis_tenant_created", "analysis", ["tenant_id", "created_at_utc"])

    op.create_table(
        "finding",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("analysis_id", sa.Uuid(), nullable=False),
        sa.Column("rule_version_id", sa.Uuid(), nullable=True),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("rule_version_str", sa.String(length=32), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("weight", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("source", sa.String(length=128), nullable=False),
        sa.Column("observation_redacted", sa.String(length=512), nullable=False),
        sa.Column("evidence_redacted_json", sa.JSON(), nullable=False),
        sa.Column("observed_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analysis.id"],
            name="fk_finding_analysis_id_analysis",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["rule_version_id"],
            ["rule_version.id"],
            name="fk_finding_rule_version_id_rule_version",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_finding"),
    )
    op.create_index("ix_finding_tenant_analysis", "finding", ["tenant_id", "analysis_id"])

    op.create_table(
        "incident",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("message_ref_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_id", sa.Uuid(), nullable=False),
        sa.Column("idempotency_key", sa.String(length=512), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("classification_label", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("summary_redacted", sa.String(length=512), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analysis.id"],
            name="fk_incident_analysis_id_analysis",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["message_ref_id"],
            ["message_ref.id"],
            name="fk_incident_message_ref_id_message_ref",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_incident"),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_incident_idempotency"),
    )
    op.create_index(
        "ix_incident_tenant_status_sev",
        "incident",
        ["tenant_id", "status", "severity", "created_at_utc"],
    )

    op.create_table(
        "review",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("notes_redacted", sa.String(length=1024), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incident.id"],
            name="fk_review_incident_id_incident",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_review"),
    )
    op.create_index("ix_review_tenant_incident", "review", ["tenant_id", "incident_id"])


def downgrade() -> None:
    op.drop_index("ix_review_tenant_incident", table_name="review")
    op.drop_table("review")

    op.drop_index("ix_incident_tenant_status_sev", table_name="incident")
    op.drop_table("incident")

    op.drop_index("ix_finding_tenant_analysis", table_name="finding")
    op.drop_table("finding")

    op.drop_index("ix_analysis_tenant_created", table_name="analysis")
    op.drop_table("analysis")

    op.drop_index("ix_job_due_lookup", table_name="job")
    op.drop_table("job")

    op.drop_index("ix_message_ref_tenant_status_rcv", table_name="message_ref")
    op.drop_table("message_ref")

    op.drop_index("ix_sync_cursor_tenant_status", table_name="sync_cursor")
    op.drop_table("sync_cursor")

    op.drop_index("ix_health_event_tenant_comp_time", table_name="health_event")
    op.drop_table("health_event")

    op.drop_index("ix_outbox_due_lookup", table_name="notification_outbox")
    op.drop_table("notification_outbox")

    op.drop_index("ix_audit_tenant_time_action", table_name="audit_event")
    op.drop_table("audit_event")

    op.drop_index("ix_allowlist_tenant_expiry", table_name="allowlist")
    op.drop_table("allowlist")

    op.drop_table("rule_version")

    op.drop_index("ix_mailbox_tenant_active", table_name="mailbox")
    op.drop_table("mailbox")

    op.drop_table("instance_config")
