"""Contract and security tests for the read-only ProviderConnector interface (S01)."""

from __future__ import annotations

from datetime import UTC, datetime

from packages.connectors.base import (
    AttachmentRef,
    AuthorizedMailbox,
    ConnectorHealth,
    ProviderConnector,
    ProviderType,
    RawMessageRef,
    SyncBatch,
    SyncCursor,
)


class _DummyReadOnlyConnector(ProviderConnector):
    def list_authorized_mailboxes(self, tenant_id: str) -> list[AuthorizedMailbox]:
        return [
            AuthorizedMailbox(
                provider=ProviderType.SYNTHETIC,
                tenant_id=tenant_id,
                mailbox_id="mbx-001",
                address_pseudonym="intake@despacho-prueba.example",
            )
        ]

    def initial_sync(
        self,
        mailbox: AuthorizedMailbox,
        cutoff_utc: datetime,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        del cutoff_utc, max_items
        return SyncBatch(
            items=(
                RawMessageRef(
                    provider=mailbox.provider,
                    tenant_id=mailbox.tenant_id,
                    mailbox_id=mailbox.mailbox_id,
                    folder_id="Inbox",
                    immutable_id="imm-1",
                    received_at_utc=datetime(2026, 11, 27, 10, 0, tzinfo=UTC),
                ),
            ),
            next_cursor=SyncCursor(
                provider=mailbox.provider,
                tenant_id=mailbox.tenant_id,
                mailbox_id=mailbox.mailbox_id,
                folder_id="Inbox",
                opaque_token="super-secret-delta-link-token",
                updated_at_utc=datetime(2026, 11, 27, 10, 1, tzinfo=UTC),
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
        del mailbox, max_items
        return SyncBatch(items=(), next_cursor=cursor, has_more=False)

    def fetch_message_mime(self, message_ref: RawMessageRef, *, max_bytes: int) -> bytes:
        del message_ref, max_bytes
        return b"From: sender@firma.example\r\nSubject: Test\r\n\r\nHello"

    def fetch_attachment(self, attachment_ref: AttachmentRef, *, max_bytes: int) -> bytes:
        del attachment_ref, max_bytes
        return b""

    def healthcheck(self, tenant_id: str) -> ConnectorHealth:
        del tenant_id
        return ConnectorHealth(
            provider=ProviderType.SYNTHETIC,
            healthy=True,
            checked_at_utc=datetime(2026, 11, 27, 10, 2, tzinfo=UTC),
            status_code="ok",
        )

    def revoke(self, tenant_id: str) -> bool:
        del tenant_id
        return True


def test_provider_connector_exposes_only_read_only_methods() -> None:
    abstract_methods = set(ProviderConnector.__abstractmethods__)
    expected = {
        "list_authorized_mailboxes",
        "initial_sync",
        "sync",
        "fetch_message_mime",
        "fetch_attachment",
        "healthcheck",
        "revoke",
    }
    assert abstract_methods == expected

    forbidden_substrings = ("send", "delete", "write", "modify", "quarantine", "move", "reply")
    all_public = [name for name in dir(ProviderConnector) if not name.startswith("_")]
    for method_name in all_public:
        assert not any(bad in method_name.lower() for bad in forbidden_substrings)


def test_sync_cursor_masks_opaque_token_in_repr_and_str() -> None:
    secret_token = "https://graph.example/delta?skiptoken=VERY_SECRET_VALUE"
    cursor = SyncCursor(
        provider=ProviderType.M365,
        tenant_id="tenant-1",
        mailbox_id="mbx-1",
        folder_id="Inbox",
        opaque_token=secret_token,
        updated_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    assert secret_token not in repr(cursor)
    assert secret_token not in str(cursor)
    assert "REDACTED" in repr(cursor)


def test_dummy_connector_lifecycle_works() -> None:
    connector = _DummyReadOnlyConnector()
    mailboxes = connector.list_authorized_mailboxes("tenant-alpha")
    assert len(mailboxes) == 1
    batch = connector.initial_sync(mailboxes[0], datetime(2026, 11, 26, 0, 0, tzinfo=UTC))
    assert len(batch.items) == 1
    assert batch.next_cursor is not None
    assert connector.healthcheck("tenant-alpha").healthy is True
    assert connector.revoke("tenant-alpha") is True


def test_connector_rate_limit_error_and_api_safety_switches() -> None:
    import pytest
    from pydantic import ValidationError

    from apps.api.config import ApiSettings
    from packages.connectors.base import ConnectorRateLimitError

    err = ConnectorRateLimitError("throttled", retry_after_seconds=30.0)
    assert err.retry_after_seconds == 30.0

    with pytest.raises(ValidationError):
        ApiSettings(read_only_mode=False)
    with pytest.raises(ValidationError):
        ApiSettings(ai_enabled=True)
    with pytest.raises(ValidationError):
        ApiSettings(persist_raw_by_default=True)

