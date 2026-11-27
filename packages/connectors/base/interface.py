"""Abstract read-only ProviderConnector interface (ADR-0001 / S01)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime

from packages.connectors.base.models import (
    AttachmentRef,
    AuthorizedMailbox,
    ConnectorHealth,
    RawMessageRef,
    SyncBatch,
    SyncCursor,
)


class ProviderConnector(ABC):
    """Strictly read-only mail provider contract.

    MVP invariant: No send, write, delete, move, or quarantine methods exist on this interface.
    Tokens and credentials stay encapsulated inside the connector implementation and are never
    exposed to the normalization or rule engine.
    """

    @abstractmethod
    def list_authorized_mailboxes(self, tenant_id: str) -> list[AuthorizedMailbox]:
        """List mailboxes explicitly authorized within the client's dedicated tenant."""

    @abstractmethod
    def initial_sync(
        self,
        mailbox: AuthorizedMailbox,
        cutoff_utc: datetime,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        """Perform bounded initial sync starting from an explicit cutoff timestamp."""

    @abstractmethod
    def sync(
        self,
        mailbox: AuthorizedMailbox,
        cursor: SyncCursor,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        """Fetch incremental changes using a durable opaque cursor."""

    @abstractmethod
    def fetch_message_mime(
        self,
        message_ref: RawMessageRef,
        *,
        max_bytes: int,
    ) -> bytes:
        """Fetch raw RFC 5322 MIME bytes under a strict maximum byte limit."""

    @abstractmethod
    def fetch_attachment(
        self,
        attachment_ref: AttachmentRef,
        *,
        max_bytes: int,
    ) -> bytes:
        """Fetch raw attachment bytes under a strict maximum byte limit."""

    @abstractmethod
    def healthcheck(self, tenant_id: str) -> ConnectorHealth:
        """Verify provider connectivity and credential validity without returning secrets."""

    @abstractmethod
    def revoke(self, tenant_id: str) -> bool:
        """Revoke local connector session/credentials during incident response or offboarding."""
