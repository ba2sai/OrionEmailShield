"""Provider-neutral connector models (strictly read-only, no secrets exposed)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ProviderType(StrEnum):
    """Supported mail provider identifiers."""

    M365 = "m365"
    GMAIL = "gmail"
    SYNTHETIC = "synthetic"


class AuthorizedMailbox(BaseModel):
    """Authorized mailbox descriptor scoped to a single dedicated tenant."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: ProviderType
    tenant_id: str = Field(min_length=1, max_length=128)
    mailbox_id: str = Field(min_length=1, max_length=256)
    address_pseudonym: str = Field(min_length=1, max_length=256)
    folders: tuple[str, ...] = Field(default=("Inbox",))
    is_active: bool = True


class SyncCursor(BaseModel):
    """Durable opaque synchronization cursor (token masked in string representations)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: ProviderType
    tenant_id: str = Field(min_length=1, max_length=128)
    mailbox_id: str = Field(min_length=1, max_length=256)
    folder_id: str = Field(min_length=1, max_length=256)
    opaque_token: str = Field(min_length=1, repr=False)
    updated_at_utc: datetime

    def __repr__(self) -> str:
        return (
            f"SyncCursor(provider={self.provider!r}, tenant_id={self.tenant_id!r}, "
            f"mailbox_id={self.mailbox_id!r}, folder_id={self.folder_id!r}, "
            "opaque_token='***REDACTED***')"
        )

    def __str__(self) -> str:
        return self.__repr__()


class RawMessageRef(BaseModel):
    """Minimal pointer to an inbound message observed by a connector."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: ProviderType
    tenant_id: str = Field(min_length=1, max_length=128)
    mailbox_id: str = Field(min_length=1, max_length=256)
    folder_id: str = Field(min_length=1, max_length=256)
    immutable_id: str = Field(min_length=1, max_length=512)
    received_at_utc: datetime
    size_bytes_estimate: int | None = Field(default=None, ge=0)


class AttachmentRef(BaseModel):
    """Reference to an external attachment fetchable under strict byte limits."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: ProviderType
    tenant_id: str = Field(min_length=1, max_length=128)
    mailbox_id: str = Field(min_length=1, max_length=256)
    message_immutable_id: str = Field(min_length=1, max_length=512)
    attachment_id: str = Field(min_length=1, max_length=512)
    filename: str | None = Field(default=None, max_length=512)
    content_type: str | None = Field(default=None, max_length=256)
    size_bytes_estimate: int | None = Field(default=None, ge=0)


class SyncBatch(BaseModel):
    """Batch of message references plus optional next opaque cursor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    items: tuple[RawMessageRef, ...] = ()
    next_cursor: SyncCursor | None = None
    has_more: bool = False
    excluded_count: int = Field(default=0, ge=0)


class ConnectorHealth(BaseModel):
    """Sanitized connector health snapshot (no secrets or PII)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: ProviderType
    healthy: bool
    checked_at_utc: datetime
    status_code: str = Field(min_length=1, max_length=64)
    detail: str = Field(default="", max_length=512)
