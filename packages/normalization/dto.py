"""Provider-neutral NormalizedEmailDTO without persisted raw payloads (P03 / S10)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from packages.connectors.base.models import ProviderType
from packages.normalization.archive_guard import ArchiveInspectionStatus

AuthStatus = Literal[
    "pass",
    "fail",
    "softfail",
    "neutral",
    "none",
    "temperror",
    "permerror",
    "unknown",
]
ParseStatus = Literal["ok", "partial_limit_exceeded", "failed"]


class EmailAddressRef(BaseModel):
    """Normalized email address reference with offline domain metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    display_name: str | None = Field(default=None, max_length=256)
    address: str = Field(min_length=3, max_length=320)
    local_part: str = Field(min_length=1, max_length=128)
    domain_ascii: str = Field(min_length=1, max_length=255)
    domain_unicode: str = Field(min_length=1, max_length=255)
    registrable_domain: str | None = Field(default=None, max_length=255)
    is_idn: bool = False
    has_mixed_scripts: bool = False


class TrustedAuthSummary(BaseModel):
    """Upstream auth summary ONLY from trusted provider metadata (never sender headers)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source: Literal["none", "m365_trusted_metadata", "gmail_trusted_metadata"] = "none"
    spf: AuthStatus = "unknown"
    dkim: AuthStatus = "unknown"
    dmarc: AuthStatus = "unknown"
    detail: str | None = Field(default=None, max_length=256)


class HeaderSummary(BaseModel):
    """Minimized structured header metadata preserving duplicate sender anomalies."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    message_id: str | None = Field(default=None, max_length=512)
    subject: str | None = Field(default=None, max_length=512)
    date_utc: datetime | None = None
    from_addresses: tuple[EmailAddressRef, ...] = ()
    reply_to_addresses: tuple[EmailAddressRef, ...] = ()
    return_path_address: EmailAddressRef | None = None
    to_count: int = Field(default=0, ge=0)
    cc_count: int = Field(default=0, ge=0)
    received_hops_count: int = Field(default=0, ge=0)
    untrusted_auth_headers_observed: tuple[str, ...] = ()


class ExtractedUrl(BaseModel):
    """Sanitized URL metadata (query parameters stripped to avoid storing secret tokens)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scheme: str = Field(min_length=1, max_length=16)
    host_ascii: str = Field(min_length=1, max_length=255)
    registrable_domain: str | None = Field(default=None, max_length=255)
    path_summary: str = Field(default="/", max_length=256)
    is_idn: bool = False
    has_mixed_scripts: bool = False
    had_query_params: bool = False
    had_sensitive_query_keys: bool = False


class AttachmentMetadata(BaseModel):
    """Attachment metadata and SHA-256 hash ONLY (never raw bytes)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    filename: str | None = Field(default=None, max_length=512)
    content_type: str = Field(min_length=1, max_length=256)
    size_bytes: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64)
    is_inline: bool = False
    truncated_or_skipped: bool = False
    archive_inspection_status: ArchiveInspectionStatus = "not_applicable"
    archive_entry_count: int = Field(default=0, ge=0)
    archive_anomalies: tuple[str, ...] = ()


class NormalizedEmailDTO(BaseModel):
    """Provider-neutral normalized email representation (raw never persisted by default)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    parser_version: str = Field(default="0.1.0", min_length=1, max_length=32)
    provider: ProviderType
    tenant_id: str = Field(min_length=1, max_length=128)
    mailbox_id: str = Field(min_length=1, max_length=256)
    immutable_id: str = Field(min_length=1, max_length=512)
    received_at_utc: datetime
    parsed_at_utc: datetime
    raw_size_bytes: int = Field(ge=0)
    raw_sha256: str = Field(min_length=64, max_length=64)
    raw_persisted: Literal[False] = False

    parse_status: ParseStatus
    parts_inspected: int = Field(ge=0)
    max_depth_seen: int = Field(ge=0)
    headers: HeaderSummary
    trusted_upstream_auth: TrustedAuthSummary = Field(default_factory=TrustedAuthSummary)

    text_excerpt: str = Field(default="", max_length=200_000)
    text_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    html_present: bool = False
    blocked_remote_resources_count: int = Field(default=0, ge=0)
    stripped_html_elements_count: int = Field(default=0, ge=0)

    extracted_urls: tuple[ExtractedUrl, ...] = ()
    unique_domains_ascii: tuple[str, ...] = ()
    registrable_domains: tuple[str, ...] = ()
    attachments: tuple[AttachmentMetadata, ...] = ()
    anomalies: tuple[str, ...] = ()
