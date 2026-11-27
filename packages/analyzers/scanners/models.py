"""Frozen Pydantic models for isolated ClamAV and Rspamd scanners (T14)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ClamAvStatus = Literal[
    "clean",
    "malware_confirmed",
    "unanalyzable_encrypted",
    "unanalyzable_limit_exceeded",
    "timeout",
    "error",
]

RspamdStatus = Literal["ok", "timeout", "limit_exceeded", "error"]


class ClamAvVersionInfo(BaseModel):
    """ClamAV engine and signature freshness snapshot (S14)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    healthy: bool
    raw_version: str = Field(default="", max_length=256)
    database_version: str | None = Field(default=None, max_length=64)
    database_timestamp_utc: datetime | None = None
    signature_age_hours: float | None = Field(default=None, ge=0.0)
    signatures_stale: bool = True
    checked_at_utc: datetime
    detail_redacted: str = Field(default="", max_length=512)


class ClamAvScanResult(BaseModel):
    """Fail-closed ClamAV scan outcome for a single byte payload."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: ClamAvStatus
    payload_sha256: str = Field(min_length=64, max_length=64)
    payload_size_bytes: int = Field(ge=0)
    signature_name: str | None = Field(default=None, max_length=256)
    is_eicar_test: bool = False
    source: str = Field(min_length=1, max_length=128)
    scanned_at_utc: datetime
    detail_redacted: str = Field(default="", max_length=512)


class RspamdSymbol(BaseModel):
    """Single normalized Rspamd symbol classified as content vs SMTP-dependent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=128)
    score: float
    description: str = Field(default="", max_length=256)
    smtp_dependent: bool = False


class RspamdScanResult(BaseModel):
    """Fail-closed Rspamd post-delivery scanner result."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: RspamdStatus
    payload_sha256: str = Field(min_length=64, max_length=64)
    payload_size_bytes: int = Field(ge=0)
    score: float | None = None
    required_score: float | None = None
    action: str | None = Field(default=None, max_length=64)
    content_symbols: tuple[RspamdSymbol, ...] = ()
    smtp_dependent_symbols: tuple[RspamdSymbol, ...] = ()
    source: str = Field(min_length=1, max_length=128)
    scanned_at_utc: datetime
    detail_redacted: str = Field(default="", max_length=512)
