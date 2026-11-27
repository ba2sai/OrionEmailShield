"""Frozen Pydantic models for passive RDAP/DNS domain intelligence (T13)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

LookupStatus = Literal[
    "ok",
    "unknown",
    "not_found",
    "timeout",
    "rate_limited",
    "error",
    "skipped_confidential",
    "skipped_non_public",
]


class RdapResult(BaseModel):
    """RDAP registration metadata with explicit source, timestamp, and fail-closed status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    registrable_domain: str = Field(min_length=1, max_length=255)
    status: LookupStatus
    source: str = Field(min_length=1, max_length=128)
    observed_at_utc: datetime
    registered_at_utc: datetime | None = None
    domain_age_days: int | None = Field(default=None, ge=0)
    registrar: str | None = Field(default=None, max_length=256)
    detail_redacted: str = Field(default="", max_length=512)
    from_cache: bool = False


class DnsResult(BaseModel):
    """Passive DNS posture summary (MX, SPF, DMARC) with fail-closed status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    registrable_domain: str = Field(min_length=1, max_length=255)
    status: LookupStatus
    source: str = Field(min_length=1, max_length=128)
    observed_at_utc: datetime
    has_mx: bool | None = None
    has_spf: bool | None = None
    has_dmarc: bool | None = None
    mx_count: int | None = Field(default=None, ge=0)
    detail_redacted: str = Field(default="", max_length=512)
    from_cache: bool = False


class DomainIntelligenceResult(BaseModel):
    """Combined passive RDAP/DNS outcome minimized strictly to the registrable domain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    queried_input_ascii: str = Field(max_length=255)
    registrable_domain: str | None = Field(default=None, max_length=255)
    overall_status: LookupStatus
    observed_at_utc: datetime
    rdap: RdapResult | None = None
    dns: DnsResult | None = None
    skip_reason: str | None = Field(default=None, max_length=256)
