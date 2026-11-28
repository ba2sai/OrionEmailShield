"""Strict Pydantic v2 models and policy config for domain blacklists (ADR-0010)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

BlacklistSeverity = Literal["high", "medium"]
BlacklistLookupStatus = Literal[
    "listed",
    "not_listed",
    "unknown",
    "timeout",
    "rate_limited",
    "error",
    "skipped_confidential",
    "skipped_non_public",
]


class BlacklistHit(BaseModel):
    """Single explainable blacklist match without secret tokens or PII."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    domain: str = Field(min_length=1, max_length=255)
    registrable_domain: str = Field(min_length=1, max_length=255)
    source: str = Field(min_length=1, max_length=128)
    category: str = Field(min_length=1, max_length=64)
    severity: BlacklistSeverity
    detail_redacted: str = Field(min_length=1, max_length=512)
    observed_at_utc: datetime
    from_cache: bool = False


class DomainBlacklistResult(BaseModel):
    """Aggregated hybrid blacklist evaluation across sender and extracted URL domains."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    checked_domains: tuple[str, ...] = ()
    hits: tuple[BlacklistHit, ...] = ()
    degraded_sources: tuple[str, ...] = ()
    skipped_domains: dict[str, str] = Field(default_factory=dict)
    observed_at_utc: datetime

    @property
    def highest_severity(self) -> BlacklistSeverity | None:
        if any(hit.severity == "high" for hit in self.hits):
            return "high"
        if self.hits:
            return "medium"
        return None

    @property
    def overall_status(self) -> BlacklistLookupStatus:
        if self.hits:
            return "listed"
        if self.degraded_sources:
            return "unknown"
        if self.checked_domains:
            return "not_listed"
        return "skipped_non_public"


class BlacklistPolicy(BaseModel):
    """Bounded configuration for passive DNSBL + zero-leak local threat feeds."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dnsbl_enabled: bool = True
    dnsbl_zones: tuple[str, ...] = ("multi.uribl.com",)
    spamhaus_dqs_key: str | None = Field(default=None, repr=False)
    dnsbl_timeout_seconds: float = Field(default=2.5, ge=0.2, le=15.0)
    positive_ttl_seconds: int = Field(default=3600, ge=30, le=86_400)
    negative_ttl_seconds: int = Field(default=600, ge=30, le=86_400)
    rate_limit_max_requests: int = Field(default=60, ge=1, le=2000)
    rate_limit_window_seconds: float = Field(default=60.0, ge=1.0, le=3600.0)
    max_url_domains_per_message: int = Field(default=5, ge=0, le=25)
    threat_feeds_dir: Path | None = None
    manual_denylist_domains: frozenset[str] = frozenset()
    confidential_domains: frozenset[str] = frozenset()
    protected_domains: frozenset[str] = frozenset()
    allow_reserved_test_domains: bool = False
