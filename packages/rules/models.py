"""Pydantic v2 models for explainable, versioned risk rules and scoring (T15)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from packages.analyzers.blacklists.models import DomainBlacklistResult
from packages.analyzers.rdap_dns.models import DomainIntelligenceResult
from packages.analyzers.scanners.models import ClamAvScanResult, RspamdScanResult
from packages.normalization.dto import NormalizedEmailDTO

RuleState = Literal["match", "no_match", "unknown"]
RiskLevel = Literal["low", "medium", "high", "critical"]
ClassificationLabel = Literal[
    "low_risk_observed",
    "suspicion",
    "unanalyzable",
    "confirmed_malware",
]


class VerifiedContactEvidence(BaseModel):
    """Independent verified directory/OSINT mismatch flags (never raw body guesses)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    address_checked: bool = False
    address_inconsistent: bool = False
    address_source: str = Field(default="none", max_length=128)
    phone_checked: bool = False
    phone_inconsistent: bool = False
    phone_source: str = Field(default="none", max_length=128)


class AllowlistEntry(BaseModel):
    """Narrow expiring allowlist rule that can NEVER override confirmed malware."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scope_type: Literal["registrable_domain", "sender_address"]
    scope_value: str = Field(min_length=1, max_length=256)
    justification: str = Field(min_length=3, max_length=512)
    expires_at_utc: datetime
    cannot_override_malware: Literal[True] = True


class RuleEvaluationContext(BaseModel):
    """Immutable inputs supplied to RuleEngine.evaluate."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dto: NormalizedEmailDTO
    domain_intel: DomainIntelligenceResult | None = None
    blacklist_result: DomainBlacklistResult | None = None
    clamav_results: tuple[ClamAvScanResult, ...] = ()
    rspamd_result: RspamdScanResult | None = None
    sender_is_new: bool | None = None
    protected_domains: tuple[str, ...] = ()
    verified_contact: VerifiedContactEvidence = Field(default_factory=VerifiedContactEvidence)
    allowlist_entries: tuple[AllowlistEntry, ...] = ()
    evaluated_at_utc: datetime | None = None


class RuleFinding(BaseModel):
    """Explainable single rule outcome with redacted observation and correlation group."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(min_length=1, max_length=64)
    rule_version: str = Field(min_length=1, max_length=32)
    correlation_group: str = Field(min_length=1, max_length=64)
    state: RuleState
    weight: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    source: str = Field(min_length=1, max_length=128)
    observed_at_utc: datetime
    observation_redacted: str = Field(min_length=1, max_length=512)
    evidence_redacted: dict[str, Any] = Field(default_factory=dict)
    suppressed_by_allowlist: bool = False


class RiskEvaluationResult(BaseModel):
    """Bounded 0-100 risk score, classification label, and deduplicated rule findings."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_version: str = Field(min_length=1, max_length=32)
    score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    classification_label: ClassificationLabel
    has_unknown_or_unanalyzable: bool = False
    allowlist_applied: bool = False
    disclaimer: str = Field(
        default=(
            "Hypothesis-based heuristic risk score; suspicion is not confirmed fraud "
            "and requires human review."
        ),
        max_length=256,
    )
    evaluated_at_utc: datetime
    findings: tuple[RuleFinding, ...]
