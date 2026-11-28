"""Versioned rule weights, thresholds, and scoring helpers (T15)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from packages.rules.models import RiskLevel


class RulePolicyConfig(BaseModel):
    """Versioned hypothesis-based rule weights and classification thresholds."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_version: str = "0.1.0-hypothesis"
    recent_domain_max_days: int = Field(default=7, ge=1, le=90)

    weight_recent_domain: int = Field(default=30, ge=0, le=100)
    weight_new_sender: int = Field(default=10, ge=0, le=100)
    weight_lookalike_domain: int = Field(default=20, ge=0, le=100)
    weight_identity_mismatch: int = Field(default=15, ge=0, le=100)
    weight_verified_address_mismatch: int = Field(default=15, ge=0, le=100)
    weight_verified_phone_mismatch: int = Field(default=10, ge=0, le=100)
    weight_financial_social_eng: int = Field(default=20, ge=0, le=100)
    weight_trusted_auth_failure: int = Field(default=20, ge=0, le=100)
    weight_confirmed_malware: int = Field(default=100, ge=0, le=100)
    weight_blacklist_high_risk: int = Field(default=40, ge=0, le=100)
    weight_blacklist_medium_risk: int = Field(default=25, ge=0, le=100)

    medium_threshold: int = Field(default=30, ge=1, le=99)
    high_threshold: int = Field(default=60, ge=1, le=99)
    critical_threshold: int = Field(default=80, ge=1, le=100)


def classify_score(score: int, policy: RulePolicyConfig | None = None) -> RiskLevel:
    """Map bounded 0-100 score onto low/medium/high/critical bands."""
    cfg = policy or RulePolicyConfig()
    if score >= cfg.critical_threshold:
        return "critical"
    if score >= cfg.high_threshold:
        return "high"
    if score >= cfg.medium_threshold:
        return "medium"
    return "low"
