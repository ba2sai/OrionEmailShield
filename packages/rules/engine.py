"""Explainable versioned risk rule engine with correlation deduplication and fail-closed unknown."""

from __future__ import annotations

from datetime import UTC, datetime

from packages.normalization.dto import EmailAddressRef
from packages.privacy.redaction import redact_mapping, redact_sensitive_text
from packages.rules.detectors import detect_financial_social_engineering, detect_lookalike
from packages.rules.models import (
    AllowlistEntry,
    ClassificationLabel,
    RiskEvaluationResult,
    RuleEvaluationContext,
    RuleFinding,
)
from packages.rules.policy import RulePolicyConfig, classify_score


def deduplicate_group_weights(findings: tuple[RuleFinding, ...]) -> int:
    """Sum max weight per correlation_group across active matches, capped at 100."""
    group_max: dict[str, int] = {}
    for finding in findings:
        if finding.state != "match" or finding.suppressed_by_allowlist:
            continue
        prev = group_max.get(finding.correlation_group, 0)
        if finding.weight > prev:
            group_max[finding.correlation_group] = finding.weight
    return min(100, sum(group_max.values()))


def _find_active_allowlist(
    entries: tuple[AllowlistEntry, ...],
    *,
    registrable_domain: str | None,
    sender_address: str | None,
    now_utc: datetime,
) -> AllowlistEntry | None:
    norm_dom = registrable_domain.strip().lower() if registrable_domain else None
    norm_addr = sender_address.strip().lower() if sender_address else None
    for entry in entries:
        expires = (
            entry.expires_at_utc.replace(tzinfo=UTC)
            if entry.expires_at_utc.tzinfo is None
            else entry.expires_at_utc.astimezone(UTC)
        )
        if expires <= now_utc:
            continue
        scope_val = entry.scope_value.strip().lower()
        if entry.scope_type == "registrable_domain" and norm_dom and scope_val == norm_dom:
            return entry
        if entry.scope_type == "sender_address" and norm_addr and scope_val == norm_addr:
            return entry
    return None


class RuleEngine:
    """Deterministic, explainable, privacy-preserving risk rule engine (P04)."""

    RULE_VERSION = "0.1.0"
    _SUPPRESSIBLE_RULES = frozenset(
        {
            "R01_RECENT_DOMAIN",
            "R02_NEW_SENDER",
            "R03_LOOKALIKE_DOMAIN",
            "R04_IDENTITY_MISMATCH",
            "R07_FINANCIAL_SOCIAL_ENG",
        }
    )

    def __init__(self, policy: RulePolicyConfig | None = None) -> None:
        self.policy = policy or RulePolicyConfig()

    def evaluate(self, ctx: RuleEvaluationContext) -> RiskEvaluationResult:
        """Evaluate all explainable rules against normalized email & analyzer outputs."""
        now_utc = ctx.evaluated_at_utc or datetime.now(UTC)
        dto = ctx.dto
        primary_sender: EmailAddressRef | None = (
            dto.headers.from_addresses[0] if dto.headers.from_addresses else None
        )
        primary_domain_ascii = primary_sender.domain_ascii if primary_sender else None
        primary_registrable = (
            (ctx.domain_intel.registrable_domain if ctx.domain_intel else None)
            or (primary_sender.registrable_domain if primary_sender else None)
            or primary_domain_ascii
        )
        active_allow = _find_active_allowlist(
            ctx.allowlist_entries,
            registrable_domain=primary_registrable,
            sender_address=primary_sender.address if primary_sender else None,
            now_utc=now_utc,
        )

        raw_findings: list[RuleFinding] = [
            self._eval_r01_recent_domain(ctx, now_utc),
            self._eval_r02_new_sender(ctx, now_utc),
            self._eval_r03_lookalike(ctx, primary_registrable, primary_sender, now_utc),
            self._eval_r04_identity_mismatch(ctx, now_utc),
            self._eval_r05_verified_address(ctx, now_utc),
            self._eval_r06_verified_phone(ctx, now_utc),
            self._eval_r07_financial_social_eng(ctx, now_utc),
            self._eval_r08_trusted_auth_failure(ctx, now_utc),
            self._eval_r09_confirmed_malware(ctx, now_utc),
            self._eval_r12_domain_blacklist(ctx, now_utc),
        ]
        r10, unanalyzable_degraded = self._eval_r10_unanalyzable(ctx, now_utc)
        raw_findings.append(r10)

        final_findings: list[RuleFinding] = []
        allowlist_applied = False
        for finding in raw_findings:
            if (
                active_allow is not None
                and finding.state == "match"
                and finding.rule_id in self._SUPPRESSIBLE_RULES
            ):
                allowlist_applied = True
                final_findings.append(
                    finding.model_copy(
                        update={
                            "weight": 0,
                            "suppressed_by_allowlist": True,
                            "observation_redacted": redact_sensitive_text(
                                f"{finding.observation_redacted} [suppressed by allowlist]"
                            )[:512],
                        }
                    )
                )
            else:
                final_findings.append(finding)

        findings_tuple = tuple(final_findings)
        score = deduplicate_group_weights(findings_tuple)
        risk_level = classify_score(score, self.policy)

        malware_matched = any(
            f.rule_id == "R09_CONFIRMED_MALWARE" and f.state == "match" for f in findings_tuple
        )
        active_matches = any(
            f.state == "match" and not f.suppressed_by_allowlist for f in findings_tuple
        )
        has_unknown = unanalyzable_degraded or any(
            (
                f.rule_id == "R01_RECENT_DOMAIN"
                and f.state == "unknown"
                and ctx.domain_intel is not None
            )
            for f in findings_tuple
        )

        label: ClassificationLabel
        if malware_matched:
            label = "confirmed_malware"
        elif unanalyzable_degraded:
            label = "unanalyzable"
        elif active_matches or score >= self.policy.medium_threshold:
            label = "suspicion"
        else:
            label = "low_risk_observed"

        return RiskEvaluationResult(
            policy_version=self.policy.policy_version,
            score=score,
            risk_level=risk_level,
            classification_label=label,
            has_unknown_or_unanalyzable=has_unknown,
            allowlist_applied=allowlist_applied,
            evaluated_at_utc=now_utc,
            findings=findings_tuple,
        )

    def _eval_r01_recent_domain(
        self,
        ctx: RuleEvaluationContext,
        now_utc: datetime,
    ) -> RuleFinding:
        rdap = ctx.domain_intel.rdap if ctx.domain_intel is not None else None
        if rdap is None or rdap.status != "ok" or rdap.domain_age_days is None:
            status_note = rdap.status if rdap is not None else "no_rdap_input"
            return RuleFinding(
                rule_id="R01_RECENT_DOMAIN",
                rule_version=self.RULE_VERSION,
                correlation_group="domain_age",
                state="unknown",
                weight=0,
                confidence=0.0,
                source=rdap.source if rdap is not None else "none",
                observed_at_utc=rdap.observed_at_utc if rdap is not None else now_utc,
                observation_redacted=f"Domain registration age unavailable ({status_note}).",
                evidence_redacted={"rdap_status": status_note},
            )

        if rdap.domain_age_days < self.policy.recent_domain_max_days:
            return RuleFinding(
                rule_id="R01_RECENT_DOMAIN",
                rule_version=self.RULE_VERSION,
                correlation_group="domain_age",
                state="match",
                weight=self.policy.weight_recent_domain,
                confidence=0.85,
                source=rdap.source,
                observed_at_utc=rdap.observed_at_utc,
                observation_redacted=(
                    f"Registrable domain age is {rdap.domain_age_days} days "
                    f"(< {self.policy.recent_domain_max_days}d threshold)."
                ),
                evidence_redacted={
                    "registrable_domain": rdap.registrable_domain,
                    "domain_age_days": rdap.domain_age_days,
                },
            )

        return RuleFinding(
            rule_id="R01_RECENT_DOMAIN",
            rule_version=self.RULE_VERSION,
            correlation_group="domain_age",
            state="no_match",
            weight=0,
            confidence=0.85,
            source=rdap.source,
            observed_at_utc=rdap.observed_at_utc,
            observation_redacted=f"Domain age is {rdap.domain_age_days} days (above threshold).",
            evidence_redacted={"domain_age_days": rdap.domain_age_days},
        )

    def _eval_r02_new_sender(
        self,
        ctx: RuleEvaluationContext,
        now_utc: datetime,
    ) -> RuleFinding:
        if ctx.sender_is_new is None:
            return RuleFinding(
                rule_id="R02_NEW_SENDER",
                rule_version=self.RULE_VERSION,
                correlation_group="sender_novelty",
                state="unknown",
                weight=0,
                confidence=0.0,
                source="history_none",
                observed_at_utc=now_utc,
                observation_redacted="Prior sender correspondence baseline not available.",
            )
        if ctx.sender_is_new:
            return RuleFinding(
                rule_id="R02_NEW_SENDER",
                rule_version=self.RULE_VERSION,
                correlation_group="sender_novelty",
                state="match",
                weight=self.policy.weight_new_sender,
                confidence=0.8,
                source="mailbox_history",
                observed_at_utc=now_utc,
                observation_redacted="First observed inbound correspondence from sender.",
            )
        return RuleFinding(
            rule_id="R02_NEW_SENDER",
            rule_version=self.RULE_VERSION,
            correlation_group="sender_novelty",
            state="no_match",
            weight=0,
            confidence=0.8,
            source="mailbox_history",
            observed_at_utc=now_utc,
            observation_redacted="Sender has prior observed correspondence.",
        )

    def _eval_r03_lookalike(
        self,
        ctx: RuleEvaluationContext,
        primary_registrable: str | None,
        primary_sender: EmailAddressRef | None,
        now_utc: datetime,
    ) -> RuleFinding:
        has_mixed = (primary_sender.has_mixed_scripts if primary_sender else False) or (
            "mixed_script_domain_detected" in ctx.dto.anomalies
        )
        candidate = primary_registrable or (primary_sender.domain_ascii if primary_sender else "")
        matched, target, reason = detect_lookalike(
            candidate,
            ctx.protected_domains,
            has_mixed_scripts=has_mixed,
        )
        if not matched and any(u.has_mixed_scripts for u in ctx.dto.extracted_urls):
            matched = True
            reason = "mixed_script_url_homograph"

        if matched:
            return RuleFinding(
                rule_id="R03_LOOKALIKE_DOMAIN",
                rule_version=self.RULE_VERSION,
                correlation_group="domain_impersonation",
                state="match",
                weight=self.policy.weight_lookalike_domain,
                confidence=0.85,
                source="normalization_idna_psl",
                observed_at_utc=now_utc,
                observation_redacted=f"Lookalike or mixed-script domain signal ({reason}).",
                evidence_redacted=redact_mapping({"reason": reason, "target_domain": target}),
            )

        return RuleFinding(
            rule_id="R03_LOOKALIKE_DOMAIN",
            rule_version=self.RULE_VERSION,
            correlation_group="domain_impersonation",
            state="no_match",
            weight=0,
            confidence=0.8,
            source="normalization_idna_psl",
            observed_at_utc=now_utc,
            observation_redacted="No mixed-script or protected-domain lookalike detected.",
        )

    def _eval_r04_identity_mismatch(
        self,
        ctx: RuleEvaluationContext,
        now_utc: datetime,
    ) -> RuleFinding:
        mismatch_anomalies = [
            a
            for a in (
                "reply_to_domain_mismatch",
                "duplicate_from_header",
                "duplicate_reply_to_header",
            )
            if a in ctx.dto.anomalies
        ]
        if mismatch_anomalies:
            return RuleFinding(
                rule_id="R04_IDENTITY_MISMATCH",
                rule_version=self.RULE_VERSION,
                correlation_group="identity_consistency",
                state="match",
                weight=self.policy.weight_identity_mismatch,
                confidence=0.9,
                source="mime_headers",
                observed_at_utc=now_utc,
                observation_redacted=(
                    f"Sender identity / Reply-To discrepancy: {', '.join(mismatch_anomalies)}."
                ),
                evidence_redacted={"anomalies": mismatch_anomalies},
            )

        return RuleFinding(
            rule_id="R04_IDENTITY_MISMATCH",
            rule_version=self.RULE_VERSION,
            correlation_group="identity_consistency",
            state="no_match",
            weight=0,
            confidence=0.9,
            source="mime_headers",
            observed_at_utc=now_utc,
            observation_redacted="No From / Reply-To discrepancy observed.",
        )

    def _eval_r05_verified_address(
        self,
        ctx: RuleEvaluationContext,
        now_utc: datetime,
    ) -> RuleFinding:
        vc = ctx.verified_contact
        if not vc.address_checked:
            return RuleFinding(
                rule_id="R05_VERIFIED_ADDRESS_MISMATCH",
                rule_version=self.RULE_VERSION,
                correlation_group="verified_address",
                state="unknown",
                weight=0,
                confidence=0.0,
                source="none",
                observed_at_utc=now_utc,
                observation_redacted="No independent physical address verification provided.",
            )
        if vc.address_inconsistent:
            return RuleFinding(
                rule_id="R05_VERIFIED_ADDRESS_MISMATCH",
                rule_version=self.RULE_VERSION,
                correlation_group="verified_address",
                state="match",
                weight=self.policy.weight_verified_address_mismatch,
                confidence=0.75,
                source=vc.address_source,
                observed_at_utc=now_utc,
                observation_redacted=(
                    "Verified independent source shows physical address discrepancy."
                ),
                evidence_redacted=redact_mapping({"source": vc.address_source}),
            )
        return RuleFinding(
            rule_id="R05_VERIFIED_ADDRESS_MISMATCH",
            rule_version=self.RULE_VERSION,
            correlation_group="verified_address",
            state="no_match",
            weight=0,
            confidence=0.75,
            source=vc.address_source,
            observed_at_utc=now_utc,
            observation_redacted="Verified physical address is consistent.",
        )

    def _eval_r06_verified_phone(
        self,
        ctx: RuleEvaluationContext,
        now_utc: datetime,
    ) -> RuleFinding:
        vc = ctx.verified_contact
        if not vc.phone_checked:
            return RuleFinding(
                rule_id="R06_VERIFIED_PHONE_MISMATCH",
                rule_version=self.RULE_VERSION,
                correlation_group="verified_phone",
                state="unknown",
                weight=0,
                confidence=0.0,
                source="none",
                observed_at_utc=now_utc,
                observation_redacted="No independent phone directory verification provided.",
            )
        if vc.phone_inconsistent:
            return RuleFinding(
                rule_id="R06_VERIFIED_PHONE_MISMATCH",
                rule_version=self.RULE_VERSION,
                correlation_group="verified_phone",
                state="match",
                weight=self.policy.weight_verified_phone_mismatch,
                confidence=0.75,
                source=vc.phone_source,
                observed_at_utc=now_utc,
                observation_redacted="Verified independent source shows phone discrepancy.",
                evidence_redacted=redact_mapping({"source": vc.phone_source}),
            )
        return RuleFinding(
            rule_id="R06_VERIFIED_PHONE_MISMATCH",
            rule_version=self.RULE_VERSION,
            correlation_group="verified_phone",
            state="no_match",
            weight=0,
            confidence=0.75,
            source=vc.phone_source,
            observed_at_utc=now_utc,
            observation_redacted="Verified phone contact is consistent.",
        )

    def _eval_r07_financial_social_eng(
        self,
        ctx: RuleEvaluationContext,
        now_utc: datetime,
    ) -> RuleFinding:
        matched, cues = detect_financial_social_engineering(
            ctx.dto.headers.subject,
            ctx.dto.text_excerpt,
        )
        if matched:
            return RuleFinding(
                rule_id="R07_FINANCIAL_SOCIAL_ENG",
                rule_version=self.RULE_VERSION,
                correlation_group="social_engineering",
                state="match",
                weight=self.policy.weight_financial_social_eng,
                confidence=0.8,
                source="multilingual_pattern_es_en_pt",
                observed_at_utc=now_utc,
                observation_redacted=(
                    "Suspicious financial/account-change or urgency social-engineering cues."
                ),
                evidence_redacted={"matched_cues": list(cues)},
            )
        return RuleFinding(
            rule_id="R07_FINANCIAL_SOCIAL_ENG",
            rule_version=self.RULE_VERSION,
            correlation_group="social_engineering",
            state="no_match",
            weight=0,
            confidence=0.8,
            source="multilingual_pattern_es_en_pt",
            observed_at_utc=now_utc,
            observation_redacted="No suspicious financial/account-change social-engineering cues.",
        )

    def _eval_r08_trusted_auth_failure(
        self,
        ctx: RuleEvaluationContext,
        now_utc: datetime,
    ) -> RuleFinding:
        # Never trust sender-supplied Authentication-Results headers
        auth = ctx.dto.trusted_upstream_auth
        if auth.source == "none" or (
            auth.spf == "unknown" and auth.dkim == "unknown" and auth.dmarc == "unknown"
        ):
            return RuleFinding(
                rule_id="R08_TRUSTED_AUTH_FAILURE",
                rule_version=self.RULE_VERSION,
                correlation_group="upstream_auth",
                state="unknown",
                weight=0,
                confidence=0.0,
                source=auth.source,
                observed_at_utc=now_utc,
                observation_redacted="Trusted upstream authentication metadata unavailable.",
            )

        failed_mechanisms = [
            mech
            for mech, val in (("spf", auth.spf), ("dkim", auth.dkim), ("dmarc", auth.dmarc))
            if val in {"fail", "softfail", "permerror"}
        ]
        if failed_mechanisms:
            return RuleFinding(
                rule_id="R08_TRUSTED_AUTH_FAILURE",
                rule_version=self.RULE_VERSION,
                correlation_group="upstream_auth",
                state="match",
                weight=self.policy.weight_trusted_auth_failure,
                confidence=0.95,
                source=auth.source,
                observed_at_utc=now_utc,
                observation_redacted=(
                    f"Trusted upstream auth failure: {', '.join(failed_mechanisms)}."
                ),
                evidence_redacted={"failed_mechanisms": failed_mechanisms},
            )

        return RuleFinding(
            rule_id="R08_TRUSTED_AUTH_FAILURE",
            rule_version=self.RULE_VERSION,
            correlation_group="upstream_auth",
            state="no_match",
            weight=0,
            confidence=0.95,
            source=auth.source,
            observed_at_utc=now_utc,
            observation_redacted="Trusted upstream authentication did not fail.",
        )

    def _eval_r09_confirmed_malware(
        self,
        ctx: RuleEvaluationContext,
        now_utc: datetime,
    ) -> RuleFinding:
        confirmed = [r for r in ctx.clamav_results if r.status == "malware_confirmed"]
        if confirmed:
            sigs = [r.signature_name or "unknown_signature" for r in confirmed]
            return RuleFinding(
                rule_id="R09_CONFIRMED_MALWARE",
                rule_version=self.RULE_VERSION,
                correlation_group="malware",
                state="match",
                weight=self.policy.weight_confirmed_malware,
                confidence=1.0,
                source=confirmed[0].source,
                observed_at_utc=confirmed[0].scanned_at_utc,
                observation_redacted=redact_sensitive_text(
                    f"Confirmed malware signature detected: {', '.join(sigs)}"
                )[:512],
                evidence_redacted={
                    "signatures": sigs,
                    "sha256s": [r.payload_sha256 for r in confirmed],
                },
            )
        if not ctx.clamav_results:
            return RuleFinding(
                rule_id="R09_CONFIRMED_MALWARE",
                rule_version=self.RULE_VERSION,
                correlation_group="malware",
                state="unknown",
                weight=0,
                confidence=0.0,
                source="none",
                observed_at_utc=now_utc,
                observation_redacted="ClamAV scan was not executed.",
            )
        return RuleFinding(
            rule_id="R09_CONFIRMED_MALWARE",
            rule_version=self.RULE_VERSION,
            correlation_group="malware",
            state="no_match",
            weight=0,
            confidence=0.95,
            source=ctx.clamav_results[0].source,
            observed_at_utc=ctx.clamav_results[0].scanned_at_utc,
            observation_redacted="No confirmed malware signature detected by ClamAV.",
        )

    def _eval_r10_unanalyzable(
        self,
        ctx: RuleEvaluationContext,
        now_utc: datetime,
    ) -> tuple[RuleFinding, bool]:
        degraded_reasons: list[str] = []
        if ctx.dto.parse_status != "ok":
            degraded_reasons.append(f"mime_parse:{ctx.dto.parse_status}")
        for att in ctx.dto.attachments:
            if att.archive_inspection_status in {
                "unanalyzable_encrypted",
                "suspicious_zip_bomb",
                "limit_exceeded",
                "error",
            }:
                degraded_reasons.append(f"archive:{att.archive_inspection_status}")
        for clam in ctx.clamav_results:
            if clam.status in {
                "unanalyzable_encrypted",
                "unanalyzable_limit_exceeded",
                "timeout",
                "error",
            }:
                degraded_reasons.append(f"clamav:{clam.status}")
        if ctx.rspamd_result is not None and ctx.rspamd_result.status != "ok":
            degraded_reasons.append(f"rspamd:{ctx.rspamd_result.status}")

        if degraded_reasons:
            return (
                RuleFinding(
                    rule_id="R10_UNANALYZABLE_SIGNAL",
                    rule_version=self.RULE_VERSION,
                    correlation_group="observability",
                    state="unknown",
                    weight=0,
                    confidence=0.0,
                    source="pipeline_integrity",
                    observed_at_utc=now_utc,
                    observation_redacted=(
                        "Degraded or unanalyzable artifacts observed: "
                        + ", ".join(degraded_reasons)
                    )[:512],
                    evidence_redacted={"degraded_reasons": degraded_reasons},
                ),
                True,
            )

        return (
            RuleFinding(
                rule_id="R10_UNANALYZABLE_SIGNAL",
                rule_version=self.RULE_VERSION,
                correlation_group="observability",
                state="no_match",
                weight=0,
                confidence=1.0,
                source="pipeline_integrity",
                observed_at_utc=now_utc,
                observation_redacted="All inspected parsers/scanners completed normally.",
            ),
            False,
        )

    def _eval_r12_domain_blacklist(
        self,
        ctx: RuleEvaluationContext,
        now_utc: datetime,
    ) -> RuleFinding:
        bl = ctx.blacklist_result
        if bl is None:
            return RuleFinding(
                rule_id="R12_DOMAIN_BLACKLIST",
                rule_version=self.RULE_VERSION,
                correlation_group="domain_reputation",
                state="unknown",
                weight=0,
                confidence=0.0,
                source="none",
                observed_at_utc=now_utc,
                observation_redacted="Domain blacklist inspection was not executed.",
            )

        if bl.hits:
            is_high = bl.highest_severity == "high"
            weight = (
                self.policy.weight_blacklist_high_risk
                if is_high
                else self.policy.weight_blacklist_medium_risk
            )
            sources = ",".join(sorted({h.source for h in bl.hits}))[:128]
            desc = "; ".join(
                f"{h.domain} -> {h.source} ({h.category})" for h in bl.hits[:5]
            )
            return RuleFinding(
                rule_id="R12_DOMAIN_BLACKLIST",
                rule_version=self.RULE_VERSION,
                correlation_group="domain_reputation",
                state="match",
                weight=weight,
                confidence=0.9 if is_high else 0.7,
                source=sources or "hybrid_blacklist",
                observed_at_utc=bl.observed_at_utc,
                observation_redacted=redact_sensitive_text(
                    f"Domain blacklist hit: {desc}"
                )[:512],
                evidence_redacted=redact_mapping(
                    {
                        "highest_severity": bl.highest_severity,
                        "checked_domains": list(bl.checked_domains),
                        "hits": [
                            {
                                "domain": h.domain,
                                "registrable_domain": h.registrable_domain,
                                "source": h.source,
                                "category": h.category,
                                "severity": h.severity,
                                "from_cache": h.from_cache,
                            }
                            for h in bl.hits[:10]
                        ],
                    }
                ),
            )

        if bl.degraded_sources and not bl.checked_domains:
            src = ",".join(bl.degraded_sources)[:128]
            return RuleFinding(
                rule_id="R12_DOMAIN_BLACKLIST",
                rule_version=self.RULE_VERSION,
                correlation_group="domain_reputation",
                state="unknown",
                weight=0,
                confidence=0.0,
                source=src or "hybrid_blacklist",
                observed_at_utc=bl.observed_at_utc,
                observation_redacted=redact_sensitive_text(
                    f"Blacklist lookup degraded/rate-limited: {', '.join(bl.degraded_sources)}"
                )[:512],
                evidence_redacted={"degraded_sources": list(bl.degraded_sources)},
            )

        if bl.degraded_sources:
            src = ",".join(bl.degraded_sources)[:128]
            return RuleFinding(
                rule_id="R12_DOMAIN_BLACKLIST",
                rule_version=self.RULE_VERSION,
                correlation_group="domain_reputation",
                state="unknown",
                weight=0,
                confidence=0.0,
                source=src,
                observed_at_utc=bl.observed_at_utc,
                observation_redacted=redact_sensitive_text(
                    "Blacklist lookup partially degraded without positive hits: "
                    + ", ".join(bl.degraded_sources)
                )[:512],
                evidence_redacted={
                    "checked_domains": list(bl.checked_domains),
                    "degraded_sources": list(bl.degraded_sources),
                },
            )

        return RuleFinding(
            rule_id="R12_DOMAIN_BLACKLIST",
            rule_version=self.RULE_VERSION,
            correlation_group="domain_reputation",
            state="no_match",
            weight=0,
            confidence=0.85,
            source="hybrid_blacklist",
            observed_at_utc=bl.observed_at_utc,
            observation_redacted=(
                f"Checked {len(bl.checked_domains)} domain(s); zero blacklist matches."
            ),
            evidence_redacted={"checked_domains": list(bl.checked_domains)},
        )
