"""Local PII, confidential-domain, and prompt-injection scrubber before LLM egress (S08/S10)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from packages.analyzers.ai.models import ScrubbedAiPayload
from packages.normalization.dto import NormalizedEmailDTO
from packages.privacy.redaction import redact_mapping, redact_sensitive_text
from packages.rules.models import RiskEvaluationResult

_EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b")
_URL_QUERY_OR_FRAG_RE = re.compile(r"(?i)(https?://[^\s?\"'<>]+)(\?[^\s\"'<>]*)?(#[^\s\"'<>]*)?")
_IBAN_RE = re.compile(r"(?i)\b[A-Z]{2}\d{2}[A-Z0-9]{10,28}\b")
_LONG_DIGITS_RE = re.compile(r"\b(?:\d[ -]?){13,19}\d\b")
_GOV_ID_RE = re.compile(
    r"(?i)\b(?:\d{1,2}-\d{3,4}-\d{4,6}|(?:RUC|NIT|DPI|CEDULA)[:\s]*[A-Z0-9.\-]{5,20})\b"
)
_PHONE_RE = re.compile(r"(?:\+\d{1,3}[\s.\-]?)?(?:\(\d{2,4}\)[\s.\-]?)?\d{3,4}[\s.\-]\d{4}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_UNTRUSTED_TAG_RE = re.compile(
    r"(?i)</?\s*(?:untrusted_email_excerpt|untrusted_subject|system|assistant|developer)\b[^>]*>"
)


def _replace_domains(
    text: str,
    domains: frozenset[str],
    placeholder: str,
) -> tuple[str, int]:
    total = 0
    out = text
    for domain in sorted((d.strip().lower() for d in domains if d.strip()), key=len, reverse=True):
        pattern = re.compile(rf"(?i)\b(?:[a-z0-9\-]+\.)*{re.escape(domain)}\b")
        out, count = pattern.subn(placeholder, out)
        total += count
    return out, total


def scrub_text_for_ai(
    text: str,
    *,
    confidential_domains: frozenset[str] = frozenset(),
    protected_domains: frozenset[str] = frozenset(),
    max_chars: int = 1500,
) -> tuple[str, dict[str, int]]:
    """Scrub secrets, emails, confidential domains, IDs, financial numbers, and tags."""
    counts: dict[str, int] = {}
    if not text:
        return "", counts

    cleaned = redact_sensitive_text(text)

    cleaned, n_tags = _UNTRUSTED_TAG_RE.subn("[TAG_STRIPPED]", cleaned)
    if n_tags:
        counts["spoofed_tags"] = n_tags

    def _scrub_url(match: re.Match[str]) -> str:
        base = match.group(1)
        has_q = bool(match.group(2))
        has_f = bool(match.group(3))
        if has_q or has_f:
            counts["url_queries"] = counts.get("url_queries", 0) + 1
            return f"{base}?[QUERY_REDACTED]"
        return base

    cleaned = _URL_QUERY_OR_FRAG_RE.sub(_scrub_url, cleaned)

    cleaned, n_emails = _EMAIL_RE.subn("[EMAIL]", cleaned)
    if n_emails:
        counts["emails"] = n_emails

    cleaned, n_conf = _replace_domains(cleaned, confidential_domains, "[CONFIDENTIAL_DOMAIN]")
    if n_conf:
        counts["confidential_domains"] = n_conf

    cleaned, n_prot = _replace_domains(cleaned, protected_domains, "[INTERNAL_DOMAIN]")
    if n_prot:
        counts["protected_domains"] = n_prot

    cleaned, n_iban = _IBAN_RE.subn("[FINANCIAL_ACCOUNT]", cleaned)
    cleaned, n_acct = _LONG_DIGITS_RE.subn("[FINANCIAL_ACCOUNT]", cleaned)
    if n_iban + n_acct:
        counts["financial_accounts"] = n_iban + n_acct

    cleaned, n_gov = _GOV_ID_RE.subn("[GOV_ID]", cleaned)
    if n_gov:
        counts["gov_ids"] = n_gov

    cleaned, n_phone = _PHONE_RE.subn("[PHONE]", cleaned)
    if n_phone:
        counts["phones"] = n_phone

    cleaned, n_ip = _IPV4_RE.subn("[IP_ADDR]", cleaned)
    if n_ip:
        counts["ipv4s"] = n_ip

    collapsed = " ".join(cleaned.split())
    return collapsed[:max_chars], counts


def _merge_counts(*items: dict[str, int]) -> dict[str, int]:
    merged: dict[str, int] = {}
    for mapping in items:
        for k, v in mapping.items():
            merged[k] = merged.get(k, 0) + v
    return merged


def _classify_domain_tag(
    domain: str | None,
    *,
    confidential_domains: frozenset[str],
    protected_domains: frozenset[str],
) -> str | None:
    if not domain:
        return None
    norm = domain.strip().lower()
    if norm in confidential_domains:
        return "[CONFIDENTIAL_DOMAIN]"
    if norm in protected_domains:
        return "[INTERNAL_DOMAIN]"
    return norm


def build_scrubbed_payload_from_dto(
    dto: NormalizedEmailDTO,
    risk: RiskEvaluationResult,
    *,
    confidential_domains: frozenset[str] = frozenset(),
    protected_domains: frozenset[str] = frozenset(),
    max_excerpt_chars: int = 1500,
) -> ScrubbedAiPayload:
    """Construct scrubbed prompt payload from in-memory DTO + deterministic findings."""
    subject_scrubbed, sub_counts = scrub_text_for_ai(
        dto.headers.subject or "",
        confidential_domains=confidential_domains,
        protected_domains=protected_domains,
        max_chars=240,
    )
    excerpt_scrubbed, exc_counts = scrub_text_for_ai(
        dto.text_excerpt,
        confidential_domains=confidential_domains,
        protected_domains=protected_domains,
        max_chars=max_excerpt_chars,
    )

    from_domains = [
        _classify_domain_tag(
            addr.registrable_domain or addr.domain_ascii,
            confidential_domains=confidential_domains,
            protected_domains=protected_domains,
        )
        for addr in dto.headers.from_addresses
    ]
    reply_to_domains = [
        _classify_domain_tag(
            addr.registrable_domain or addr.domain_ascii,
            confidential_domains=confidential_domains,
            protected_domains=protected_domains,
        )
        for addr in dto.headers.reply_to_addresses
    ]
    url_hosts = [
        tag
        for url in dto.extracted_urls[:10]
        if (
            tag := _classify_domain_tag(
                url.registrable_domain or url.host_ascii,
                confidential_domains=confidential_domains,
                protected_domains=protected_domains,
            )
        )
        is not None
    ]
    attachment_summary = [
        {
            "content_type": att.content_type,
            "size_bytes": att.size_bytes,
            "archive_status": att.archive_inspection_status,
            "has_filename": bool(att.filename),
        }
        for att in dto.attachments[:10]
    ]
    matched_rules = [
        {
            "rule_id": f.rule_id,
            "state": f.state,
            "weight": f.weight,
            "observation": scrub_text_for_ai(
                f.observation_redacted,
                confidential_domains=confidential_domains,
                protected_domains=protected_domains,
                max_chars=200,
            )[0],
        }
        for f in risk.findings
        if f.state == "match" or f.rule_id == "R10_UNANALYZABLE_SIGNAL"
    ]

    signals = redact_mapping(
        {
            "parse_status": dto.parse_status,
            "deterministic_score": risk.score,
            "deterministic_risk_level": risk.risk_level,
            "classification_label": risk.classification_label,
            "from_display_names_present": any(
                bool(a.display_name) for a in dto.headers.from_addresses
            ),
            "from_domains": [d for d in from_domains if d],
            "reply_to_domains": [d for d in reply_to_domains if d],
            "trusted_auth": {
                "source": dto.trusted_upstream_auth.source,
                "spf": dto.trusted_upstream_auth.spf,
                "dkim": dto.trusted_upstream_auth.dkim,
                "dmarc": dto.trusted_upstream_auth.dmarc,
            },
            "url_domains_sample": url_hosts,
            "attachments": attachment_summary,
            "anomalies": list(dto.anomalies[:15]),
            "matched_rules": matched_rules,
        }
    )

    return ScrubbedAiPayload(
        content_mode="signals_plus_excerpt",
        subject_scrubbed=subject_scrubbed,
        excerpt_scrubbed=excerpt_scrubbed,
        signals_json=signals,
        redaction_counts=_merge_counts(sub_counts, exc_counts),
    )


def build_scrubbed_payload_from_incident_detail(
    detail: Mapping[str, Any],
    *,
    confidential_domains: frozenset[str] = frozenset(),
    protected_domains: frozenset[str] = frozenset(),
) -> ScrubbedAiPayload:
    """Build scrubbed signals-only payload from persisted DB incident detail (no raw body)."""
    summary_raw = str(detail.get("summary_redacted") or "")
    summary_scrubbed, counts = scrub_text_for_ai(
        summary_raw,
        confidential_domains=confidential_domains,
        protected_domains=protected_domains,
        max_chars=320,
    )
    analysis = detail.get("analysis") or {}
    analysis_summary = analysis.get("summary_json") or {}
    domains_clean = [
        tag
        for d in (analysis_summary.get("registrable_domains") or [])[:12]
        if (
            tag := _classify_domain_tag(
                str(d),
                confidential_domains=confidential_domains,
                protected_domains=protected_domains,
            )
        )
        is not None
    ]
    findings_raw = detail.get("findings") or []
    matched_rules = [
        {
            "rule_id": str(f.get("rule_id") or ""),
            "state": str(f.get("state") or ""),
            "weight": int(f.get("weight") or 0),
            "observation": scrub_text_for_ai(
                str(f.get("observation_redacted") or ""),
                confidential_domains=confidential_domains,
                protected_domains=protected_domains,
                max_chars=200,
            )[0],
        }
        for f in findings_raw
        if str(f.get("rule_id") or "") != "R11_AI_BEC_ADVISORY"
        and str(f.get("state") or "") in {"match", "unknown"}
    ]

    signals = redact_mapping(
        {
            "note": "raw_persisted=false; only persisted deterministic telemetry available",
            "parse_status": analysis.get("parse_status"),
            "severity": detail.get("severity"),
            "deterministic_score": detail.get("score"),
            "classification_label": detail.get("classification_label"),
            "mailbox_alias": detail.get("mailbox_alias"),
            "folder_id": detail.get("folder_id"),
            "anomalies": list((analysis_summary.get("anomalies") or [])[:15]),
            "registrable_domains": domains_clean,
            "attachments_count": analysis_summary.get("attachments_count", 0),
            "archive_statuses": list((analysis_summary.get("archive_statuses") or [])[:10]),
            "trusted_auth": analysis_summary.get("trusted_auth") or {},
            "matched_rules": matched_rules,
        }
    )

    return ScrubbedAiPayload(
        content_mode="signals_only",
        subject_scrubbed=summary_scrubbed,
        excerpt_scrubbed="",
        signals_json=signals,
        redaction_counts=counts,
    )
