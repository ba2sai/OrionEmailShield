"""Security & fairness tests for RuleEngine: allowlist bounds, language neutrality, redaction."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from packages.analyzers.rdap_dns.models import DomainIntelligenceResult, RdapResult
from packages.analyzers.scanners.models import ClamAvScanResult
from packages.connectors.base.models import ProviderType
from packages.normalization.mime_parser import BoundedMimeParser
from packages.rules import (
    AllowlistEntry,
    RuleEngine,
    RuleEvaluationContext,
    VerifiedContactEvidence,
)


def _make_dto(subject: str, body: str, sender: str = "partner@firma-neutral.example"):
    raw = (
        f"From: Sender <{sender}>\r\n"
        "To: Intake <intake@despacho-prueba.example>\r\n"
        f"Subject: {subject}\r\n"
        "Date: Fri, 27 Nov 2026 17:00:00 -0500\r\n"
        "Message-ID: <fairness@firma-neutral.example>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n\r\n'
        f"{body}\r\n"
    ).encode()
    return BoundedMimeParser().parse_bytes(
        raw,
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-sec",
        mailbox_id="mbx-sec",
        immutable_id="msg-fair",
        received_at_utc=datetime(2026, 11, 27, 17, 0, tzinfo=UTC),
    )


def test_allowlist_never_overrides_confirmed_malware_and_expired_allowlist_ignored() -> None:
    engine = RuleEngine()
    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)
    dto = _make_dto("Document", "Attached file.")
    rdap_recent = DomainIntelligenceResult(
        queried_input_ascii="firma-neutral.example",
        registrable_domain="firma-neutral.example",
        overall_status="ok",
        observed_at_utc=now_dt,
        rdap=RdapResult(
            registrable_domain="firma-neutral.example",
            status="ok",
            source="mock_rdap",
            observed_at_utc=now_dt,
            domain_age_days=2,
        ),
    )

    # 1. Active allowlist CANNOT suppress confirmed malware
    res_malware = engine.evaluate(
        RuleEvaluationContext(
            dto=dto,
            domain_intel=rdap_recent,
            clamav_results=(
                ClamAvScanResult(
                    status="malware_confirmed",
                    payload_sha256="b" * 64,
                    payload_size_bytes=68,
                    signature_name="Win.Test.EICAR_HDB-1",
                    is_eicar_test=True,
                    source="mock_clamav",
                    scanned_at_utc=now_dt,
                ),
            ),
            allowlist_entries=(
                AllowlistEntry(
                    scope_type="registrable_domain",
                    scope_value="firma-neutral.example",
                    justification="Trusted sender allowlist",
                    expires_at_utc=now_dt + timedelta(days=7),
                ),
            ),
            evaluated_at_utc=now_dt,
        )
    )
    assert res_malware.score == 100
    assert res_malware.risk_level == "critical"
    assert res_malware.classification_label == "confirmed_malware"

    # 2. Expired allowlist does NOT suppress R01_RECENT_DOMAIN
    res_expired = engine.evaluate(
        RuleEvaluationContext(
            dto=dto,
            domain_intel=rdap_recent,
            allowlist_entries=(
                AllowlistEntry(
                    scope_type="registrable_domain",
                    scope_value="firma-neutral.example",
                    justification="Expired entry",
                    expires_at_utc=now_dt - timedelta(minutes=1),
                ),
            ),
            evaluated_at_utc=now_dt,
        )
    )
    assert res_expired.score == 30
    assert res_expired.allowlist_applied is False


def test_multilingual_benign_messages_score_equally_and_unverified_contact_adds_zero() -> None:
    engine = RuleEngine()
    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)
    samples = [
        ("Consulta legal", "Buenos dias, solicitamos reunion para revisar contrato."),
        ("Legal inquiry", "Good morning, we request a meeting to review a contract."),
        ("Consulta juridica", "Bom dia, solicitamos reuniao para revisar contrato."),
    ]
    scores = [
        engine.evaluate(
            RuleEvaluationContext(
                dto=_make_dto(subj, body + " Tel: +000 0000-0000 Calle Ficticia 123"),
                sender_is_new=False,
                verified_contact=VerifiedContactEvidence(
                    address_checked=False,
                    address_inconsistent=True,  # Ignored when address_checked=False
                    phone_checked=False,
                    phone_inconsistent=True,  # Ignored when phone_checked=False
                ),
                evaluated_at_utc=now_dt,
            )
        ).score
        for subj, body in samples
    ]
    assert scores == [0, 0, 0]


def test_finding_redacts_secrets_in_verified_contact_source() -> None:
    engine = RuleEngine()
    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)
    res = engine.evaluate(
        RuleEvaluationContext(
            dto=_make_dto("Check", "Normal text."),
            verified_contact=VerifiedContactEvidence(
                address_checked=True,
                address_inconsistent=True,
                address_source="directory Bearer SECRET_LEAK_999",
            ),
            evaluated_at_utc=now_dt,
        )
    )
    r05 = next(f for f in res.findings if f.rule_id == "R05_VERIFIED_ADDRESS_MISMATCH")
    assert "SECRET_LEAK_999" not in str(r05.evidence_redacted)
