"""Unit tests for explainable RuleEngine, thresholds, deduplication, and finding persistence."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import select

from packages.analyzers.rdap_dns.models import (
    DomainIntelligenceResult,
    RdapResult,
)
from packages.analyzers.scanners.models import ClamAvScanResult
from packages.connectors.base.models import ProviderType, RawMessageRef
from packages.normalization.dto import NormalizedEmailDTO, TrustedAuthSummary
from packages.normalization.mime_parser import BoundedMimeParser
from packages.rules import (
    AllowlistEntry,
    RuleEngine,
    RuleEvaluationContext,
    RuleFinding,
    VerifiedContactEvidence,
    classify_score,
    deduplicate_group_weights,
)
from packages.storage.base import create_db_engine, create_session_factory
from packages.storage.models import FindingRecord
from packages.storage.repository import StorageRepository

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "mime"


def _parse_fixture(
    filename: str,
    *,
    trusted_auth: TrustedAuthSummary | None = None,
) -> NormalizedEmailDTO:
    return BoundedMimeParser().parse_bytes(
        (FIXTURES_DIR / filename).read_bytes(),
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-rules",
        mailbox_id="mbx-intake",
        immutable_id=filename,
        received_at_utc=datetime(2026, 11, 27, 17, 0, tzinfo=UTC),
        trusted_upstream_auth=trusted_auth,
    )


def _rdap_intel(domain: str, age_days: int | None, status: str = "ok") -> DomainIntelligenceResult:
    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)
    return DomainIntelligenceResult(
        queried_input_ascii=domain,
        registrable_domain=domain,
        overall_status=status,  # type: ignore[arg-type]
        observed_at_utc=now_dt,
        rdap=RdapResult(
            registrable_domain=domain,
            status=status,  # type: ignore[arg-type]
            source="mock_rdap",
            observed_at_utc=now_dt,
            domain_age_days=age_days,
        ),
    )


def test_threshold_bands_and_correlation_deduplication() -> None:
    assert classify_score(0) == "low"
    assert classify_score(29) == "low"
    assert classify_score(30) == "medium"
    assert classify_score(59) == "medium"
    assert classify_score(60) == "high"
    assert classify_score(79) == "high"
    assert classify_score(80) == "critical"
    assert classify_score(100) == "critical"

    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)
    dup_findings = (
        RuleFinding(
            rule_id="R_DUP_1",
            rule_version="0.1.0",
            correlation_group="social_engineering",
            state="match",
            weight=20,
            confidence=0.8,
            source="test",
            observed_at_utc=now_dt,
            observation_redacted="Signal A",
        ),
        RuleFinding(
            rule_id="R_DUP_2",
            rule_version="0.1.0",
            correlation_group="social_engineering",
            state="match",
            weight=15,
            confidence=0.8,
            source="test",
            observed_at_utc=now_dt,
            observation_redacted="Signal B",
        ),
    )
    assert deduplicate_group_weights(dup_findings) == 20


def test_legit_fixtures_and_new_known_domain_with_allowlist() -> None:
    engine = RuleEngine()
    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)

    for fname in ("01_legit_es_consulta.eml", "03_legit_pt_contract_review.eml"):
        res = engine.evaluate(
            RuleEvaluationContext(
                dto=_parse_fixture(fname),
                sender_is_new=False,
                evaluated_at_utc=now_dt,
            )
        )
        assert res.score == 0
        assert res.risk_level == "low"
        assert res.classification_label == "low_risk_observed"

    # New known domain alone -> medium (30), NOT critical
    dto_new = _parse_fixture("02_legit_en_new_known_domain.eml")
    res_new = engine.evaluate(
        RuleEvaluationContext(
            dto=dto_new,
            domain_intel=_rdap_intel("new-boutique-counsel.example", 4),
            sender_is_new=False,
            evaluated_at_utc=now_dt,
        )
    )
    assert res_new.score == 30
    assert res_new.risk_level == "medium"

    # With active allowlist -> suppressed cleanly to 0
    res_allowed = engine.evaluate(
        RuleEvaluationContext(
            dto=dto_new,
            domain_intel=_rdap_intel("new-boutique-counsel.example", 4),
            sender_is_new=False,
            allowlist_entries=(
                AllowlistEntry(
                    scope_type="registrable_domain",
                    scope_value="new-boutique-counsel.example",
                    justification="Partner verified domain via directory.",
                    expires_at_utc=now_dt + timedelta(days=30),
                ),
            ),
            evaluated_at_utc=now_dt,
        )
    )
    assert res_allowed.score == 0
    assert res_allowed.risk_level == "low"
    assert res_allowed.allowlist_applied is True


def test_suspect_lawyer_fixture_and_lookalike_and_auth_rules() -> None:
    engine = RuleEngine()
    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)

    dto_suspect = _parse_fixture("04_suspect_lawyer_pattern.eml")
    res_suspect = engine.evaluate(
        RuleEvaluationContext(
            dto=dto_suspect,
            domain_intel=_rdap_intel("estudio-reciente-uno.example", 2),
            sender_is_new=True,
            evaluated_at_utc=now_dt,
        )
    )
    # 30 (recent) + 10 (new) + 15 (Reply-To mismatch) + 20 (financial social eng) = 75
    assert res_suspect.score == 75
    assert res_suspect.risk_level == "high"
    assert res_suspect.classification_label == "suspicion"

    # With verified independent address & phone mismatch -> hits 100 (critical suspicion)
    res_verified = engine.evaluate(
        RuleEvaluationContext(
            dto=dto_suspect,
            domain_intel=_rdap_intel("estudio-reciente-uno.example", 2),
            sender_is_new=True,
            verified_contact=VerifiedContactEvidence(
                address_checked=True,
                address_inconsistent=True,
                address_source="public_bar_directory",
                phone_checked=True,
                phone_inconsistent=True,
                phone_source="public_bar_directory",
            ),
            evaluated_at_utc=now_dt,
        )
    )
    assert res_verified.score == 100
    assert res_verified.risk_level == "critical"
    assert res_verified.classification_label == "suspicion"

    # Homograph fixture triggers R03_LOOKALIKE_DOMAIN (+20)
    res_homo = engine.evaluate(
        RuleEvaluationContext(
            dto=_parse_fixture("06_unicode_homograph_idna.eml"),
            evaluated_at_utc=now_dt,
        )
    )
    r03 = next(f for f in res_homo.findings if f.rule_id == "R03_LOOKALIKE_DOMAIN")
    assert r03.state == "match" and r03.weight == 20

    # Edit-distance & confusable lookalike against protected domain triggers R03; exact does not
    from packages.rules import detect_lookalike

    m_conf, tgt_conf, reason_conf = detect_lookalike(
        "despach0-prueba.example",
        ("despacho-prueba.example",),
        has_mixed_scripts=False,
    )
    assert (m_conf, tgt_conf, reason_conf) == (
        True,
        "despacho-prueba.example",
        "confusable_character_substitution",
    )
    m_dist, tgt_dist, reason_dist = detect_lookalike(
        "despacho-pruebax.example",
        ("despacho-prueba.example",),
        has_mixed_scripts=False,
    )
    assert m_dist is True and tgt_dist == "despacho-prueba.example"
    assert reason_dist == "edit_distance_1"
    m_exact, _, _ = detect_lookalike(
        "despacho-prueba.example",
        ("despacho-prueba.example",),
        has_mixed_scripts=False,
    )
    assert m_exact is False

    # Forged Authentication-Results must NOT satisfy R08; trusted failure DOES
    dto_spoof = _parse_fixture("07_duplicate_headers_spoofed_auth.eml")
    res_forged = engine.evaluate(RuleEvaluationContext(dto=dto_spoof, evaluated_at_utc=now_dt))
    r08_forged = next(f for f in res_forged.findings if f.rule_id == "R08_TRUSTED_AUTH_FAILURE")
    assert r08_forged.state == "unknown" and r08_forged.weight == 0

    dto_trusted_fail = _parse_fixture(
        "07_duplicate_headers_spoofed_auth.eml",
        trusted_auth=TrustedAuthSummary(
            source="m365_trusted_metadata",
            spf="fail",
            dkim="pass",
            dmarc="fail",
        ),
    )
    res_auth_fail = engine.evaluate(
        RuleEvaluationContext(dto=dto_trusted_fail, evaluated_at_utc=now_dt)
    )
    r08_fail = next(f for f in res_auth_fail.findings if f.rule_id == "R08_TRUSTED_AUTH_FAILURE")
    assert r08_fail.state == "match" and r08_fail.weight == 20


def test_unknown_unanalyzable_and_finding_persistence(tmp_path: Path) -> None:
    engine = RuleEngine()
    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)
    dto_ok = _parse_fixture("01_legit_es_consulta.eml")

    res_unk = engine.evaluate(
        RuleEvaluationContext(
            dto=dto_ok,
            domain_intel=_rdap_intel("firma-cliente.example", None, status="unknown"),
            clamav_results=(
                ClamAvScanResult(
                    status="unanalyzable_encrypted",
                    payload_sha256="a" * 64,
                    payload_size_bytes=128,
                    source="mock_clamav",
                    scanned_at_utc=now_dt,
                ),
            ),
            evaluated_at_utc=now_dt,
        )
    )
    assert res_unk.score == 0
    assert res_unk.has_unknown_or_unanalyzable is True
    assert res_unk.classification_label == "unanalyzable"

    # Persist findings via StorageRepository
    db_url = f"sqlite:///{(tmp_path / 'findings.db').as_posix()}"
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    db_engine = create_db_engine(db_url)
    session_factory = create_session_factory(db_engine)
    with session_factory() as session:
        repo = StorageRepository(session, "tenant-rules")
        msg, _, _ = repo.register_message_and_job_idempotent(
            RawMessageRef(
                provider=ProviderType.SYNTHETIC,
                tenant_id="tenant-rules",
                mailbox_id="mbx-intake",
                folder_id="Inbox",
                immutable_id="01_legit_es_consulta.eml",
                received_at_utc=now_dt,
            )
        )
        analysis, _ = repo.record_analysis_and_incident_idempotent(
            message_ref_id=msg.id,
            dto=dto_ok,
            policy_version=res_unk.policy_version,
            correlation_id="corr-t15-1",
        )
        saved = repo.record_findings(analysis_id=analysis.id, findings=res_unk.findings)
        session.commit()
        assert len(saved) == len(res_unk.findings)
        assert len(list(session.scalars(select(FindingRecord)))) == len(res_unk.findings)
    db_engine.dispose()
