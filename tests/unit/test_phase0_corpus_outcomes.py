"""Automated verification of Phase 0 (T02) versioned corpus & expected outcomes."""

from __future__ import annotations

import json
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import pytest

from packages.analyzers.rdap_dns.models import DomainIntelligenceResult, LookupStatus, RdapResult
from packages.connectors.base.models import ProviderType
from packages.normalization.mime_parser import BoundedMimeParser
from packages.rules import AllowlistEntry, RuleEngine, RuleEvaluationContext

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "mime"


def _forbid_network(*args: object, **kwargs: object) -> None:
    del args, kwargs
    raise AssertionError("Phase 0 corpus validation attempted forbidden network socket I/O!")


def test_phase0_t02_manifest_expected_outcomes_and_unknown_age_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "socket", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)

    manifest = json.loads((FIXTURES_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == "1.1"
    assert manifest["expected_outcomes_version"] == "1.0.0"

    fixtures = manifest["fixtures"]
    assert len(fixtures) == 10

    now_dt = datetime(2026, 11, 27, 18, 45, tzinfo=UTC)
    parser = BoundedMimeParser()
    engine = RuleEngine()

    for entry in fixtures:
        fname = entry["file"]
        raw = (FIXTURES_DIR / fname).read_bytes()
        dto = parser.parse_bytes(
            raw,
            provider=ProviderType.SYNTHETIC,
            tenant_id="tenant-phase0-t02",
            mailbox_id="mbx-intake",
            immutable_id=fname,
            received_at_utc=now_dt,
        )
        assert dto.raw_persisted is False

        expected = entry["expected_outcome"]
        scenario = expected["scenario"]
        primary_dom = dto.headers.from_addresses[0].registrable_domain or "unknown.example"
        rdap_status = cast(LookupStatus, scenario["rdap_status"])

        domain_intel = DomainIntelligenceResult(
            queried_input_ascii=primary_dom,
            registrable_domain=primary_dom,
            overall_status=rdap_status,
            observed_at_utc=now_dt,
            rdap=RdapResult(
                registrable_domain=primary_dom,
                status=rdap_status,
                source="mock_rdap",
                observed_at_utc=now_dt,
                domain_age_days=scenario["rdap_age_days"],
            ),
        )
        allow_dom = scenario["allowlist_domain"]
        allowlist = (
            (
                AllowlistEntry(
                    scope_type="registrable_domain",
                    scope_value=allow_dom,
                    justification="T02 expected-outcome partner allowlist check.",
                    expires_at_utc=now_dt + timedelta(days=30),
                ),
            )
            if allow_dom
            else ()
        )

        result = engine.evaluate(
            RuleEvaluationContext(
                dto=dto,
                domain_intel=domain_intel,
                sender_is_new=scenario["sender_is_new"],
                protected_domains=tuple(scenario["protected_domains"]),
                allowlist_entries=allowlist,
                evaluated_at_utc=now_dt,
            )
        )

        assert result.risk_level == expected["expected_risk_level"], fname
        assert result.classification_label == expected["expected_classification_label"], fname
        assert expected["expected_min_score"] <= result.score <= expected["expected_max_score"], (
            fname
        )

        findings_by_id = {f.rule_id: f for f in result.findings}
        for rule_id in expected["expected_matched_rules"]:
            assert findings_by_id[rule_id].state == "match", (fname, rule_id)
        for rule_id in expected["expected_unknown_rules"]:
            assert findings_by_id[rule_id].state == "unknown", (fname, rule_id)
            assert findings_by_id[rule_id].weight == 0, (fname, rule_id)

        if fname == "10_redacted_osint_suspicion_unknown_age.eml":
            assert result.score == 45
            assert result.has_unknown_or_unanalyzable is True
            assert findings_by_id["R01_RECENT_DOMAIN"].weight == 0
