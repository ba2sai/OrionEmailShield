"""Offline smoke tests verifying the Gate G1 demonstration and latency benchmark script."""

from __future__ import annotations

import socket

import pytest

from scripts.run_g1_offline_demo import run_demo


def _forbid_network(*args: object, **kwargs: object) -> None:
    del args, kwargs
    raise AssertionError("Gate G1 offline demo attempted live network socket I/O!")


def test_g1_offline_demo_runs_zero_network_and_preserves_invariants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "socket", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)

    report = run_demo(iterations=1)

    assert report.corpus_size == 12
    assert len(report.outcomes) == 12
    assert report.latency.sample_count == 12
    assert report.latency.p95_ms >= 0.0
    assert report.all_deletion_proofs_verified is True
    assert report.residual_ephemeral_files == 0
    assert report.replay_duplicate_incidents == 0

    by_id = {item.fixture_id: item for item in report.outcomes}
    for legit_id in (
        "01_legit_es_consulta.eml",
        "02_legit_en_new_known_domain.eml",
        "03_legit_pt_contract_review.eml",
        "09_benign_attachment_hash.eml",
    ):
        assert by_id[legit_id].risk_level == "low"
        assert by_id[legit_id].score < 30

    assert by_id["02_legit_en_new_known_domain.eml"].allowlist_applied is True
    assert by_id["04_suspect_lawyer_pattern.eml"].score >= 60
    assert by_id["04_suspect_lawyer_pattern.eml"].classification_label == "suspicion"
    assert by_id["10_redacted_osint_suspicion_unknown_age.eml"].classification_label == "suspicion"
    assert by_id["11_synthetic_eicar_attachment.eml"].score == 100
    assert by_id["11_synthetic_eicar_attachment.eml"].classification_label == "confirmed_malware"
    assert by_id["12_synthetic_encrypted_zip.eml"].classification_label == "unanalyzable"
