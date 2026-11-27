"""Unit tests for BoundedMimeParser across synthetic fixtures and API health stub."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.main import app
from packages.connectors.base.models import ProviderType
from packages.normalization.mime_parser import BoundedMimeParser

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "mime"


def test_parse_all_synthetic_manifest_fixtures(tmp_path: Path) -> None:
    manifest = json.loads((FIXTURES_DIR / "manifest.json").read_text(encoding="utf-8"))
    parser = BoundedMimeParser()
    received_at = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)

    for entry in manifest["fixtures"]:
        raw_bytes = (FIXTURES_DIR / entry["file"]).read_bytes()
        dto, proof = parser.parse_ephemeral(
            raw_bytes,
            provider=ProviderType.SYNTHETIC,
            tenant_id="tenant-synthetic",
            mailbox_id="mbx-intake",
            immutable_id=entry["file"],
            received_at_utc=received_at,
            ephemeral_dir=tmp_path,
        )
        assert dto.raw_persisted is False
        assert dto.parse_status == entry["expected_parse_status"]
        for expected_anomaly in entry["expected_anomalies"]:
            assert expected_anomaly in dto.anomalies, (
                f"Expected anomaly '{expected_anomaly}' missing in {entry['file']}: {dto.anomalies}"
            )
        assert proof.verified_absent is True
        assert list(tmp_path.iterdir()) == []


def test_adversarial_html_strips_query_tokens_and_xss() -> None:
    raw_bytes = (FIXTURES_DIR / "05_adversarial_html_xss_tracking.eml").read_bytes()
    dto = BoundedMimeParser().parse_bytes(
        raw_bytes,
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-synthetic",
        mailbox_id="mbx-intake",
        immutable_id="msg-05",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    assert "xss_should_never_survive" not in dto.text_excerpt
    assert "SECRET_SHOULD_STRIP" not in repr(dto.extracted_urls)
    assert len(dto.extracted_urls) == 1
    assert dto.extracted_urls[0].host_ascii == "docs.portal-cobro.example"
    assert dto.extracted_urls[0].had_query_params is True
    assert dto.extracted_urls[0].had_sensitive_query_keys is True


def test_forged_auth_headers_never_promote_to_trusted_auth() -> None:
    raw_bytes = (FIXTURES_DIR / "07_duplicate_headers_spoofed_auth.eml").read_bytes()
    dto = BoundedMimeParser().parse_bytes(
        raw_bytes,
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-synthetic",
        mailbox_id="mbx-intake",
        immutable_id="msg-07",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    assert len(dto.headers.from_addresses) == 2
    assert len(dto.headers.untrusted_auth_headers_observed) == 1
    assert dto.trusted_upstream_auth.source == "none"
    assert dto.trusted_upstream_auth.spf == "unknown"
    assert dto.trusted_upstream_auth.dkim == "unknown"
    assert dto.trusted_upstream_auth.dmarc == "unknown"


def test_attachment_fixture_records_hash_without_raw_bytes() -> None:
    raw_bytes = (FIXTURES_DIR / "09_benign_attachment_hash.eml").read_bytes()
    dto = BoundedMimeParser().parse_bytes(
        raw_bytes,
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-synthetic",
        mailbox_id="mbx-intake",
        immutable_id="msg-09",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    assert len(dto.attachments) == 1
    att = dto.attachments[0]
    assert att.filename == "minuta_sintetica.pdf"
    assert len(att.sha256) == 64
    assert att.archive_inspection_status == "not_applicable"


def test_api_health_endpoint_and_security_headers() -> None:
    client = TestClient(app)
    resp = client.get("/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["read_only_mode"] is True
    assert body["ai_enabled"] is False
    assert body["persist_raw_by_default"] is False
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in resp.headers["content-security-policy"]
