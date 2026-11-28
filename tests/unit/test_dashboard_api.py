"""Offline unit tests for Visibility API, scrypt/HMAC auth, triage TP/FP, allowlists & reports."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from apps.api.auth import (
    SessionManager,
    hash_password_scrypt,
    verify_password_scrypt,
)
from apps.api.config import ApiSettings
from apps.api.main import create_app
from packages.connectors.base.models import ProviderType, RawMessageRef
from packages.normalization.dto import HeaderSummary, NormalizedEmailDTO
from packages.rules.models import RuleFinding
from packages.storage import StorageRepository, create_db_engine, create_session_factory

REPO_ROOT = Path(__file__).resolve().parents[2]


def _setup_migrated_sqlite(tmp_path: Path, db_name: str = "api_unit.db") -> tuple[Any, Any]:
    db_url = f"sqlite:///{(tmp_path / db_name).as_posix()}"
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    return engine, create_session_factory(engine)


def _seed_tenant_data(session_factory: Any, tenant_id: str, now: datetime) -> uuid.UUID:
    with session_factory() as session:
        repo = StorageRepository(session, tenant_id)
        mbx = repo.upsert_mailbox(
            provider=ProviderType.M365.value,
            tenant_id=tenant_id,
            mailbox_id="mbx-unit@despacho.example",
            address_pseudonym="poc-mbx-01",
            folders=("Inbox",),
        )
        ref = RawMessageRef(
            provider=ProviderType.M365,
            tenant_id=tenant_id,
            mailbox_id="mbx-unit@despacho.example",
            folder_id="Inbox",
            immutable_id="imm-unit-1",
            received_at_utc=now - timedelta(minutes=10),
        )
        msg_rec, job_rec, _ = repo.register_message_and_job_idempotent(ref, mailbox_pk=mbx.id)
        dto = NormalizedEmailDTO(
            provider=ProviderType.M365,
            tenant_id=tenant_id,
            mailbox_id="mbx-unit@despacho.example",
            immutable_id="imm-unit-1",
            received_at_utc=now - timedelta(minutes=10),
            parsed_at_utc=now - timedelta(minutes=9),
            raw_size_bytes=512,
            raw_sha256="a" * 64,
            parse_status="ok",
            parts_inspected=1,
            max_depth_seen=1,
            headers=HeaderSummary(subject="Factura urgente"),
            text_excerpt="Texto sintetico sin PII",
            text_sha256="b" * 64,
        )
        analysis, incident = repo.record_analysis_and_incident_idempotent(
            message_ref_id=msg_rec.id,
            dto=dto,
            policy_version="0.1.0",
            correlation_id="corr-unit-1",
            incident_severity="high",
            incident_score=72,
            classification_label="suspicion",
            incident_summary="score=72 label=suspicion rules=R07_FINANCIAL_SOCIAL_ENG",
        )
        repo.mark_job_succeeded(job_rec, message_status="analyzed", raw_sha256="a" * 64)
        finding = RuleFinding(
            rule_id="R07_FINANCIAL_SOCIAL_ENG",
            rule_version="0.1.0",
            correlation_group="social_engineering",
            state="match",
            weight=35,
            confidence=0.85,
            source="rule_engine",
            observed_at_utc=now,
            observation_redacted="Financial urgency phrases observed.",
            evidence_redacted={"hits": 2},
        )
        repo.record_findings(analysis_id=analysis.id, findings=[finding])
        repo.record_health_event(component="rspamd", status="ok", detail="rspamd /ping ok")
        session.commit()
        return incident.id  # type: ignore[union-attr]


def test_scrypt_password_and_session_manager_roundtrip() -> None:
    hashed = hash_password_scrypt("StrongPass#2026")
    assert hashed.startswith("scrypt$16384$8$1$")
    assert verify_password_scrypt("StrongPass#2026", hashed) is True
    assert verify_password_scrypt("WrongPass", hashed) is False
    assert verify_password_scrypt("StrongPass#2026", "invalid$hash") is False

    mgr = SessionManager("0123456789abcdef0123456789abcdef", ttl_seconds=3600)
    token, issued = mgr.issue_token(username="op", role="admin", tenant_id="t-unit")
    verified = mgr.verify_token(token, expected_tenant_id="t-unit")
    assert verified == issued
    assert mgr.verify_token(token, expected_tenant_id="other-tenant") is None
    assert mgr.verify_token(token + "tamper", expected_tenant_id="t-unit") is None


def test_api_settings_accepts_empty_and_csv_cors_origins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ORION_CORS_ALLOW_ORIGINS", "")
    assert ApiSettings().cors_allow_origins == []

    monkeypatch.setenv(
        "ORION_CORS_ALLOW_ORIGINS",
        "https://a.example, https://b.example",
    )
    assert ApiSettings().cors_allow_origins == [
        "https://a.example",
        "https://b.example",
    ]

    monkeypatch.setenv("ORION_CORS_ALLOW_ORIGINS", '["https://c.example"]')
    assert ApiSettings().cors_allow_origins == ["https://c.example"]


def test_visibility_api_full_triage_allowlist_and_export_flow(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    tenant_id = "tenant-api-unit"
    engine, session_factory = _setup_migrated_sqlite(tmp_path)
    incident_id = _seed_tenant_data(session_factory, tenant_id, now)

    dist_dir = tmp_path / "spa_dist"
    (dist_dir / "assets").mkdir(parents=True)
    (dist_dir / "index.html").write_text("<html><body>Orion SPA</body></html>", encoding="utf-8")

    pw_hash = hash_password_scrypt("OperatorPass#2026")
    users_json = json.dumps(
        [{"username": "operator", "role": "admin", "password_hash": pw_hash}]
    )
    settings = ApiSettings(
        tenant_id=tenant_id,
        session_secret="f" * 64,
        auth_users_json=users_json,
        cookie_secure=False,
        dashboard_dist_dir=str(dist_dir),
    )

    try:
        app = create_app(settings, session_factory=session_factory)
        client = TestClient(app)

        # Public SPA + /v1/health work while OpenAPI docs stay 404
        assert client.get("/v1/health").status_code == 200
        spa_resp = client.get("/")
        assert spa_resp.status_code == 200
        assert "Orion SPA" in spa_resp.text
        assert "default-src 'self'" in spa_resp.headers["Content-Security-Policy"]
        for doc_path in ("/docs", "/redoc", "/openapi.json"):
            assert client.get(doc_path).status_code == 404

        login = client.post(
            "/v1/auth/login",
            json={"username": "operator", "password": "OperatorPass#2026"},
        )
        assert login.status_code == 200
        csrf = login.json()["csrf_token"]
        assert client.get("/v1/auth/me").json()["username"] == "operator"

        ov = client.get("/v1/overview?hours=24")
        assert ov.status_code == 200
        ov_data = ov.json()
        assert ov_data["messages_observed"] == 1
        assert ov_data["coverage_ratio"] == 1.0
        assert ov_data["mailboxes"][0]["mailbox_alias"] == "poc-mbx-01"
        assert ov_data["mailboxes"][0]["mailbox_address"] == "mbx-unit@despacho.example"

        inc_list = client.get("/v1/incidents?severity=high")
        assert inc_list.status_code == 200
        assert inc_list.json()["total"] == 1

        detail = client.get(f"/v1/incidents/{incident_id}")
        assert detail.status_code == 200
        assert detail.json()["mailbox_address"] == "mbx-unit@despacho.example"
        assert detail.json()["findings"][0]["rule_id"] == "R07_FINANCIAL_SOCIAL_ENG"

        # Review incident as false_positive with CSRF header
        rev = client.post(
            f"/v1/incidents/{incident_id}/reviews",
            headers={"X-CSRF-Token": csrf},
            json={"decision": "false_positive", "notes": "Verified out-of-band invoice."},
        )
        assert rev.status_code == 200
        assert client.get("/v1/overview?hours=24").json()["false_positive_rate"] == 1.0

        # Allowlist create + list + revoke
        al_create = client.post(
            "/v1/allowlists",
            headers={"X-CSRF-Token": csrf},
            json={
                "scope_type": "registrable_domain",
                "scope_value": "partner-verified.example",
                "justification": "Confirmed legal counterparty.",
                "expires_in_days": 14,
            },
        )
        assert al_create.status_code == 200
        al_id = al_create.json()["id"]
        assert al_create.json()["cannot_override_malware"] is True
        assert len(client.get("/v1/allowlists").json()) == 1

        al_del = client.request(
            "DELETE",
            f"/v1/allowlists/{al_id}",
            headers={"X-CSRF-Token": csrf},
            json={"reason": "No longer needed."},
        )
        assert al_del.status_code == 200
        assert al_del.json()["is_active"] is False

        # Exports & telemetry endpoints
        assert client.get("/v1/health/events").status_code == 200
        assert len(client.get("/v1/audit").json()) >= 4
        md_rep = client.get("/v1/reports/poc?hours=48&format=markdown")
        assert md_rep.status_code == 200
        assert "Orion Email Shield" in md_rep.text
        assert "mbx-unit@despacho.example" not in md_rep.text
        csv_rep = client.get("/v1/reports/poc?hours=48&format=csv")
        assert csv_rep.status_code == 200
        assert "incident_id" in csv_rep.text
        assert "mbx-unit@despacho.example" not in csv_rep.text
        json_rep = client.get("/v1/reports/poc?hours=48&format=json")
        assert json_rep.status_code == 200
        assert json_rep.json()["false_positive_rate"] == 1.0
        assert "mbx-unit@despacho.example" not in json_rep.text

        assert client.post("/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
        assert client.get("/v1/auth/me").status_code == 401
    finally:
        engine.dispose()
