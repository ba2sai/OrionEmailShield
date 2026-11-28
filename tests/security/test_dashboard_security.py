"""Negative security tests for Dashboard RBAC, CSRF, IDOR, rate limit, CSV & Docker."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from apps.api.auth import hash_password_scrypt
from apps.api.config import ApiSettings
from apps.api.main import create_app
from apps.api.schemas import sanitize_csv_cell
from packages.connectors.base.models import ProviderType, RawMessageRef
from packages.normalization.dto import HeaderSummary, NormalizedEmailDTO
from packages.storage import StorageRepository, create_db_engine, create_session_factory

REPO_ROOT = Path(__file__).resolve().parents[2]


def _setup_migrated_sqlite(tmp_path: Path, db_name: str = "api_sec.db") -> tuple[Any, Any]:
    db_url = f"sqlite:///{(tmp_path / db_name).as_posix()}"
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    return engine, create_session_factory(engine)


def test_rbac_csrf_idor_rate_limit_and_cookie_hardening(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    engine, session_factory = _setup_migrated_sqlite(tmp_path)

    # Seed incident in tenant-beta to verify tenant-alpha cannot read/modify it (IDOR)
    with session_factory() as session:
        repo_beta = StorageRepository(session, "tenant-beta")
        mbx_b = repo_beta.upsert_mailbox(
            provider=ProviderType.M365.value,
            tenant_id="tenant-beta",
            mailbox_id="beta@despacho.example",
            address_pseudonym="beta-01",
        )
        ref_b = RawMessageRef(
            provider=ProviderType.M365,
            tenant_id="tenant-beta",
            mailbox_id="beta@despacho.example",
            folder_id="Inbox",
            immutable_id="imm-beta",
            received_at_utc=now,
        )
        msg_b, _, _ = repo_beta.register_message_and_job_idempotent(ref_b, mailbox_pk=mbx_b.id)
        dto_b = NormalizedEmailDTO(
            provider=ProviderType.M365,
            tenant_id="tenant-beta",
            mailbox_id="beta@despacho.example",
            immutable_id="imm-beta",
            received_at_utc=now,
            parsed_at_utc=now,
            raw_size_bytes=128,
            raw_sha256="c" * 64,
            parse_status="ok",
            parts_inspected=1,
            max_depth_seen=1,
            headers=HeaderSummary(subject="Beta"),
            text_excerpt="Beta text",
            text_sha256="d" * 64,
        )
        _, beta_incident = repo_beta.record_analysis_and_incident_idempotent(
            message_ref_id=msg_b.id,
            dto=dto_b,
            policy_version="0.1.0",
            correlation_id="corr-beta",
            incident_severity="high",
            incident_score=75,
        )
        beta_allow = repo_beta.create_allowlist(
            scope_type="registrable_domain",
            scope_value="beta-partner.example",
            justification="Beta justified",
            created_by="beta-admin",
            expires_at_utc=now.replace(year=now.year + 1),
            correlation_id="corr-beta-al",
        )
        session.commit()
        assert beta_incident is not None
        beta_inc_id = str(beta_incident.id)
        beta_al_id = str(beta_allow.id)

    pw_hash = hash_password_scrypt("SecPass#2026")
    users_json = json.dumps(
        [
            {"username": "viewer1", "role": "viewer", "password_hash": pw_hash},
            {"username": "analyst1", "role": "analyst", "password_hash": pw_hash},
            {"username": "admin1", "role": "admin", "password_hash": pw_hash},
        ]
    )
    app = create_app(
        ApiSettings(
            tenant_id="tenant-alpha",
            session_secret="e" * 64,
            auth_users_json=users_json,
            cookie_secure=True,
            login_rate_limit_max=3,
        ),
        session_factory=session_factory,
    )

    try:
        client = TestClient(app, base_url="https://localhost:8443")

        # 1. Unauthenticated blocked (401), strict API CSP
        unauth = client.get("/v1/overview")
        assert unauth.status_code == 401
        assert unauth.headers["Content-Security-Policy"] == (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )

        # 2. Brute force rate limit returns 429
        for _ in range(3):
            bad = client.post(
                "/v1/auth/login",
                json={"username": "attacker1", "password": "wrong"},
            )
            assert bad.status_code == 401
        throttled = client.post(
            "/v1/auth/login",
            json={"username": "attacker1", "password": "wrong"},
        )
        assert throttled.status_code == 429

        # 3. Viewer role blocked from reviewing or creating allowlists (403)
        viewer_client = TestClient(app, base_url="https://localhost:8443")
        v_login = viewer_client.post(
            "/v1/auth/login",
            json={"username": "viewer1", "password": "SecPass#2026"},
        )
        assert v_login.status_code == 200
        set_cookie_hdr = v_login.headers.get("set-cookie", "").lower()
        assert "httponly" in set_cookie_hdr
        assert "samesite=strict" in set_cookie_hdr
        assert "secure" in set_cookie_hdr
        v_csrf = v_login.json()["csrf_token"]
        assert all(
            mbx["mailbox_address"] is None
            for mbx in viewer_client.get("/v1/overview").json()["mailboxes"]
        )

        assert (
            viewer_client.post(
                f"/v1/incidents/{uuid.uuid4()}/reviews",
                headers={"X-CSRF-Token": v_csrf},
                json={"decision": "false_positive", "notes": "nope"},
            ).status_code
            == 403
        )
        assert (
            viewer_client.post(
                "/v1/allowlists",
                headers={"X-CSRF-Token": v_csrf},
                json={
                    "scope_type": "registrable_domain",
                    "scope_value": "x.example",
                    "justification": "not allowed",
                },
            ).status_code
            == 403
        )

        # 4. Analyst cannot create allowlist (403) and cannot mutate without CSRF (403)
        analyst_client = TestClient(app, base_url="https://localhost:8443")
        a_login = analyst_client.post(
            "/v1/auth/login",
            json={"username": "analyst1", "password": "SecPass#2026"},
        )
        a_csrf = a_login.json()["csrf_token"]
        assert (
            analyst_client.post(
                f"/v1/incidents/{beta_inc_id}/reviews",
                json={"decision": "false_positive", "notes": "missing csrf"},
            ).status_code
            == 403
        )
        assert (
            analyst_client.post(
                "/v1/allowlists",
                headers={"X-CSRF-Token": a_csrf},
                json={
                    "scope_type": "registrable_domain",
                    "scope_value": "x.example",
                    "justification": "analyst forbidden",
                },
            ).status_code
            == 403
        )

        # 5. Cross-tenant IDOR fails closed (404 / 403)
        admin_client = TestClient(app, base_url="https://localhost:8443")
        ad_login = admin_client.post(
            "/v1/auth/login",
            json={"username": "admin1", "password": "SecPass#2026"},
        )
        ad_csrf = ad_login.json()["csrf_token"]
        assert admin_client.get(f"/v1/incidents/{beta_inc_id}").status_code == 404
        assert (
            admin_client.post(
                f"/v1/incidents/{beta_inc_id}/reviews",
                headers={"X-CSRF-Token": ad_csrf},
                json={"decision": "false_positive", "notes": "cross tenant"},
            ).status_code
            == 403
        )
        assert (
            admin_client.request(
                "DELETE",
                f"/v1/allowlists/{beta_al_id}",
                headers={"X-CSRF-Token": ad_csrf},
            ).status_code
            == 403
        )
    finally:
        engine.dispose()


def test_csv_formula_injection_and_dashboard_docker_hardening() -> None:
    assert sanitize_csv_cell("=CMD|'/C calc'!A0") == "'=CMD|'/C calc'!A0"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"
    assert sanitize_csv_cell("line1\r\nline2") == "line1  line2"

    dash_compose = yaml.safe_load(
        (REPO_ROOT / "infra" / "compose" / "docker-compose.dashboard.yml").read_text(
            encoding="utf-8"
        )
    )
    for name, svc in dash_compose["services"].items():
        if "image" in svc:
            assert "@sha256:" in svc["image"]
        assert svc["read_only"] is True
        assert "ALL" in svc["cap_drop"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert str(svc["user"]) == "10001:10001"
        for mapping in svc.get("ports", []):
            assert "0.0.0.0" not in str(mapping)  # noqa: S104
            assert "127.0.0.1" in str(mapping), f"{name} must default to 127.0.0.1"

    dockerfile = (REPO_ROOT / "infra" / "docker" / "Dockerfile.dashboard").read_text(
        encoding="utf-8"
    )
    assert dockerfile.count("@sha256:") == 2
    assert "USER 10001:10001" in dockerfile
