"""Comprehensive Phase 1 S01-S14 negative security audit tests (T16)."""

from __future__ import annotations

import os
import socket
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select

from apps.api.config import ApiSettings
from apps.api.main import create_app
from packages.analyzers.rdap_dns import (
    DEFAULT_ALLOWED_RDAP_HOSTS,
    HttpRdapProvider,
    SsrfBlockedError,
    validate_rdap_endpoint_url,
)
from packages.analyzers.scanners import ClamdTcpScanner, HttpRspamdScanner
from packages.connectors.base.models import ProviderType, RawMessageRef, SyncCursor
from packages.normalization.dto import HeaderSummary, NormalizedEmailDTO
from packages.normalization.html_sanitizer import sanitize_html_offline
from packages.privacy import (
    ephemeral_raw_file,
    purge_expired_ephemeral_files,
    redact_sensitive_text,
)
from packages.rules.models import RuleFinding
from packages.storage import (
    AnalysisRecord,
    AuditEventRecord,
    FindingRecord,
    HealthEventRecord,
    IncidentRecord,
    NotificationOutboxRecord,
    StorageRepository,
    TenantIsolationError,
    create_db_engine,
    create_session_factory,
)
from scripts.check_secrets_and_pii import scan_repository

REPO_ROOT = Path(__file__).resolve().parents[2]


def _forbid_socket(*args: object, **kwargs: object) -> None:
    del args, kwargs
    raise AssertionError("Offline security test attempted forbidden network socket I/O!")


def _setup_migrated_sqlite(tmp_path: Path, db_name: str = "audit_t16.db") -> tuple[Any, Any]:
    db_url = f"sqlite:///{(tmp_path / db_name).as_posix()}"
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    return engine, create_session_factory(engine)


def _sample_dto(tenant_id: str, immutable_id: str, now: datetime) -> NormalizedEmailDTO:
    return NormalizedEmailDTO(
        provider=ProviderType.SYNTHETIC,
        tenant_id=tenant_id,
        mailbox_id="mbx-audit",
        immutable_id=immutable_id,
        received_at_utc=now,
        parsed_at_utc=now,
        raw_size_bytes=256,
        raw_sha256="a" * 64,
        parse_status="ok",
        parts_inspected=1,
        max_depth_seen=1,
        headers=HeaderSummary(subject="Consulta sintetica"),
        text_excerpt="Contenido sintetico sin PII",
        text_sha256="b" * 64,
    )


def test_ssrf_controls_block_untrusted_clamd_rspamd_and_rdap_endpoints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "socket", _forbid_socket)
    monkeypatch.setattr(socket, "create_connection", _forbid_socket)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_socket)

    for bad_host in ("169.254.169.254", "evil.example", "10.0.0.1", ""):
        clam = ClamdTcpScanner(host=bad_host)
        scan_res = clam.scan_bytes(b"benign")
        assert scan_res.status == "error"
        assert "ssrf_blocked" in scan_res.detail_redacted
        ver_res = clam.check_version()
        assert ver_res.healthy is False
        assert ver_res.signatures_stale is True
        assert "ssrf_blocked" in ver_res.detail_redacted
        assert clam.ping() is False

    for bad_url in (
        "http://169.254.169.254:11333",
        "https://user:pass@rspamd:11333",
        "file:///etc/passwd",
        "https://untrusted-host.example:11333",
    ):
        rspamd = HttpRspamdScanner(base_url=bad_url)
        res = rspamd.scan_mime(b"From: a@firma.example\r\n\r\nhi")
        assert res.status == "error"
        assert "ssrf_blocked" in res.detail_redacted
        assert rspamd.healthcheck() is False

    for bad_rdap_url in (
        "http://rdap.org/domain/firma.example",
        "https://rdap.org:8443/domain/firma.example",
        "https://127.0.0.1/domain/firma.example",
        "https://token@rdap.org/domain/firma.example",
        "https://attacker.example/domain/firma.example",
    ):
        with pytest.raises(SsrfBlockedError):
            validate_rdap_endpoint_url(bad_rdap_url, DEFAULT_ALLOWED_RDAP_HOSTS)

    rebinding = HttpRdapProvider(
        base_url="https://rdap.org/domain",
        ip_resolver=lambda host: ["fc00::1"],
    ).lookup("firma.example", timeout_seconds=1.0)
    assert rebinding.status == "error"
    assert "ssrf_blocked" in rebinding.detail_redacted


def test_xss_html_sanitizer_api_headers_and_cors_hardening() -> None:
    hostile = """
    <template><script>alert(1)</script></template>
    <math><mi onclick="alert(2)">x</mi></math>
    <video poster="https://tracker.example/p.jpg"></video>
    <form action="https://phish.example/steal"></form>
    <div style="background:url(https://tracker.example/bg.png)"
         background="https://tracker.example/attr.png">
      <a href="data:text/html,<script>alert(3)</script>">Bad Data</a>
      <a href="vbscript:msgbox(1)">Bad VBS</a>
      <a href="https://evil.example/ok&#10;Set-Cookie:a=b">CRLF Link</a>
      <a href="https://portal.firma.example/doc">Safe Link</a>
      Texto visible
    </div>
    """
    sanitized = sanitize_html_offline(
        hostile,
        max_html_bytes=50_000,
        max_text_chars=5_000,
        max_urls=20,
    )
    assert "alert(" not in sanitized.plain_text
    assert "Texto visible" in sanitized.plain_text
    assert sanitized.blocked_remote_resources >= 3
    assert sanitized.stripped_dangerous_elements >= 5
    assert sanitized.extracted_urls == ["https://portal.firma.example/doc"]

    with pytest.raises(ValidationError, match="Wildcard CORS"):
        ApiSettings(cors_allow_origins=["*"])
    with pytest.raises(ValidationError):
        ApiSettings(read_only_mode=False)
    with pytest.raises(ValidationError):
        ApiSettings(ai_enabled=True)
    with pytest.raises(ValidationError):
        ApiSettings(persist_raw_by_default=True)

    app = create_app(ApiSettings())

    @app.get("/_test_boom")
    async def _boom() -> dict[str, str]:
        raise RuntimeError("postgresql+psycopg://user:supersecret@postgres:5432/db failed")

    client = TestClient(app, raise_server_exceptions=False)
    health = client.get("/v1/health")
    assert health.status_code == 200
    body = health.json()
    assert body["read_only_mode"] is True
    assert body["ai_enabled"] is False
    assert body["persist_raw_by_default"] is False
    assert health.headers["Content-Security-Policy"] == (
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    )
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert health.headers["Referrer-Policy"] == "no-referrer"
    assert health.headers["Cache-Control"] == "no-store"

    for disabled_doc in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(disabled_doc).status_code == 404
    assert client.post("/v1/health").status_code == 405

    err_resp = client.get("/_test_boom")
    assert err_resp.status_code == 500
    assert err_resp.json() == {"detail": "Internal server error"}
    assert "supersecret" not in err_resp.text


def test_idor_prevents_cross_tenant_reads_and_writes(tmp_path: Path) -> None:
    now = datetime(2026, 11, 27, 18, 0, tzinfo=UTC)
    engine, session_factory = _setup_migrated_sqlite(tmp_path, "idor_t16.db")

    with session_factory() as session:
        repo_alpha = StorageRepository(session, "tenant-alpha")
        repo_beta = StorageRepository(session, "tenant-beta")

        ref_beta = RawMessageRef(
            provider=ProviderType.M365,
            tenant_id="tenant-beta",
            mailbox_id="mbx-beta",
            folder_id="Inbox",
            immutable_id="imm-beta-1",
            received_at_utc=now,
        )
        msg_beta, job_beta, _ = repo_beta.register_message_and_job_idempotent(ref_beta)
        dto_beta = _sample_dto("tenant-beta", "imm-beta-1", now)
        an_beta, inc_beta = repo_beta.record_analysis_and_incident_idempotent(
            message_ref_id=msg_beta.id,
            dto=dto_beta,
            policy_version="0.1.0",
            correlation_id="corr-beta-1",
            incident_severity="medium",
            incident_score=40,
            classification_label="suspicion",
            incident_summary="Beta suspicion",
        )
        assert inc_beta is not None
        finding_beta = RuleFinding(
            rule_id="R02_NEW_SENDER",
            rule_version="1.0.0",
            correlation_group="sender_novelty",
            state="match",
            weight=10,
            confidence=0.8,
            source="test",
            observed_at_utc=now,
            observation_redacted="New sender observed.",
        )
        repo_beta.record_findings(analysis_id=an_beta.id, findings=[finding_beta])
        outbox_beta, _ = repo_beta.enqueue_outbox_idempotent(
            idempotency_key="outbox-beta-1",
            event_type="incident_opened",
            aggregate_type="incident",
            aggregate_id=str(inc_beta.id),
            payload={"incident_id": str(inc_beta.id)},
        )
        session.commit()

        # Cross-tenant reads fail closed with None / empty list
        assert repo_alpha.get_job(job_beta.id) is None
        assert repo_alpha.get_message_ref(msg_beta.id) is None
        assert repo_alpha.get_analysis(an_beta.id) is None
        assert repo_alpha.get_incident(inc_beta.id) is None
        assert repo_alpha.list_findings_for_analysis(an_beta.id) == []

        # Cross-tenant mutations all raise TenantIsolationError
        with pytest.raises(TenantIsolationError):
            repo_alpha.save_sync_cursor(
                SyncCursor(
                    provider=ProviderType.M365,
                    tenant_id="tenant-beta",
                    mailbox_id="mbx-beta",
                    folder_id="Inbox",
                    opaque_token="tok",
                    updated_at_utc=now,
                )
            )
        with pytest.raises(TenantIsolationError):
            repo_alpha.record_analysis_and_incident_idempotent(
                message_ref_id=msg_beta.id,
                dto=_sample_dto("tenant-alpha", "imm-beta-1", now),
                policy_version="0.1.0",
                correlation_id="corr-idor-1",
            )
        with pytest.raises(TenantIsolationError):
            repo_alpha.record_findings(analysis_id=an_beta.id, findings=[finding_beta])
        with pytest.raises(TenantIsolationError):
            repo_alpha.mark_job_succeeded(job_beta, message_status="analyzed")
        with pytest.raises(TenantIsolationError):
            repo_alpha.fail_job_with_retry_or_dlq(
                job_beta,
                error_code="err",
                error_detail="detail",
                retry_delay_seconds=5.0,
                correlation_id="corr-idor-2",
            )
        with pytest.raises(TenantIsolationError):
            repo_alpha.mark_outbox_dispatched(outbox_beta)
        with pytest.raises(TenantIsolationError):
            repo_alpha.fail_outbox_with_retry_or_dlq(
                outbox_beta, error_detail="err", retry_delay_seconds=5.0
            )
    engine.dispose()


def test_secrets_log_redaction_and_repo_scanner_rules(tmp_path: Path) -> None:
    # Build synthetic credentials dynamically so static repo secret scanners never false-positive.
    fake_pem = (
        "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE_SYNTHETIC\n-----END " + "RSA PRIVATE KEY-----"
    )
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_ghp = "ghp_" + "1234567890abcdefghij1234"
    fake_slack = "xoxb-" + "1234567890-abcdefghij"
    fake_basic = "Basic " + "dXNlcjpzdXBlcnNlY3JldA=="
    fake_db = "postgresql+psycopg://orion_app:" + "DbPass12345@postgres:5432/orion_shield"

    raw_log = (
        f"auth={fake_basic} db={fake_db} key={fake_pem} "
        f"aws={fake_aws} gh={fake_ghp} slack={fake_slack}"
    )
    scrubbed = redact_sensitive_text(raw_log)
    leaked_items = (
        "dXNlcjpzdXBlcnNlY3JldA==",
        "DbPass12345",
        "MIIE_SYNTHETIC",
        fake_aws,
        fake_ghp,
        fake_slack,
    )
    for leaked in leaked_items:
        assert leaked not in scrubbed
    assert "postgresql+psycopg://***REDACTED***@postgres:5432/orion_shield" in scrubbed

    fake_repo = tmp_path / "repo_check"
    (fake_repo / "tests" / "fixtures" / "mime").mkdir(parents=True)
    (fake_repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (fake_repo / "cert.pem").write_text(fake_pem, encoding="utf-8")
    (fake_repo / "notes.txt").write_text(f"leak {fake_aws}\n", encoding="utf-8")
    (fake_repo / "tests" / "fixtures" / "mime" / "bad.eml").write_text(
        "From: person@realcompany.com\r\n\r\nhttps://login.realcompany.com/auth\r\n",
        encoding="utf-8",
    )

    violations = scan_repository(fake_repo)
    assert any("Forbidden local .env file" in v for v in violations)
    assert any("Forbidden key/certificate file" in v for v in violations)
    assert any("aws_access_key" in v for v in violations)
    assert any("realcompany.com" in v for v in violations)
    assert scan_repository() == []


def test_compose_dev_bindings_locked_dependencies_and_permissions(tmp_path: Path) -> None:
    dev_compose = yaml.safe_load(
        (REPO_ROOT / "infra" / "compose" / "docker-compose.dev.yml").read_text(encoding="utf-8")
    )
    for svc_name, svc in dev_compose["services"].items():
        for mapping in svc.get("ports", []):
            assert str(mapping).startswith("127.0.0.1:"), (
                f"{svc_name} dev port must bind to 127.0.0.1 only: {mapping}"
            )
            assert "0.0.0.0" not in str(mapping)  # noqa: S104
        for vol in svc.get("volumes", []):
            assert "docker.sock" not in str(vol)

    for lock_name in ("requirements.lock", "requirements-dev.lock"):
        lines = (REPO_ROOT / lock_name).read_text(encoding="utf-8").splitlines()
        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("-r "):
                continue
            assert "==" in line, f"{lock_name} entry must use exact == pin: {line}"

    secure_dir = tmp_path / "ephemeral_secure"
    with ephemeral_raw_file(b"raw synthetic mime", max_bytes=1024, base_dir=secure_dir) as (
        raw_path,
        proof,
    ):
        assert raw_path.exists()
        if os.name == "posix":
            assert stat.S_IMODE(secure_dir.stat().st_mode) == 0o700
            assert stat.S_IMODE(raw_path.stat().st_mode) == 0o600
    assert proof.deleted is True
    assert proof.verified_absent is True
    assert not any(secure_dir.iterdir())


def test_retention_purge_ephemeral_files_and_db_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime(2026, 11, 27, 18, 0, tzinfo=UTC)

    # 1. Ephemeral TTL purge (skip symlinks, keep fresh files, wipe & unlink stale files)
    eph_dir = tmp_path / "eph_ttl"
    eph_dir.mkdir()
    stale = eph_dir / "orion_raw_stale.eml.tmp"
    fresh = eph_dir / "orion_raw_fresh.eml.tmp"
    outside_target = tmp_path / "outside_protected.txt"
    outside_target.write_text("do-not-wipe", encoding="utf-8")
    stale.write_bytes(b"SENSITIVE_STALE_RAW")
    fresh.write_bytes(b"RECENT_RAW")

    old_epoch = (now - timedelta(hours=30)).timestamp()
    fresh_epoch = (now - timedelta(hours=2)).timestamp()
    os.utime(stale, (old_epoch, old_epoch))
    os.utime(fresh, (fresh_epoch, fresh_epoch))

    symlink_path = eph_dir / "orion_raw_link.eml.tmp"
    used_real_symlink = False
    try:
        symlink_path.symlink_to(outside_target)
        used_real_symlink = True
    except OSError:
        symlink_path.write_text("simulated-link", encoding="utf-8")
        os.utime(symlink_path, (old_epoch, old_epoch))
        orig_is_symlink = Path.is_symlink
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda self: True if self == symlink_path else orig_is_symlink(self),
        )

    eph_report = purge_expired_ephemeral_files(eph_dir, max_age_hours=24.0, now_utc=now)
    assert not stale.exists()
    assert fresh.exists()
    assert outside_target.read_text(encoding="utf-8") == "do-not-wipe"
    assert eph_report.deleted_count == 1
    assert eph_report.skipped_symlinks == 1
    assert eph_report.bytes_wiped == len(b"SENSITIVE_STALE_RAW")
    if not used_real_symlink:
        monkeypatch.undo()

    # 2. Tenant-scoped DB retention purge (90d findings/analyses/incidents/health, 180d audit)
    engine, session_factory = _setup_migrated_sqlite(tmp_path, "retention_t16.db")
    old_95 = now - timedelta(days=95)
    old_200 = now - timedelta(days=200)
    recent_5 = now - timedelta(days=5)

    with session_factory() as session:
        alpha = StorageRepository(session, "tenant-alpha")
        beta = StorageRepository(session, "tenant-beta")

        for repo, label in ((alpha, "alpha"), (beta, "beta")):
            msg, _, _ = repo.register_message_and_job_idempotent(
                RawMessageRef(
                    provider=ProviderType.SYNTHETIC,
                    tenant_id=repo.tenant_id,
                    mailbox_id=f"mbx-{label}",
                    folder_id="Inbox",
                    immutable_id=f"imm-{label}-old",
                    received_at_utc=old_95,
                )
            )
            an_old, inc_old = repo.record_analysis_and_incident_idempotent(
                message_ref_id=msg.id,
                dto=_sample_dto(repo.tenant_id, f"imm-{label}-old", old_95),
                policy_version="0.1.0",
                correlation_id=f"corr-{label}-old",
                incident_severity="medium",
                incident_score=40,
            )
            an_old.created_at_utc = old_95
            assert inc_old is not None
            repo.record_findings(
                analysis_id=an_old.id,
                findings=[
                    RuleFinding(
                        rule_id="R02_NEW_SENDER",
                        rule_version="1.0.0",
                        correlation_group="sender_novelty",
                        state="match",
                        weight=10,
                        confidence=0.8,
                        source="test",
                        observed_at_utc=old_95,
                        observation_redacted="Old finding",
                    )
                ],
            )
            h_old = repo.record_health_event(component="worker", status="ok", detail="old")
            h_old.recorded_at_utc = old_95
            ob_done, _ = repo.enqueue_outbox_idempotent(
                idempotency_key=f"ob-done-{label}",
                event_type="incident_opened",
                aggregate_type="incident",
                aggregate_id=str(inc_old.id),
                payload={"ok": True},
            )
            ob_done.status = "dispatched"
            ob_done.updated_at_utc = old_95
            aud_old = repo.record_audit_event(
                actor="worker",
                action="old_action",
                object_type="tenant",
                object_id=repo.tenant_id,
                reason="old audit",
                outcome="ok",
                correlation_id=f"corr-aud-{label}",
            )
            aud_old.occurred_at_utc = old_200

        # Add recent + pending records for tenant-alpha that MUST survive purge
        msg_rec, _, _ = alpha.register_message_and_job_idempotent(
            RawMessageRef(
                provider=ProviderType.SYNTHETIC,
                tenant_id="tenant-alpha",
                mailbox_id="mbx-alpha",
                folder_id="Inbox",
                immutable_id="imm-alpha-recent",
                received_at_utc=recent_5,
            )
        )
        an_rec, _ = alpha.record_analysis_and_incident_idempotent(
            message_ref_id=msg_rec.id,
            dto=_sample_dto("tenant-alpha", "imm-alpha-recent", recent_5),
            policy_version="0.1.0",
            correlation_id="corr-alpha-recent",
            incident_severity="low",
            incident_score=10,
        )
        an_rec.created_at_utc = recent_5
        ob_pending, _ = alpha.enqueue_outbox_idempotent(
            idempotency_key="ob-pending-alpha",
            event_type="incident_opened",
            aggregate_type="incident",
            aggregate_id="pending-1",
            payload={"pending": True},
        )
        ob_pending.updated_at_utc = old_95
        session.commit()

        purge_report = alpha.purge_expired_records(
            now_utc=now,
            findings_retention_days=90,
            audit_retention_days=180,
            health_retention_days=90,
            outbox_retention_days=90,
            correlation_id="corr-purge-1",
        )
        session.commit()

        assert purge_report.analyses_deleted == 1
        assert purge_report.findings_deleted == 1
        assert purge_report.incidents_deleted == 1
        assert purge_report.health_events_deleted >= 1
        assert purge_report.outbox_events_deleted >= 1
        assert purge_report.audit_events_deleted == 1

        def _count_for_tenant(model: Any, tid: str) -> int:
            return len(list(session.scalars(select(model).where(model.tenant_id == tid))))

        # tenant-alpha keeps recent analysis + pending outbox + fresh purge audit
        assert _count_for_tenant(AnalysisRecord, "tenant-alpha") == 1
        assert _count_for_tenant(FindingRecord, "tenant-alpha") == 0
        assert _count_for_tenant(HealthEventRecord, "tenant-alpha") == 0
        alpha_outbox = list(
            session.scalars(
                select(NotificationOutboxRecord).where(
                    NotificationOutboxRecord.tenant_id == "tenant-alpha"
                )
            )
        )
        alpha_outbox_keys = {o.idempotency_key for o in alpha_outbox}
        assert "ob-done-alpha" not in alpha_outbox_keys
        assert "ob-pending-alpha" in alpha_outbox_keys
        alpha_audits = list(
            session.scalars(
                select(AuditEventRecord).where(AuditEventRecord.tenant_id == "tenant-alpha")
            )
        )
        assert any(a.action == "retention_purge_executed" for a in alpha_audits)
        assert not any(a.action == "old_action" for a in alpha_audits)

        # tenant-beta remains 100% untouched
        assert _count_for_tenant(AnalysisRecord, "tenant-beta") == 1
        assert _count_for_tenant(FindingRecord, "tenant-beta") == 1
        assert _count_for_tenant(IncidentRecord, "tenant-beta") == 1
        assert _count_for_tenant(AuditEventRecord, "tenant-beta") == 2
    engine.dispose()
