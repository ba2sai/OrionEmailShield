"""Offline unit tests for T22 Slack/SMTP alerting, M365PocRunner, and daily summary."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config

from apps.worker.daily_summary import render_daily_summary_markdown
from apps.worker.poc_runner import M365PocRunner
from apps.worker.processor import MessageJobWorker
from apps.worker.queue import InMemoryJobQueue
from packages.analyzers.rdap_dns import (
    DomainIntelService,
    DomainLookupPolicy,
    InMemoryDomainIntelCache,
    MockDnsProvider,
    MockRdapProvider,
    RdapResult,
    SlidingWindowRateLimiter,
)
from packages.analyzers.scanners import MockClamAvScanner, MockRspamdScanner
from packages.connectors.base.interface import ProviderConnector
from packages.connectors.base.models import (
    AttachmentRef,
    AuthorizedMailbox,
    ConnectorHealth,
    ProviderType,
    RawMessageRef,
    SyncBatch,
    SyncCursor,
)
from packages.notifications import (
    CompositeAlertDispatcher,
    NotificationConfig,
    NotificationDeliveryError,
    SlackWebhookSender,
    SmtpAlertSender,
    load_notification_config_from_env,
)
from packages.rules import RuleEngine
from packages.storage import (
    NotificationOutboxRecord,
    StorageRepository,
    create_db_engine,
    create_session_factory,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "mime"


def _synthetic_slack_url(suffix: str = "T000TEST0/B000TEST0/SYNTHETICTOKEN") -> str:
    return "https://hooks.slack.com/services/" + suffix


def _setup_migrated_sqlite(tmp_path: Path, db_name: str = "t22_poc.db") -> tuple[Any, Any]:
    db_url = f"sqlite:///{(tmp_path / db_name).as_posix()}"
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    return engine, create_session_factory(engine)


class _RecordingSmtpClient:
    def __init__(self, sent_log: list[dict[str, Any]], *, fail_send: bool = False) -> None:
        self.sent_log = sent_log
        self.fail_send = fail_send
        self.logged_in: tuple[str, str] | None = None
        self.quit_called = False

    def login(self, user: str, password: str) -> None:
        self.logged_in = (user, password)

    def send_message(self, msg: Any, to_addrs: list[str] | None = None) -> None:
        if self.fail_send:
            raise OSError("synthetic smtp transport failure")
        self.sent_log.append(
            {
                "from": msg["From"],
                "to": msg["To"],
                "to_addrs": list(to_addrs or ()),
                "subject": msg["Subject"],
                "alert_type": msg["X-Orion-Alert-Type"],
                "body": msg.get_content(),
            }
        )

    def quit(self) -> None:
        self.quit_called = True


class _FakeM365Connector(ProviderConnector):
    def __init__(
        self,
        messages: dict[str, tuple[RawMessageRef, bytes]],
        mailboxes: list[AuthorizedMailbox] | None = None,
    ) -> None:
        self.messages = messages
        self.mailboxes = mailboxes or []
        self.sync_calls = 0

    def list_authorized_mailboxes(self, tenant_id: str) -> list[AuthorizedMailbox]:
        return [m for m in self.mailboxes if m.tenant_id == tenant_id]

    def healthcheck(self, tenant_id: str) -> ConnectorHealth:
        return ConnectorHealth(
            provider=ProviderType.M365,
            tenant_id=tenant_id,
            healthy=True,
            status_code=200,
            detail="ok",
        )

    def initial_sync(
        self,
        mailbox: AuthorizedMailbox,
        cutoff_utc: datetime,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        del cutoff_utc
        self.sync_calls += 1
        refs = tuple(
            ref
            for ref, _ in self.messages.values()
            if ref.mailbox_id == mailbox.mailbox_id
        )[:max_items]
        cursor = SyncCursor(
            provider=ProviderType.M365,
            tenant_id=mailbox.tenant_id,
            mailbox_id=mailbox.mailbox_id,
            folder_id="Inbox",
            opaque_token="delta-token-v1",
            updated_at_utc=datetime.now(UTC),
        )
        return SyncBatch(items=refs, next_cursor=cursor, excluded_count=0)

    def sync(
        self,
        mailbox: AuthorizedMailbox,
        cursor: SyncCursor,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        del max_items
        self.sync_calls += 1
        return SyncBatch(items=(), next_cursor=cursor, excluded_count=0)

    def fetch_message_mime(
        self,
        message_ref: RawMessageRef,
        *,
        max_bytes: int = 25_000_000,
    ) -> bytes:
        raw = self.messages[message_ref.immutable_id][1]
        if len(raw) > max_bytes:
            raise ValueError("Exceeds max_bytes")
        return raw

    def fetch_attachment(
        self,
        attachment_ref: AttachmentRef,
        *,
        max_bytes: int,
    ) -> bytes:
        del attachment_ref, max_bytes
        return b""

    def revoke(self, tenant_id: str) -> bool:
        del tenant_id
        return True


def test_load_notification_config_filters_placeholders_and_parses_roles() -> None:
    env = {
        "ORION_TENANT_ID": "tenant-poc",
        "ORION_ALERT_SLACK_WEBHOOK_URL": _synthetic_slack_url(),
        "ORION_SMTP_HOST": "smtp.relay.example",
        "ORION_SMTP_PORT": "587",
        "ORION_SMTP_USERNAME": "alerts-user",
        "ORION_SMTP_PASSWORD": "synthetic-smtp-password",
        "ORION_SMTP_FROM": "alerts@sender.invalid",
        "ORION_SMTP_USE_STARTTLS": "true",
        "ORION_SMTP_USE_SSL": "false",
        "ORION_ALERT_IMMEDIATE_SMTP_TO": "sec@operator.example, real-sec@corp.invalid-placeholder",
        "ORION_ALERT_SUMMARY_SMTP_TO": "it@firm.example, sec@operator.example",
        "ORION_IMMEDIATE_ALERT_MIN_SEVERITY": "high",
    }
    filtered_cfg = load_notification_config_from_env(env)
    assert filtered_cfg.immediate_alert_recipients == ("real-sec@corp.invalid-placeholder",)
    assert filtered_cfg.daily_summary_recipients == ()

    test_cfg = load_notification_config_from_env(env, allow_placeholder_recipients=True)
    assert test_cfg.slack_enabled is True
    assert test_cfg.smtp_enabled is True
    assert test_cfg.immediate_alert_recipients == (
        "sec@operator.example",
        "real-sec@corp.invalid-placeholder",
    )
    assert test_cfg.daily_summary_recipients == ("it@firm.example", "sec@operator.example")

    from scripts.m365.run_poc_cycle import _parse_mailbox_aliases

    mbxs = ("a@firm.example", "b@firm.example")
    assert _parse_mailbox_aliases("a@firm.example:Socio-1,b@firm.example:Finanzas", mbxs) == {
        "a@firm.example": "Socio-1",
        "b@firm.example": "Finanzas",
    }
    assert _parse_mailbox_aliases("Direccion,Contabilidad", mbxs) == {
        "a@firm.example": "Direccion",
        "b@firm.example": "Contabilidad",
    }


def test_slack_and_smtp_senders_and_composite_routing() -> None:
    slack_payloads: list[dict[str, Any]] = []
    sent_emails: list[dict[str, Any]] = []

    def _slack_handler(request: httpx.Request) -> httpx.Response:
        slack_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, text="ok")

    cfg = NotificationConfig(
        tenant_id="tenant-poc",
        slack_webhook_url=_synthetic_slack_url(),
        smtp_host="smtp.relay.test",
        smtp_port=587,
        smtp_username="mailer",
        smtp_password="smtp-secret-value",
        smtp_from="orion@relay.test",
        smtp_use_starttls=True,
        smtp_use_ssl=False,
        immediate_alert_recipients=("alerts@operator.test",),
        daily_summary_recipients=("it@client.test", "alerts@operator.test"),
        immediate_alert_min_severity="high",
    )
    dispatcher = CompositeAlertDispatcher(
        cfg,
        slack_transport=httpx.MockTransport(_slack_handler),
        smtp_factory=lambda *a, **kw: _RecordingSmtpClient(sent_emails),
    )

    high_event = NotificationOutboxRecord(
        tenant_id="tenant-poc",
        idempotency_key="alert:1",
        event_type="incident_opened",
        aggregate_type="incident",
        aggregate_id="inc-001",
        payload_redacted_json={
            "incident_id": "inc-001",
            "mailbox_alias": "poc-mbx-01",
            "severity": "high",
            "score": 78,
            "classification": "suspicion",
            "matched_rules": ["R03_LOOKALIKE_DOMAIN", "R07_FINANCIAL_SOCIAL_ENG"],
            "summary_redacted": "Lookalike + financial urgency observed.",
        },
    )
    res_high = dispatcher.dispatch_outbox_event(high_event)
    assert res_high.immediate_sent is True
    assert res_high.slack_status == "sent"
    assert res_high.smtp_status == "sent"
    assert len(slack_payloads) == 1
    assert "poc-mbx-01" in slack_payloads[0]["text"]
    assert len(sent_emails) == 1
    assert sent_emails[0]["to_addrs"] == ["alerts@operator.test"]
    assert "sospecha no equivale a fraude confirmado" in sent_emails[0]["body"]

    # Medium suspicion below 'high' threshold is deferred to daily summary
    med_event = NotificationOutboxRecord(
        tenant_id="tenant-poc",
        idempotency_key="alert:2",
        event_type="incident_opened",
        aggregate_type="incident",
        aggregate_id="inc-002",
        payload_redacted_json={
            "incident_id": "inc-002",
            "mailbox_alias": "poc-mbx-02",
            "severity": "medium",
            "score": 40,
            "classification": "suspicion",
            "matched_rules": ["R02_NEW_SENDER"],
        },
    )
    res_med = dispatcher.dispatch_outbox_event(med_event)
    assert res_med.immediate_sent is False
    assert res_med.skipped_reason == "deferred_to_daily_summary"
    assert len(sent_emails) == 1

    # Soft HTML/text truncation unanalyzable (score=0) defers to daily summary
    soft_trunc = NotificationOutboxRecord(
        tenant_id="tenant-poc",
        idempotency_key="alert:soft-trunc",
        event_type="incident_opened",
        aggregate_type="incident",
        aggregate_id="inc-soft-1",
        payload_redacted_json={
            "incident_id": "inc-soft-1",
            "mailbox_alias": "poc-mbx-02",
            "severity": "medium",
            "score": 0,
            "classification": "unanalyzable",
            "anomalies": [
                "untrusted_auth_results_present",
                "html_or_text_limit_exceeded",
                "dangerous_html_elements_stripped",
            ],
        },
    )
    res_soft = dispatcher.dispatch_outbox_event(soft_trunc)
    assert res_soft.immediate_sent is False
    assert res_soft.skipped_reason == "deferred_to_daily_summary"

    # Encrypted archive unanalyzable stays immediate even with medium severity
    enc_unanalyzable = NotificationOutboxRecord(
        tenant_id="tenant-poc",
        idempotency_key="alert:enc-1",
        event_type="incident_opened",
        aggregate_type="incident",
        aggregate_id="inc-enc-1",
        payload_redacted_json={
            "incident_id": "inc-enc-1",
            "mailbox_alias": "poc-mbx-02",
            "severity": "medium",
            "score": 45,
            "classification": "unanalyzable",
            "anomalies": ["archive_unanalyzable_encrypted"],
        },
    )
    res_enc = dispatcher.dispatch_outbox_event(enc_unanalyzable)
    assert res_enc.immediate_sent is True
    assert res_enc.slack_status == "sent"

    # Daily summary goes to BOTH daily_summary_recipients + Slack
    sum_statuses = dispatcher.send_daily_summary(
        subject="[Orion Shield] Resumen Diario",
        markdown_body="# Resumen\nContenido sanitizado",
    )
    assert sum_statuses == {"smtp_summary": "sent", "slack": "sent"}
    assert sent_emails[-1]["to_addrs"] == ["it@client.test", "alerts@operator.test"]

    # Test alert with include_summary_recipients=True tests all 3 channels
    test_statuses = dispatcher.send_test_alert(include_summary_recipients=True)
    assert test_statuses == {"slack": "sent", "smtp_immediate": "sent", "smtp_summary": "sent"}

    # Operational events (provider_disconnected, job_dead_lettered, reconciliation_gap)
    for ev_type, agg_type in (
        ("provider_disconnected", "mailbox"),
        ("job_dead_lettered", "job"),
        ("reconciliation_gap", "mailbox"),
    ):
        op_ev = NotificationOutboxRecord(
            tenant_id="tenant-poc",
            idempotency_key=f"op:{ev_type}",
            event_type=ev_type,
            aggregate_type=agg_type,
            aggregate_id="agg-1",
            payload_redacted_json={"mailbox_alias": "poc-mbx-01", "detail": "synthetic error"},
        )
        res_op = dispatcher(op_ev)
        assert res_op.immediate_sent is True
        assert res_op.slack_status == "sent"
        assert res_op.smtp_status == "sent"


def test_slack_and_smtp_failures_raise_delivery_error() -> None:
    def _redirect_handler(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(302, headers={"Location": "https://evil.example/steal"})

    sender = SlackWebhookSender(
        _synthetic_slack_url(),
        transport=httpx.MockTransport(_redirect_handler),
    )
    with pytest.raises(NotificationDeliveryError, match="redirect blocked"):
        sender.send_text("hello")

    sender_500 = SlackWebhookSender(
        _synthetic_slack_url(),
        transport=httpx.MockTransport(lambda req: httpx.Response(500, text="server error")),
    )
    with pytest.raises(NotificationDeliveryError, match="HTTP 500"):
        sender_500.send_text("hello")

    cfg = NotificationConfig(
        tenant_id="tenant-poc",
        smtp_host="smtp.relay.test",
        smtp_port=465,
        smtp_use_starttls=False,
        smtp_use_ssl=True,
        smtp_from="orion@relay.test",
        immediate_alert_recipients=("alerts@operator.test",),
    )
    smtp_sender = SmtpAlertSender(
        cfg,
        smtp_factory=lambda *a, **kw: _RecordingSmtpClient([], fail_send=True),
    )
    with pytest.raises(NotificationDeliveryError, match="SMTP delivery failed"):
        smtp_sender.send_email(
            recipients=("alerts@operator.test",),
            subject="Test",
            body="Test body",
        )

    dispatcher_fail = CompositeAlertDispatcher(
        NotificationConfig(
            tenant_id="tenant-poc",
            slack_webhook_url=_synthetic_slack_url(),
            smtp_host="smtp.relay.test",
            smtp_from="orion@relay.test",
            immediate_alert_recipients=("alerts@operator.test",),
            daily_summary_recipients=("it@client.test",),
        ),
        slack_transport=httpx.MockTransport(lambda req: httpx.Response(503, text="unavailable")),
        smtp_factory=lambda *a, **kw: _RecordingSmtpClient([], fail_send=True),
    )
    inc_ev = NotificationOutboxRecord(
        tenant_id="tenant-poc",
        idempotency_key="alert:fail",
        event_type="incident_opened",
        aggregate_type="incident",
        aggregate_id="inc-fail",
        payload_redacted_json={"severity": "critical", "classification": "confirmed_malware"},
    )
    with pytest.raises(NotificationDeliveryError):
        dispatcher_fail.dispatch_outbox_event(inc_ev)
    with pytest.raises(NotificationDeliveryError):
        dispatcher_fail.send_daily_summary(subject="Summary", markdown_body="# Summary")
    with pytest.raises(NotificationDeliveryError):
        dispatcher_fail.send_test_alert(include_summary_recipients=True)


def test_m365_poc_runner_full_cycle_and_daily_summary(tmp_path: Path) -> None:
    now = datetime(2026, 11, 27, 20, 0, tzinfo=UTC)
    tenant_id = "tenant-poc-t22"
    mbx = AuthorizedMailbox(
        provider=ProviderType.M365,
        tenant_id=tenant_id,
        mailbox_id="mbx-poc-01@despacho.example",
        address_pseudonym="poc-mbx-01",
        folders=("Inbox",),
    )

    benign_raw = (FIXTURES_DIR / "01_legit_es_consulta.eml").read_bytes()
    suspect_raw = (FIXTURES_DIR / "04_suspect_lawyer_pattern.eml").read_bytes()
    malware_raw = (FIXTURES_DIR / "09_benign_attachment_hash.eml").read_bytes()

    ref_benign = RawMessageRef(
        provider=ProviderType.M365,
        tenant_id=tenant_id,
        mailbox_id=mbx.mailbox_id,
        folder_id="Inbox",
        immutable_id="imm-benign-01",
        received_at_utc=now - timedelta(minutes=15),
    )
    ref_suspect = RawMessageRef(
        provider=ProviderType.M365,
        tenant_id=tenant_id,
        mailbox_id=mbx.mailbox_id,
        folder_id="Inbox",
        immutable_id="imm-suspect-02",
        received_at_utc=now - timedelta(minutes=10),
    )
    ref_malware = RawMessageRef(
        provider=ProviderType.M365,
        tenant_id=tenant_id,
        mailbox_id=mbx.mailbox_id,
        folder_id="Inbox",
        immutable_id="imm-malware-03",
        received_at_utc=now - timedelta(minutes=5),
    )
    connector = _FakeM365Connector(
        {
            ref_benign.immutable_id: (ref_benign, benign_raw),
            ref_suspect.immutable_id: (ref_suspect, suspect_raw),
            ref_malware.immutable_id: (ref_malware, malware_raw),
        }
    )

    engine, session_factory = _setup_migrated_sqlite(tmp_path)
    slack_posts: list[str] = []
    smtp_sent: list[dict[str, Any]] = []

    try:
        malware_sha = hashlib.sha256(malware_raw).hexdigest()
        clamav = MockClamAvScanner(
            verdicts_by_sha256={malware_sha: ("malware_confirmed", "Eicar-Test-Signature")},
            clock=lambda: now,
        )
        rspamd = MockRspamdScanner(clock=lambda: now)
        domain_intel = DomainIntelService(
            rdap_provider=MockRdapProvider(
                responses={
                    "firma-cliente.example": RdapResult(
                        registrable_domain="firma-cliente.example",
                        status="ok",
                        source="mock_rdap",
                        observed_at_utc=now,
                        domain_age_days=1200,
                    ),
                    "estudio-reciente-uno.example": RdapResult(
                        registrable_domain="estudio-reciente-uno.example",
                        status="ok",
                        source="mock_rdap",
                        observed_at_utc=now,
                        domain_age_days=4,
                    ),
                },
                default_status="ok",
            ),
            dns_provider=MockDnsProvider(default_status="ok"),
            cache=InMemoryDomainIntelCache(),
            rate_limiter=SlidingWindowRateLimiter(max_requests=500, window_seconds=60.0),
            policy=DomainLookupPolicy(allow_reserved_test_domains=True),
            clock=lambda: now,
        )

        notif_cfg = NotificationConfig(
            tenant_id=tenant_id,
            slack_webhook_url=_synthetic_slack_url(),
            smtp_host="smtp.relay.test",
            smtp_from="orion@relay.test",
            immediate_alert_recipients=("alerts@operator.test",),
            daily_summary_recipients=("it@client.test", "alerts@operator.test"),
            immediate_alert_min_severity="high",
        )
        dispatcher = CompositeAlertDispatcher(
            notif_cfg,
            slack_transport=httpx.MockTransport(
                lambda req: (
                    slack_posts.append(json.loads(req.content.decode("utf-8"))["text"])
                    or httpx.Response(200, text="ok")
                )
            ),
            smtp_factory=lambda *a, **kw: _RecordingSmtpClient(smtp_sent),
        )

        worker = MessageJobWorker(
            session_factory=session_factory,
            tenant_id=tenant_id,
            queue=InMemoryJobQueue(tenant_id=tenant_id),
            domain_intel_service=domain_intel,
            rspamd_scanner=rspamd,
            clamav_scanner=clamav,
            rule_engine=RuleEngine(),
            protected_domains=("despacho.example",),
        )
        eph_dir = tmp_path / "ephemeral"
        runner = M365PocRunner(
            worker=worker,
            connector=connector,
            mailboxes=(mbx,),
            cutoff_utc=now - timedelta(hours=1),
            dispatcher=dispatcher,
            ephemeral_dir=eph_dir,
            clamav_scanner=clamav,
            rspamd_scanner=rspamd,
        )

        summary1 = runner.run_cycle(run_reconcile=True, run_retention_purge=True)
        assert summary1.mailboxes_synced == 1
        assert summary1.jobs_enqueued == 3
        assert summary1.jobs_processed == 3
        assert summary1.jobs_succeeded == 3
        assert summary1.outbox_failed == 0
        assert summary1.reconciliation_reports == 1
        assert summary1.retention_purged is True
        assert summary1.scanner_health == {"clamav": "ok", "rspamd": "ok"}
        # Confirmed malware triggers immediate critical alert; suspect fixture triggers medium/high
        assert len(slack_posts) >= 1
        assert len(smtp_sent) >= 1
        assert any("confirmed_malware" in mail["subject"] for mail in smtp_sent)
        # Re-running cycle with cursor sends zero duplicate alerts
        prev_mails = len(smtp_sent)
        summary2 = runner.run_cycle()
        assert summary2.jobs_enqueued == 0
        assert len(smtp_sent) == prev_mails

        with session_factory() as session:
            repo = StorageRepository(session, tenant_id)
            daily_metrics = repo.get_daily_summary_metrics(
                since_utc=now - timedelta(hours=24),
                until_utc=datetime.now(UTC) + timedelta(minutes=1),
            )
            assert daily_metrics.messages_observed == 3
            assert daily_metrics.messages_analyzed == 3
            assert daily_metrics.coverage_ratio == 1.0
            assert daily_metrics.incidents_by_label.get("confirmed_malware", 0) == 1
            assert daily_metrics.top_matched_rules

            md = render_daily_summary_markdown(
                daily_metrics,
                tenant_id=tenant_id,
                monitored_folders=("Inbox",),
                mailbox_count=5,
            )
            assert "Inbox" in md
            assert "Junk Email" in md
            assert "poc-mbx-01" in md
            assert "mbx-poc-01@despacho.example" not in md
            assert "100.0%" in md
            # Confirm findings actually persisted cleanly
            assert uuid.UUID(daily_metrics.incident_rows[0]["incident_id"])
    finally:
        engine.dispose()
