"""Negative security tests for Slack/SMTP alerting, Compose on-prem, and backup scripts (T22)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from packages.notifications import (
    NotificationConfig,
    SlackWebhookSender,
    format_outbox_alert,
)
from packages.storage import NotificationOutboxRecord

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_slack_webhook_ssrf_and_redirect_guards() -> None:
    bad_urls = (
        "http://hooks.slack.com/services/T0/B0/XX",
        "https://evil.example/services/T0/B0/XX",
        "https://169.254.169.254/services/T0/B0/XX",
        "https://hooks.slack.com.attacker.example/services/T0/B0/XX",
        "https://user:pass@hooks.slack.com/services/T0/B0/XX",
        "https://hooks.slack.com/services/T0/B0",
        "https://hooks.slack.com/api/chat.postMessage",
        "https://hooks.slack.com/services/T0/B0/XX?redirect=1",
    )
    for url in bad_urls:
        with pytest.raises((ValidationError, ValueError)):
            NotificationConfig(tenant_id="t-sec", slack_webhook_url=url)
        with pytest.raises(ValueError):
            SlackWebhookSender(url)


def test_smtp_tls_enforcement_and_header_injection_blocks() -> None:
    # Plaintext SMTP forbidden
    with pytest.raises(ValidationError, match="Plaintext SMTP is forbidden"):
        NotificationConfig(
            tenant_id="t-sec",
            smtp_host="smtp.relay.test",
            smtp_from="orion@relay.test",
            smtp_use_starttls=False,
            smtp_use_ssl=False,
        )

    # Mutually exclusive STARTTLS and SSL
    with pytest.raises(ValidationError, match="mutually exclusive"):
        NotificationConfig(
            tenant_id="t-sec",
            smtp_host="smtp.relay.test",
            smtp_from="orion@relay.test",
            smtp_use_starttls=True,
            smtp_use_ssl=True,
        )

    # Missing smtp_from
    with pytest.raises(ValidationError, match="smtp_from is required"):
        NotificationConfig(
            tenant_id="t-sec",
            smtp_host="smtp.relay.test",
            smtp_use_starttls=True,
        )

    # CR/LF header injection in sender or recipient rejected
    with pytest.raises(ValidationError):
        NotificationConfig(
            tenant_id="t-sec",
            smtp_host="smtp.relay.test",
            smtp_from="orion@relay.test\r\nBcc: attacker@evil.test",
        )
    with pytest.raises(ValidationError):
        NotificationConfig(
            tenant_id="t-sec",
            smtp_host="smtp.relay.test",
            smtp_from="orion@relay.test",
            immediate_alert_recipients=("ok@operator.test\nBcc: attacker@evil.test",),
        )


def test_notification_config_and_alerts_redact_secrets_and_headers() -> None:
    secret_slack_token = "https://hooks.slack.com/services/T000/" + "B000/SUPERSECRETWEBHOOK"
    secret_smtp_pass = "UltraSecretSmtpPass!99"
    cfg = NotificationConfig(
        tenant_id="t-sec",
        slack_webhook_url=secret_slack_token,
        smtp_host="smtp.relay.test",
        smtp_username="orion",
        smtp_password=secret_smtp_pass,
        smtp_from="orion@relay.test",
        immediate_alert_recipients=("sec@operator.test",),
    )
    rendered = f"{cfg!r} {cfg!s}"
    assert "SUPERSECRETWEBHOOK" not in rendered
    assert secret_smtp_pass not in rendered
    assert "REDACTED" in rendered

    synth_bearer = "Bearer " + "eyJhbGciOiJSUzI1NiJ9.synthetic_payload.synthetic_sig"
    event = NotificationOutboxRecord(
        tenant_id="t-sec",
        idempotency_key="alert:sec",
        event_type="incident_opened",
        aggregate_type="incident",
        aggregate_id="inc-sec-1",
        payload_redacted_json={
            "severity": "critical",
            "classification": "confirmed_malware",
            "mailbox_alias": "poc-mbx-01",
            "score": 95,
            "summary_redacted": f"Leak test {synth_bearer}\r\nInjectedHeader: yes",
        },
    )
    formatted = format_outbox_alert(event)
    assert "synthetic_payload" not in formatted.subject
    assert "synthetic_payload" not in formatted.text_body
    assert "synthetic_payload" not in formatted.slack_text
    assert "\r" not in formatted.subject
    assert "\n" not in formatted.subject


def test_onprem_compose_and_backup_scripts_security_invariants() -> None:
    onprem_compose = yaml.safe_load(
        (REPO_ROOT / "infra" / "compose" / "docker-compose.onprem.yml").read_text(encoding="utf-8")
    )
    for svc_name, svc in onprem_compose["services"].items():
        for mapping in svc.get("ports", []):
            assert str(mapping).startswith("127.0.0.1:"), (
                f"{svc_name} onprem port must bind strictly to 127.0.0.1: {mapping}"
            )
            assert "0.0.0.0" not in str(mapping)  # noqa: S104
        for vol in svc.get("volumes", []):
            assert "docker.sock" not in str(vol)

    backup_sh = (REPO_ROOT / "infra" / "backup" / "backup_postgres_encrypted.sh").read_text(
        encoding="utf-8"
    )
    restore_sh = (REPO_ROOT / "infra" / "backup" / "restore_postgres_drill.sh").read_text(
        encoding="utf-8"
    )
    assert "-aes-256-cbc -pbkdf2" in backup_sh
    assert 'file:${KEY_FILE}' in backup_sh
    assert "-aes-256-cbc -pbkdf2" in restore_sh
    assert 'file:${KEY_FILE}' in restore_sh
    assert "DROP DATABASE IF EXISTS" in restore_sh
    assert "GRANTED_SECRET" not in backup_sh
