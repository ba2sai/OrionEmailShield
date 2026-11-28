"""Sanitized Slack Incoming Webhook and TLS SMTP alert dispatchers (T22)."""

from __future__ import annotations

import smtplib
import ssl
from collections.abc import Callable
from email.message import EmailMessage
from email.utils import formatdate
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict

from packages.notifications.config import NotificationConfig, validate_slack_webhook_url
from packages.notifications.formatters import (
    HEURISTIC_DISCLAIMER,
    clean_header_text,
    format_outbox_alert,
)
from packages.privacy.redaction import redact_sensitive_text
from packages.storage.models import NotificationOutboxRecord


class NotificationDeliveryError(RuntimeError):
    """Raised when Slack or SMTP notification delivery fails (fail-closed outbox retry)."""


class DispatchResult(BaseModel):
    """Outcome summary for dispatching a single NotificationOutboxRecord."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_type: str
    immediate_sent: bool
    slack_status: str
    smtp_status: str
    skipped_reason: str | None = None


class SlackWebhookSender:
    """SSRF-guarded Slack Incoming Webhook client (HTTPS hooks.slack.com, no redirects)."""

    def __init__(
        self,
        webhook_url: str,
        *,
        timeout_seconds: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._webhook_url = validate_slack_webhook_url(webhook_url)
        self._timeout_seconds = timeout_seconds
        self._transport = transport

    def send_text(self, text: str) -> None:
        """POST sanitized plain/mrkdwn text to Slack with redirects disabled."""
        safe_text = redact_sensitive_text(text)[:3500]
        try:
            with httpx.Client(
                timeout=self._timeout_seconds,
                follow_redirects=False,
                transport=self._transport,
            ) as client:
                response = client.post(
                    self._webhook_url,
                    json={"text": safe_text},
                    headers={"Content-Type": "application/json"},
                )
        except httpx.HTTPError as exc:
            raise NotificationDeliveryError(
                f"Slack webhook request failed: {redact_sensitive_text(str(exc))}"
            ) from exc

        if 300 <= response.status_code < 400:
            raise NotificationDeliveryError(
                f"Slack webhook redirect blocked (HTTP {response.status_code})."
            )
        if response.status_code < 200 or response.status_code >= 300:
            body_preview = redact_sensitive_text(response.text)[:160]
            raise NotificationDeliveryError(
                f"Slack webhook rejected payload (HTTP {response.status_code}): {body_preview}"
            )


class SmtpAlertSender:
    """TLS-enforced SMTP mailer for sanitized alerts and daily PoC summaries."""

    def __init__(
        self,
        config: NotificationConfig,
        *,
        smtp_factory: Callable[..., Any] | None = None,
    ) -> None:
        self._config = config
        self._smtp_factory = smtp_factory

    def _open_client(self) -> Any:
        host = self._config.smtp_host
        if host is None:
            raise NotificationDeliveryError("SMTP host is not configured.")
        port = self._config.smtp_port
        timeout = self._config.timeout_seconds
        tls_context = ssl.create_default_context()

        if self._smtp_factory is not None:
            return self._smtp_factory(
                host,
                port,
                timeout=timeout,
                use_ssl=self._config.smtp_use_ssl,
                use_starttls=self._config.smtp_use_starttls,
                context=tls_context,
            )

        if self._config.smtp_use_ssl:
            return smtplib.SMTP_SSL(host, port, timeout=timeout, context=tls_context)

        client = smtplib.SMTP(host, port, timeout=timeout)
        client.ehlo()
        if self._config.smtp_use_starttls:
            client.starttls(context=tls_context)
            client.ehlo()
        return client

    def send_email(
        self,
        *,
        recipients: tuple[str, ...],
        subject: str,
        body: str,
        alert_type: str = "incident",
    ) -> None:
        """Send one UTF-8 plain-text email without raw mail bodies or attachments."""
        if not self._config.smtp_enabled or self._config.smtp_from is None:
            raise NotificationDeliveryError("SMTP sender is not enabled.")
        if not recipients:
            raise NotificationDeliveryError("At least one SMTP recipient is required.")

        safe_subject = clean_header_text(subject)
        safe_alert_type = clean_header_text(alert_type, max_len=48)
        safe_body = redact_sensitive_text(body)

        msg = EmailMessage()
        msg["From"] = self._config.smtp_from
        msg["To"] = ", ".join(recipients)
        msg["Subject"] = safe_subject
        msg["Date"] = formatdate(usegmt=True)
        msg["X-Orion-Alert-Type"] = safe_alert_type
        msg.set_content(safe_body, subtype="plain", charset="utf-8")

        try:
            client = self._open_client()
            try:
                if self._config.smtp_username and self._config.smtp_password:
                    client.login(self._config.smtp_username, self._config.smtp_password)
                client.send_message(msg, to_addrs=list(recipients))
            finally:
                quit_fn = getattr(client, "quit", None)
                if callable(quit_fn):
                    try:
                        quit_fn()
                    except Exception:
                        close_fn = getattr(client, "close", None)
                        if callable(close_fn):
                            close_fn()
        except NotificationDeliveryError:
            raise
        except (OSError, smtplib.SMTPException, ssl.SSLError) as exc:
            raise NotificationDeliveryError(
                f"SMTP delivery failed: {redact_sensitive_text(str(exc))}"
            ) from exc


class CompositeAlertDispatcher:
    """Routes outbox immediate alerts and daily summaries across Slack and SMTP."""

    def __init__(
        self,
        config: NotificationConfig,
        *,
        slack_transport: httpx.BaseTransport | None = None,
        smtp_factory: Callable[..., Any] | None = None,
    ) -> None:
        self.config = config
        self.slack_sender = (
            SlackWebhookSender(
                config.slack_webhook_url,
                timeout_seconds=config.timeout_seconds,
                transport=slack_transport,
            )
            if config.slack_webhook_url
            else None
        )
        self.smtp_sender = (
            SmtpAlertSender(config, smtp_factory=smtp_factory)
            if config.smtp_enabled
            else None
        )

    def __call__(self, event: NotificationOutboxRecord) -> DispatchResult:
        return self.dispatch_outbox_event(event)

    def dispatch_outbox_event(self, event: NotificationOutboxRecord) -> DispatchResult:
        """Dispatch an outbox alert immediately if severity meets policy threshold."""
        formatted = format_outbox_alert(
            event,
            min_severity=self.config.immediate_alert_min_severity,
        )
        if not formatted.is_immediate_eligible:
            return DispatchResult(
                event_type=event.event_type,
                immediate_sent=False,
                slack_status="skipped_below_threshold",
                smtp_status="skipped_below_threshold",
                skipped_reason="deferred_to_daily_summary",
            )

        errors: list[str] = []
        slack_status = "disabled"
        smtp_status = "disabled"
        sent_any = False

        if self.slack_sender is not None:
            try:
                self.slack_sender.send_text(formatted.slack_text)
                slack_status = "sent"
                sent_any = True
            except NotificationDeliveryError as exc:
                slack_status = f"error:{redact_sensitive_text(str(exc))[:120]}"
                errors.append(str(exc))

        if self.smtp_sender is not None and self.config.immediate_alert_recipients:
            try:
                self.smtp_sender.send_email(
                    recipients=self.config.immediate_alert_recipients,
                    subject=formatted.subject,
                    body=formatted.text_body,
                    alert_type=f"immediate_{event.event_type}",
                )
                smtp_status = "sent"
                sent_any = True
            except NotificationDeliveryError as exc:
                smtp_status = f"error:{redact_sensitive_text(str(exc))[:120]}"
                errors.append(str(exc))
        elif self.smtp_sender is not None:
            smtp_status = "skipped_no_recipients"

        if errors:
            raise NotificationDeliveryError(" | ".join(errors))

        return DispatchResult(
            event_type=event.event_type,
            immediate_sent=sent_any,
            slack_status=slack_status,
            smtp_status=smtp_status,
        )

    def send_daily_summary(
        self,
        *,
        subject: str,
        markdown_body: str,
        send_email: bool = True,
        send_slack: bool = True,
    ) -> dict[str, str]:
        """Deliver sanitized daily PoC summary to configured summary recipients & Slack."""
        statuses: dict[str, str] = {"smtp_summary": "disabled", "slack": "disabled"}
        errors: list[str] = []
        redacted_body = redact_sensitive_text(markdown_body)

        if send_email and self.smtp_sender is not None:
            if self.config.daily_summary_recipients:
                try:
                    self.smtp_sender.send_email(
                        recipients=self.config.daily_summary_recipients,
                        subject=subject,
                        body=redacted_body,
                        alert_type="daily_summary",
                    )
                    statuses["smtp_summary"] = "sent"
                except NotificationDeliveryError as exc:
                    statuses["smtp_summary"] = "error"
                    errors.append(str(exc))
            else:
                statuses["smtp_summary"] = "skipped_no_recipients"

        if send_slack and self.slack_sender is not None:
            try:
                compact = f"*{clean_header_text(subject)}*\n```\n{redacted_body[:2900]}\n```"
                self.slack_sender.send_text(compact)
                statuses["slack"] = "sent"
            except NotificationDeliveryError as exc:
                statuses["slack"] = "error"
                errors.append(str(exc))

        if errors:
            raise NotificationDeliveryError(" | ".join(errors))
        return statuses

    def send_test_alert(self, *, include_summary_recipients: bool = False) -> dict[str, str]:
        """Send a sanitized connectivity check alert (zero client PII or mail content)."""
        statuses: dict[str, str] = {
            "slack": "disabled",
            "smtp_immediate": "disabled",
            "smtp_summary": "disabled",
        }
        errors: list[str] = []
        subject = clean_header_text(
            f"[Orion Shield][TEST] Verificacion de canales de alerta ({self.config.tenant_id})"
        )
        body = redact_sensitive_text(
            "\n".join(
                [
                    f"Tenant: {self.config.tenant_id}",
                    "Tipo: Prueba controlada de conectividad de alertas (T22).",
                    "Modo: Post-delivery solo lectura (ORION_AI_ENABLED=false).",
                    f"Aviso: {HEURISTIC_DISCLAIMER}",
                    "Privacidad: mensaje sintetico sin correos reales ni credenciales.",
                ]
            )
        )

        if self.slack_sender is not None:
            try:
                self.slack_sender.send_text(f"*{subject}*\n{body}")
                statuses["slack"] = "sent"
            except NotificationDeliveryError as exc:
                statuses["slack"] = "error"
                errors.append(str(exc))

        if self.smtp_sender is not None:
            if self.config.immediate_alert_recipients:
                try:
                    self.smtp_sender.send_email(
                        recipients=self.config.immediate_alert_recipients,
                        subject=f"{subject} [Inmediatas]",
                        body=body,
                        alert_type="test_immediate",
                    )
                    statuses["smtp_immediate"] = "sent"
                except NotificationDeliveryError as exc:
                    statuses["smtp_immediate"] = "error"
                    errors.append(str(exc))
            else:
                statuses["smtp_immediate"] = "skipped_no_recipients"

            if include_summary_recipients:
                if self.config.daily_summary_recipients:
                    try:
                        self.smtp_sender.send_email(
                            recipients=self.config.daily_summary_recipients,
                            subject=f"{subject} [Resumen Diario]",
                            body=body,
                            alert_type="test_summary",
                        )
                        statuses["smtp_summary"] = "sent"
                    except NotificationDeliveryError as exc:
                        statuses["smtp_summary"] = "error"
                        errors.append(str(exc))
                else:
                    statuses["smtp_summary"] = "skipped_no_recipients"

        if errors:
            raise NotificationDeliveryError(" | ".join(errors))
        return statuses
