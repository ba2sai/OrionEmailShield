"""Sanitized Slack and SMTP notification package (T22, ADR-0007)."""

from packages.notifications.config import (
    ALLOWED_SLACK_WEBHOOK_HOSTS,
    ImmediateAlertSeverity,
    NotificationConfig,
    load_notification_config_from_env,
    validate_no_crlf,
    validate_slack_webhook_url,
)
from packages.notifications.dispatcher import (
    CompositeAlertDispatcher,
    DispatchResult,
    NotificationDeliveryError,
    SlackWebhookSender,
    SmtpAlertSender,
)
from packages.notifications.formatters import (
    HEURISTIC_DISCLAIMER,
    SanitizedAlertMessage,
    clean_header_text,
    format_outbox_alert,
)

__all__ = [
    "ALLOWED_SLACK_WEBHOOK_HOSTS",
    "CompositeAlertDispatcher",
    "DispatchResult",
    "HEURISTIC_DISCLAIMER",
    "ImmediateAlertSeverity",
    "NotificationConfig",
    "NotificationDeliveryError",
    "SanitizedAlertMessage",
    "SlackWebhookSender",
    "SmtpAlertSender",
    "clean_header_text",
    "format_outbox_alert",
    "load_notification_config_from_env",
    "validate_no_crlf",
    "validate_slack_webhook_url",
]
