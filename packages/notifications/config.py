"""Typed, SSRF- and TLS-enforced configuration for Slack and SMTP alerts (T22)."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ALLOWED_SLACK_WEBHOOK_HOSTS: frozenset[str] = frozenset({"hooks.slack.com"})
ImmediateAlertSeverity = Literal["medium", "high", "critical"]

_EMAIL_LIKE_RE = re.compile(r"^[^@\s\r\n]+@[^@\s\r\n]+\.[^@\s\r\n]+$")


def validate_no_crlf(value: str, field_name: str) -> str:
    """Reject CR, LF, and NUL characters to prevent SMTP/HTTP header injection (S07)."""
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"{field_name} contains forbidden control characters (CR/LF/NUL).")
    return value


def validate_slack_webhook_url(url: str) -> str:
    """Restrict Slack webhooks strictly to https://hooks.slack.com/services/... (S05)."""
    clean = url.strip()
    if not clean:
        raise ValueError("Slack webhook URL must not be empty.")
    validate_no_crlf(clean, "slack_webhook_url")
    if any(ch.isspace() for ch in clean):
        raise ValueError("slack_webhook_url must not contain whitespace (ssrf_blocked).")

    parts = urlsplit(clean)
    if parts.scheme.lower() != "https":
        raise ValueError("Slack webhook URL must use HTTPS (ssrf_blocked).")
    if parts.username or parts.password:
        raise ValueError("Slack webhook URL must not embed credentials (ssrf_blocked).")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if host not in ALLOWED_SLACK_WEBHOOK_HOSTS:
        raise ValueError(
            f"Untrusted Slack webhook host '{host or 'empty'}' "
            "rejected by SSRF guard (ssrf_blocked)."
        )
    if parts.query or parts.fragment:
        raise ValueError("Slack webhook URL must not include query or fragment parameters.")

    path_segments = [seg for seg in parts.path.split("/") if seg]
    if len(path_segments) < 4 or path_segments[0] != "services":
        raise ValueError(
            "Slack webhook path must match '/services/<workspace>/<channel>/<token>'."
        )
    return clean


def _validate_email(addr: str, field_name: str) -> str:
    clean = validate_no_crlf(addr.strip(), field_name)
    if not _EMAIL_LIKE_RE.match(clean):
        raise ValueError(f"{field_name} entry '{clean}' is not a valid email address.")
    return clean


class NotificationConfig(BaseModel):
    """Configuration for sanitized outbound alerts (Slack webhook + TLS SMTP)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str = Field(min_length=1, max_length=128)
    slack_webhook_url: str | None = Field(default=None, repr=False)
    smtp_host: str | None = Field(default=None, max_length=255)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = Field(default=None, max_length=256)
    smtp_password: str | None = Field(default=None, repr=False)
    smtp_from: str | None = Field(default=None, max_length=256)
    smtp_use_starttls: bool = True
    smtp_use_ssl: bool = False
    immediate_alert_recipients: tuple[str, ...] = ()
    daily_summary_recipients: tuple[str, ...] = ()
    immediate_alert_min_severity: ImmediateAlertSeverity = "high"
    timeout_seconds: float = Field(default=15.0, gt=0.0, le=60.0)

    @field_validator("slack_webhook_url")
    @classmethod
    def _check_slack_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_slack_webhook_url(value)

    @field_validator("smtp_host", "smtp_username")
    @classmethod
    def _check_smtp_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        clean = validate_no_crlf(value.strip(), "smtp_field")
        return clean or None

    @field_validator("smtp_from")
    @classmethod
    def _check_smtp_from(cls, value: str | None) -> str | None:
        if value is None:
            return None
        clean = value.strip()
        if not clean:
            return None
        return _validate_email(clean, "smtp_from")

    @field_validator("immediate_alert_recipients", "daily_summary_recipients")
    @classmethod
    def _check_recipient_list(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in values:
            normalized = _validate_email(item, "smtp_recipient")
            lowered = normalized.lower()
            if lowered not in seen:
                seen.add(lowered)
                cleaned.append(normalized)
        return tuple(cleaned)

    @model_validator(mode="after")
    def _check_smtp_tls_requirements(self) -> NotificationConfig:
        if self.smtp_use_starttls and self.smtp_use_ssl:
            raise ValueError("smtp_use_starttls and smtp_use_ssl are mutually exclusive.")
        if self.smtp_host is not None:
            if not (self.smtp_use_starttls or self.smtp_use_ssl):
                raise ValueError(
                    "Plaintext SMTP is forbidden; enable smtp_use_starttls or smtp_use_ssl."
                )
            if not self.smtp_from:
                raise ValueError("smtp_from is required when smtp_host is configured.")
        return self

    @property
    def slack_enabled(self) -> bool:
        return self.slack_webhook_url is not None

    @property
    def smtp_enabled(self) -> bool:
        return self.smtp_host is not None and self.smtp_from is not None

    def __repr__(self) -> str:
        return (
            f"NotificationConfig(tenant_id={self.tenant_id!r}, "
            f"slack_enabled={self.slack_enabled}, smtp_enabled={self.smtp_enabled}, "
            f"smtp_host={self.smtp_host!r}, smtp_port={self.smtp_port}, "
            f"immediate_recipients={len(self.immediate_alert_recipients)}, "
            f"summary_recipients={len(self.daily_summary_recipients)}, "
            "secrets='***REDACTED***')"
        )

    def __str__(self) -> str:
        return self.__repr__()


def _clean_optional_env(environ: Mapping[str, str], name: str) -> str | None:
    raw = environ.get(name, "").strip()
    if not raw or raw.startswith("CHANGE_ME_"):
        return None
    return raw


def _parse_bool_env(environ: Mapping[str, str], name: str, *, default: bool) -> bool:
    raw = environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean value '{raw}' for {name}.")


def load_notification_config_from_env(
    environ: Mapping[str, str] | None = None,
    *,
    tenant_id: str | None = None,
    allow_placeholder_recipients: bool = False,
) -> NotificationConfig:
    """Build NotificationConfig from process environment variables without storing secrets."""
    env = os.environ if environ is None else environ
    resolved_tenant = (tenant_id or _clean_optional_env(env, "ORION_TENANT_ID") or "").strip()
    if not resolved_tenant:
        raise ValueError("ORION_TENANT_ID must be set to build NotificationConfig.")

    raw_immediate = env.get("ORION_ALERT_IMMEDIATE_SMTP_TO", "").strip()
    raw_summary = env.get("ORION_ALERT_SUMMARY_SMTP_TO", "").strip()

    def _split_recipients(raw_val: str) -> tuple[str, ...]:
        if not raw_val:
            return ()
        parts = [
            p.strip()
            for p in raw_val.split(",")
            if p.strip() and not p.startswith("CHANGE_ME_")
        ]
        if allow_placeholder_recipients:
            return tuple(parts)
        return tuple(
            p for p in parts if not p.endswith((".example", ".test", ".invalid"))
        )

    min_sev_raw = env.get("ORION_IMMEDIATE_ALERT_MIN_SEVERITY", "high").strip().lower()
    if min_sev_raw not in {"medium", "high", "critical"}:
        raise ValueError(
            "ORION_IMMEDIATE_ALERT_MIN_SEVERITY must be one of: medium, high, critical."
        )
    min_sev: ImmediateAlertSeverity = min_sev_raw  # type: ignore[assignment]

    port_raw = env.get("ORION_SMTP_PORT", "587").strip() or "587"
    timeout_raw = env.get("ORION_ALERT_TIMEOUT_SECONDS", "15").strip() or "15"

    return NotificationConfig(
        tenant_id=resolved_tenant,
        slack_webhook_url=_clean_optional_env(env, "ORION_ALERT_SLACK_WEBHOOK_URL"),
        smtp_host=_clean_optional_env(env, "ORION_SMTP_HOST"),
        smtp_port=int(port_raw),
        smtp_username=_clean_optional_env(env, "ORION_SMTP_USERNAME"),
        smtp_password=_clean_optional_env(env, "ORION_SMTP_PASSWORD"),
        smtp_from=_clean_optional_env(env, "ORION_SMTP_FROM"),
        smtp_use_starttls=_parse_bool_env(env, "ORION_SMTP_USE_STARTTLS", default=True),
        smtp_use_ssl=_parse_bool_env(env, "ORION_SMTP_USE_SSL", default=False),
        immediate_alert_recipients=_split_recipients(raw_immediate),
        daily_summary_recipients=_split_recipients(raw_summary),
        immediate_alert_min_severity=min_sev,
        timeout_seconds=float(timeout_raw),
    )
