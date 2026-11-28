"""Sanitized, body-free alert message formatters for Slack and SMTP (S10/S11)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict

from packages.notifications.config import ImmediateAlertSeverity, validate_no_crlf
from packages.privacy.redaction import redact_sensitive_text
from packages.storage.models import NotificationOutboxRecord

HEURISTIC_DISCLAIMER = (
    "Alerta heurística post-delivery: sospecha no equivale a fraude confirmado; "
    "no se ejecuta contención automática y requiere revisión humana."
)

_SEVERITY_RANK: dict[str, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}

_OPERATIONAL_IMMEDIATE_EVENTS = frozenset(
    {
        "provider_disconnected",
        "job_dead_lettered",
        "reconciliation_gap",
        "test_alert",
    }
)

_CRITICAL_UNANALYZABLE_SIGNALS = frozenset(
    {
        "raw_size_limit_exceeded",
        "mime_parse_exception",
        "archive_suspicious_zip_bomb",
        "archive_unanalyzable_encrypted",
        "archive_error",
        "clamav_encrypted",
        "clamav_limit_exceeded",
        "clamav_error",
        "R10_UNANALYZABLE_ATTACHMENT",
    }
)

_SOFT_TRUNCATION_ANOMALIES = frozenset(
    {
        "html_or_text_limit_exceeded",
        "text_excerpt_truncated",
        "untrusted_auth_results_present",
        "dangerous_html_elements_stripped",
    }
)


class SanitizedAlertMessage(BaseModel):
    """Redacted outbound alert representation without raw email content or secrets."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_type: str
    severity: str
    subject: str
    text_body: str
    slack_text: str
    is_immediate_eligible: bool


def clean_header_text(value: str, *, max_len: int = 180) -> str:
    """Redact secrets and strip CR/LF/NUL control characters for safe SMTP headers."""
    redacted = redact_sensitive_text(value)
    stripped = redacted.replace("\r", " ").replace("\n", " ").replace("\x00", " ")
    collapsed = " ".join(stripped.split())
    validate_no_crlf(collapsed, "header_text")
    return collapsed[:max_len]


def _extract_rules(payload: dict[str, Any]) -> str:
    raw_rules = payload.get("matched_rules")
    if isinstance(raw_rules, list) and raw_rules:
        return ", ".join(redact_sensitive_text(str(item))[:64] for item in raw_rules[:10])
    anomalies = payload.get("anomalies")
    if isinstance(anomalies, list) and anomalies:
        return ", ".join(redact_sensitive_text(str(item))[:64] for item in anomalies[:10])
    return "none"


def format_outbox_alert(
    event: NotificationOutboxRecord,
    *,
    min_severity: ImmediateAlertSeverity = "high",
) -> SanitizedAlertMessage:
    """Format an outbox event into strictly redacted Slack & SMTP payloads."""
    payload = event.payload_redacted_json or {}
    event_type = event.event_type
    raw_severity = str(payload.get("severity") or "high").strip().lower()
    if raw_severity not in _SEVERITY_RANK:
        raw_severity = "high"

    classification = redact_sensitive_text(str(payload.get("classification") or "operational"))[:64]
    mailbox_alias = redact_sensitive_text(
        str(payload.get("mailbox_alias") or payload.get("mailbox_id") or "n/a")
    )[:128]
    score = payload.get("score")
    score_str = str(score) if isinstance(score, int) else "n/a"
    rules_str = _extract_rules(payload)
    summary_raw = str(
        payload.get("summary_redacted")
        or payload.get("detail")
        or f"Evento {event_type} registrado sin detalle adicional."
    )
    summary_safe = redact_sensitive_text(summary_raw)[:512]
    disclaimer = redact_sensitive_text(str(payload.get("disclaimer") or HEURISTIC_DISCLAIMER))[:256]

    if event_type in _OPERATIONAL_IMMEDIATE_EVENTS:
        eligible = True
    elif event_type == "incident_opened":
        raw_anomalies = {
            str(a).strip()
            for a in (payload.get("anomalies") or [])
            if isinstance(a, str) and a.strip()
        }
        raw_rules_set = {
            str(r).strip()
            for r in (payload.get("matched_rules") or [])
            if isinstance(r, str) and r.strip()
        }
        has_critical_unanalyzable = bool(
            (raw_anomalies | raw_rules_set) & _CRITICAL_UNANALYZABLE_SIGNALS
        )
        is_soft_truncation_only = (
            classification == "unanalyzable"
            and bool(raw_anomalies)
            and raw_anomalies.issubset(_SOFT_TRUNCATION_ANOMALIES)
            and not has_critical_unanalyzable
        )
        meets_min_sev = _SEVERITY_RANK.get(raw_severity, 0) >= _SEVERITY_RANK[min_severity]
        if meets_min_sev or classification == "confirmed_malware":
            eligible = True
        elif classification == "unanalyzable":
            eligible = not is_soft_truncation_only
        else:
            eligible = False
    else:
        eligible = True

    sev_upper = raw_severity.upper()
    if event_type == "incident_opened":
        subject = clean_header_text(
            f"[Orion Shield][{sev_upper}] Alerta {classification} (score={score_str}) "
            f"- {mailbox_alias}"
        )
        recommended = (
            "Revisar el incidente por ID en el resumen/registro y validar fuera de banda "
            "con el remitente o usuario antes de actuar. Nunca abrir adjuntos ni URLs sin aislar."
        )
    elif event_type == "provider_disconnected":
        subject = clean_header_text(
            f"[Orion Shield][CRITICO] Desconexion de conector Microsoft 365 ({mailbox_alias})"
        )
        recommended = (
            "Verificar certificado/App Entra, alcance RBAC y conectividad saliente "
            "en la VM Proxmox."
        )
    elif event_type == "job_dead_lettered":
        subject = clean_header_text(
            f"[Orion Shield][OPERATIVO] Trabajo enviado a DLQ ({event.aggregate_id})"
        )
        recommended = "Inspeccionar el codigo de error redactado en Postgres/health_event."
    elif event_type == "reconciliation_gap":
        subject = clean_header_text(
            f"[Orion Shield][OPERATIVO] Brecha detectada en reconciliacion ({mailbox_alias})"
        )
        recommended = (
            "Confirmar que los mensajes faltantes reencolados completen su analisis en el "
            "siguiente ciclo."
        )
    else:
        subject = clean_header_text(f"[Orion Shield][{sev_upper}] Notificacion {event_type}")
        recommended = "Verificar registro operativo en la instancia dedicada."

    lines = [
        f"Tenant: {redact_sensitive_text(event.tenant_id)}",
        f"Evento: {redact_sensitive_text(event_type)}",
        f"ID agregado / incidente: {redact_sensitive_text(event.aggregate_id)}",
        f"Buzon (seudonimo): {mailbox_alias}",
        f"Severidad: {sev_upper} | Score: {score_str} | Clasificacion: {classification}",
        f"Reglas / senales: {rules_str}",
        f"Resumen redactado: {summary_safe}",
    ]
    ai_summary_raw = str(payload.get("ai_summary_redacted") or "").strip()
    if ai_summary_raw:
        lines.append(f"Analisis IA (advisory): {redact_sensitive_text(ai_summary_raw)[:220]}")
    lines.extend(
        [
            f"Accion sugerida (MVP solo lectura): {recommended}",
            f"Aviso: {disclaimer}",
            "Privacidad: no se incluyen cuerpos crudos, adjuntos ni tokens.",
        ]
    )
    text_body = redact_sensitive_text("\n".join(lines))

    slack_lines = [
        f"*{subject}*",
        f"• *ID:* `{redact_sensitive_text(event.aggregate_id)}` | *Buzón:* `{mailbox_alias}`",
        (
            f"• *Severidad:* `{sev_upper}` | *Score:* `{score_str}` | "
            f"*Clasificación:* `{classification}`"
        ),
        f"• *Reglas / señales:* `{rules_str}`",
        f"• *Resumen:* {summary_safe}",
    ]
    if ai_summary_raw:
        slack_lines.append(
            f"• *Análisis IA (advisory):* {redact_sensitive_text(ai_summary_raw)[:220]}"
        )
    slack_lines.extend(
        [
            f"• *Acción sugerida:* {recommended}",
            f"_{disclaimer}_",
        ]
    )
    slack_text = redact_sensitive_text("\n".join(slack_lines))

    return SanitizedAlertMessage(
        event_type=event_type,
        severity=raw_severity,
        subject=subject,
        text_body=text_body,
        slack_text=slack_text,
        is_immediate_eligible=eligible,
    )
