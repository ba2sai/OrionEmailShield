"""Sanitized Markdown daily PoC summary formatter (never includes raw email content)."""

from __future__ import annotations

from datetime import UTC

from packages.privacy.redaction import redact_sensitive_text
from packages.storage.repository import DailySummaryMetrics


def render_daily_summary_markdown(
    metrics: DailySummaryMetrics,
    *,
    tenant_id: str,
    monitored_folders: tuple[str, ...] = ("Inbox",),
    mailbox_count: int = 5,
) -> str:
    """Render a sanitized Markdown summary for daily operator FP/TP triage."""
    start_iso = metrics.window_start_utc.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    end_iso = metrics.window_end_utc.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    folders_str = ", ".join(monitored_folders) if monitored_folders else "Inbox"
    coverage_pct = round(metrics.coverage_ratio * 100.0, 2)

    lines: list[str] = [
        f"# Orion Email Shield — Resumen Diario PoC ({end_iso[:10]})",
        "",
        f"- **Tenant ID:** `{redact_sensitive_text(tenant_id)}`",
        f"- **Ventana UTC:** `{start_iso}` -> `{end_iso}`",
        (
            f"- **Alcance PoC:** `{mailbox_count}` buzones piloto, "
            "modo post-delivery **solo lectura** (`ORION_AI_ENABLED=false`)"
        ),
        (
            f"- **Carpetas monitoreadas:** `{folders_str}` "
            "*(nota explícita: carpetas fuera de este alcance, como `Junk Email`, "
            "quedan excluidas en la PoC)*"
        ),
        "",
        "## Cobertura y volumen observado",
        "| Métrica | Cantidad |",
        "| :--- | ---: |",
        f"| Mensajes observados | {metrics.messages_observed} |",
        f"| Analizados OK | {metrics.messages_analyzed} |",
        f"| Parciales (`partial_limit_exceeded`) | {metrics.messages_partial} |",
        f"| Fallidos | {metrics.messages_failed} |",
        f"| Dead-lettered (DLQ) | {metrics.messages_dead_lettered} |",
        f"| Cobertura efectiva (`(analizados + parciales) / observados`) | {coverage_pct}% |",
        f"| Outbox pendiente / DLQ | {metrics.pending_outbox_count} / {metrics.dlq_outbox_count} |",
        "",
        "## Incidentes abiertos en la ventana",
        f"- **Por severidad:** `{metrics.incidents_by_severity}`",
        f"- **Por clasificación:** `{metrics.incidents_by_label}`",
    ]

    if metrics.top_matched_rules:
        rules_text = ", ".join(f"{rid} ({cnt})" for rid, cnt in metrics.top_matched_rules)
    else:
        rules_text = "ninguna"
    lines.append(f"- **Top reglas activadas:** `{rules_text}`")
    lines.append("")

    if metrics.incident_rows:
        lines.extend(
            [
                (
                    "| ID Incidente | Fecha UTC | Buzón (seudónimo) | Severidad | "
                    "Score | Clasificación | Resumen redactado | Veredicto (TP/FP) |"
                ),
                "| :--- | :--- | :--- | :--- | ---: | :--- | :--- | :--- |",
            ]
        )
        for row in metrics.incident_rows:
            inc_id = redact_sensitive_text(str(row["incident_id"]))[:36]
            created = str(row["created_at_utc"])[:19]
            alias = redact_sensitive_text(str(row["mailbox_alias"]))[:64]
            sev = str(row["severity"]).upper()
            score = int(row["score"])
            label = redact_sensitive_text(str(row["classification_label"]))[:32]
            summary = redact_sensitive_text(str(row["summary_redacted"])).replace("|", "/")[:140]
            lines.append(
                f"| `{inc_id}` | `{created}` | `{alias}` | `{sev}` | "
                f"{score} | `{label}` | {summary} | `[ ] TP / [ ] FP` |"
            )
    else:
        lines.append("_Sin incidentes abiertos en esta ventana._")

    lines.extend(["", "## Salud reciente de componentes"])
    if metrics.recent_health_events:
        for ev in metrics.recent_health_events:
            comp = redact_sensitive_text(str(ev["component"]))
            status = redact_sensitive_text(str(ev["status"]))
            detail = redact_sensitive_text(str(ev["detail_redacted"]))[:160]
            ts = str(ev["recorded_at_utc"])[:19]
            lines.append(f"- `{ts}` **{comp}** (`{status}`): {detail}")
    else:
        lines.append("- Sin eventos de salud recientes registrados en esta ventana.")

    lines.extend(
        [
            "",
            "---",
            (
                "> **Aviso:** Puntuación heurística explicable; sospecha no equivale a fraude "
                "confirmado y nunca ejecuta contención automática. "
                "Este reporte omite cuerpos crudos, adjuntos y credenciales."
            ),
        ]
    )
    return redact_sensitive_text("\n".join(lines))
