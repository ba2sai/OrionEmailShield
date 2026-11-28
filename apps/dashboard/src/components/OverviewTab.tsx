import { Activity, MailCheck, RefreshCw } from "lucide-react";
import type { OverviewData } from "../api/client";

interface OverviewTabProps {
  data: OverviewData | null;
  hours: number;
  loading: boolean;
  hideAddresses: boolean;
  onChangeHours: (hours: number) => void;
  onRefresh: () => void;
}

export function OverviewTab({
  data,
  hours,
  loading,
  hideAddresses,
  onChangeHours,
  onRefresh,
}: OverviewTabProps) {
  if (!data) {
    return (
      <div className="card">
        {loading ? "Cargando métricas en vivo..." : "Sin datos disponibles todavía."}
      </div>
    );
  }

  const coveragePct = (data.coverage_ratio * 100).toFixed(2);
  const fpPct =
    data.false_positive_rate !== null
      ? `${(data.false_positive_rate * 100).toFixed(1)}%`
      : "Pendiente triage";
  const openCount = Object.values(data.incidents_by_severity).reduce((a, b) => a + b, 0);
  const maxRuleCount = Math.max(1, ...data.top_matched_rules.map(([, c]) => c));

  return (
    <div>
      <div className="filters-bar no-print">
        <label className="mono" htmlFor="window-select">
          Ventana:
        </label>
        <select
          id="window-select"
          className="select"
          value={hours}
          onChange={(e) => onChangeHours(Number(e.target.value))}
        >
          <option value={24}>Últimas 24 horas</option>
          <option value={48}>Últimas 48 horas</option>
          <option value={168}>Últimos 7 días (PoC)</option>
          <option value={336}>Últimos 14 días</option>
        </select>
        <button className="btn" type="button" onClick={onRefresh} disabled={loading}>
          <RefreshCw size={15} /> Actualizar
        </button>
        <span style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
          Carpetas monitoreadas:{" "}
          <strong className="mono">{data.monitored_folders.join(", ")}</strong> (Junk Email
          excluida en PoC)
        </span>
      </div>

      <div className="grid-kpis">
        <div className="card">
          <div className="kpi-label">Cobertura efectiva</div>
          <div className="kpi-value">{coveragePct}%</div>
          <div className="kpi-sub">
            {data.messages_analyzed} OK + {data.messages_partial} parciales /{" "}
            {data.messages_observed} observados
          </div>
        </div>

        <div className="card">
          <div className="kpi-label">Incidentes en ventana</div>
          <div className="kpi-value">{openCount}</div>
          <div className="kpi-sub">
            Crit: {data.incidents_by_severity.critical ?? 0} | High:{" "}
            {data.incidents_by_severity.high ?? 0} | Med: {data.incidents_by_severity.medium ?? 0}
          </div>
        </div>

        <div className="card">
          <div className="kpi-label">Tasa de Falsos Positivos</div>
          <div className="kpi-value">{fpPct}</div>
          <div className="kpi-sub">
            TP: {data.review_decisions.true_positive ?? 0} | FP:{" "}
            {(data.review_decisions.false_positive ?? 0) +
              (data.review_decisions.benign_expected ?? 0)}
          </div>
        </div>

        <div className="card">
          <div className="kpi-label">Resiliencia / DLQ</div>
          <div className="kpi-value">
            {data.messages_failed} / {data.messages_dead_lettered}
          </div>
          <div className="kpi-sub">
            Outbox pendiente: {data.pending_outbox_count} | Outbox DLQ: {data.dlq_outbox_count}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h3 className="card-title">
            <span>
              <Activity size={16} /> Top Reglas Explicables (R01–R10)
            </span>
          </h3>
          {data.top_matched_rules.length === 0 ? (
            <div style={{ color: "var(--text-muted)", fontSize: "0.86rem" }}>
              Sin reglas activadas en esta ventana.
            </div>
          ) : (
            data.top_matched_rules.map(([ruleId, count]) => (
              <div key={ruleId} className="rule-bar-row">
                <div className="rule-bar-label">
                  <span className="mono">{ruleId}</span>
                  <strong>{count}</strong>
                </div>
                <div className="rule-bar-track">
                  <div
                    className="rule-bar-fill"
                    style={{ width: `${Math.round((count / maxRuleCount) * 100)}%` }}
                  />
                </div>
              </div>
            ))
          )}
        </div>

        <div className="card">
          <h3 className="card-title">Salud de Componentes</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Hora UTC</th>
                  <th>Componente</th>
                  <th>Estado</th>
                  <th>Detalle redactado</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_health_events.map((ev, idx) => (
                  <tr key={`${ev.component}-${idx}`}>
                    <td className="mono">{ev.recorded_at_utc.slice(0, 19)}</td>
                    <td className="mono">{ev.component}</td>
                    <td>
                      <span
                        className={`badge ${
                          ev.status === "ok"
                            ? "badge-ok"
                            : ev.status === "degraded"
                              ? "badge-degraded"
                              : "badge-critical"
                        }`}
                      >
                        {ev.status}
                      </span>
                    </td>
                    <td style={{ fontSize: "0.8rem" }}>{ev.detail_redacted}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="card">
        <h3 className="card-title">
          <span>
            <MailCheck size={16} /> Buzones Monitoreados (Seudonimizados)
          </span>
        </h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Seudónimo</th>
                <th>Proveedor</th>
                <th>Carpetas</th>
                <th>Cursor</th>
                <th>Último Sync UTC</th>
                <th>Observados</th>
                <th>Analizados</th>
                <th>Parciales</th>
                <th>Fallidos</th>
              </tr>
            </thead>
            <tbody>
              {data.mailboxes.map((mbx) => (
                <tr key={mbx.mailbox_alias}>
                  <td>
                    <div className="mono">{mbx.mailbox_alias}</div>
                    {!hideAddresses && mbx.mailbox_address && (
                      <div className="mono" style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
                        {mbx.mailbox_address}
                      </div>
                    )}
                  </td>
                  <td className="mono">{mbx.provider}</td>
                  <td className="mono">{mbx.folders.join(", ")}</td>
                  <td>
                    <span
                      className={`badge ${
                        mbx.cursor_status === "active" ? "badge-ok" : "badge-degraded"
                      }`}
                    >
                      {mbx.cursor_status}
                    </span>
                  </td>
                  <td className="mono">
                    {mbx.last_synced_at_utc ? mbx.last_synced_at_utc.slice(0, 19) : "—"}
                  </td>
                  <td>{mbx.observed_count}</td>
                  <td>{mbx.analyzed_count}</td>
                  <td>{mbx.partial_count}</td>
                  <td>{mbx.failed_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
