import { useEffect, useState } from "react";
import { Download, Printer } from "lucide-react";
import { api, type AuditEvent, type PocReportData } from "../api/client";

export function ReportsAuditTab() {
  const [hours, setHours] = useState(168);
  const [report, setReport] = useState<PocReportData | null>(null);
  const [audits, setAudits] = useState<AuditEvent[]>([]);
  const [error, setError] = useState<string | null>(null);

  async function load(windowHours: number) {
    setError(null);
    try {
      const [rep, aud] = await Promise.all([
        api.getPocReport(windowHours),
        api.getAudit(100),
      ]);
      setReport(rep);
      setAudits(aud);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error cargando reporte/auditoría");
    }
  }

  useEffect(() => {
    void load(hours);
  }, [hours]);

  return (
    <div>
      {error && <div className="alert-error">{error}</div>}

      <div className="card" style={{ marginBottom: "1.25rem" }}>
        <h3 className="card-title">
          <span>Reporte Ejecutivo PoC / Gate G2 (Sanitizado)</span>
        </h3>
        <div className="filters-bar no-print">
          <select
            className="select"
            value={hours}
            onChange={(e) => setHours(Number(e.target.value))}
          >
            <option value={24}>Ventana 24 horas</option>
            <option value={168}>Ventana 7 días (PoC)</option>
            <option value={336}>Ventana 14 días</option>
          </select>

          <a className="btn btn-primary" href={`/v1/reports/poc?hours=${hours}&format=markdown`}>
            <Download size={14} /> Descargar .MD
          </a>
          <a className="btn" href={`/v1/reports/poc?hours=${hours}&format=csv`}>
            <Download size={14} /> Descargar .CSV (Anti-inyección)
          </a>
          <button className="btn" type="button" onClick={() => window.print()}>
            <Printer size={14} /> Imprimir / PDF
          </button>
        </div>

        {report && (
          <div>
            <div style={{ fontSize: "0.84rem", marginBottom: "0.6rem", color: "var(--text-muted)" }}>
              Tasa FP:{" "}
              <strong>
                {report.false_positive_rate !== null
                  ? `${(report.false_positive_rate * 100).toFixed(2)}%`
                  : "sin muestras cerradas aún"}
              </strong>{" "}
              | Carpetas: <span className="mono">{report.monitored_folders.join(", ")}</span>
            </div>
            <pre className="report-pre">{report.markdown}</pre>
          </div>
        )}
      </div>

      <div className="card">
        <h3 className="card-title">Bitácora de Auditoría Correlacionable (S11)</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Fecha UTC</th>
                <th>Actor</th>
                <th>Acción</th>
                <th>Objeto</th>
                <th>Resultado</th>
                <th>Motivo redactado</th>
              </tr>
            </thead>
            <tbody>
              {audits.map((ev) => (
                <tr key={ev.id}>
                  <td className="mono">{ev.occurred_at_utc.slice(0, 19)}</td>
                  <td className="mono">{ev.actor}</td>
                  <td className="mono">{ev.action}</td>
                  <td className="mono">
                    {ev.object_type}:{ev.object_id.slice(0, 18)}
                  </td>
                  <td>
                    <span className="badge badge-neutral">{ev.outcome}</span>
                  </td>
                  <td style={{ fontSize: "0.8rem" }}>{ev.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
