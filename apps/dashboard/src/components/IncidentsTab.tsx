import { useEffect, useState, type FormEvent } from "react";
import { Cpu, RefreshCw } from "lucide-react";
import {
  api,
  type IncidentDetail,
  type IncidentListItem,
  type SessionInfo,
} from "../api/client";

interface IncidentsTabProps {
  session: SessionInfo;
  hideAddresses: boolean;
}

function severityBadgeClass(sev: string): string {
  const s = sev.toLowerCase();
  if (s === "critical") return "badge badge-critical";
  if (s === "high") return "badge badge-high";
  if (s === "medium") return "badge badge-medium";
  return "badge badge-low";
}

export function IncidentsTab({ session, hideAddresses }: IncidentsTabProps) {
  const [items, setItems] = useState<IncidentListItem[]>([]);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [classification, setClassification] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [decision, setDecision] = useState("false_positive");
  const [notes, setNotes] = useState("");
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [aiLoading, setAiLoading] = useState(false);

  const canReview = session.role === "analyst" || session.role === "admin";
  const aiFinding = detail?.findings.find((f) => f.rule_id === "R11_AI_BEC_ADVISORY");
  const aiEvidence = (aiFinding?.evidence_redacted ?? {}) as Record<string, unknown>;

  async function loadList() {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listIncidents({
        severity: severity || undefined,
        status: statusFilter || undefined,
        classification: classification || undefined,
        limit: 100,
      });
      setItems(res.items);
      setTotal(res.total);
      if (res.items.length > 0 && !selectedId) {
        setSelectedId(res.items[0].incident_id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error cargando incidentes");
    } finally {
      setLoading(false);
    }
  }

  async function loadDetail(id: string) {
    try {
      const d = await api.getIncidentDetail(id);
      setDetail(d);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error cargando detalle");
    }
  }

  useEffect(() => {
    void loadList();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severity, statusFilter, classification]);

  useEffect(() => {
    if (selectedId) {
      void loadDetail(selectedId);
    }
  }, [selectedId]);

  async function handleReviewSubmit(e: FormEvent) {
    e.preventDefault();
    if (!selectedId) return;
    setFeedback(null);
    setError(null);
    try {
      await api.submitReview(selectedId, decision, notes);
      setNotes("");
      setFeedback("Revisión guardada localmente en PostgreSQL y audit_event.");
      await Promise.all([loadList(), loadDetail(selectedId)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error al guardar revisión");
    }
  }

  async function handleAiAnalyze() {
    if (!selectedId) return;
    setAiLoading(true);
    setFeedback(null);
    setError(null);
    try {
      const updated = await api.analyzeIncidentWithAi(selectedId);
      setDetail(updated);
      setFeedback(
        "Análisis IA (advisory — señales redactadas) completado y registrado en PostgreSQL."
      );
      await loadList();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error ejecutando análisis IA");
    } finally {
      setAiLoading(false);
    }
  }

  return (
    <div>
      <div className="filters-bar">
        <select
          className="select"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="">Todas las severidades</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          className="select"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="">Todos los estados</option>
          <option value="open">Abiertos (open)</option>
          <option value="confirmed_tp">Confirmado TP</option>
          <option value="closed_fp">Cerrado FP</option>
          <option value="closed_benign">Benigno esperado</option>
          <option value="escalated">Escalado</option>
        </select>

        <select
          className="select"
          value={classification}
          onChange={(e) => setClassification(e.target.value)}
        >
          <option value="">Todas las clasificaciones</option>
          <option value="confirmed_malware">confirmed_malware</option>
          <option value="suspicion">suspicion</option>
          <option value="unanalyzable">unanalyzable</option>
        </select>

        <button className="btn" type="button" onClick={() => void loadList()} disabled={loading}>
          <RefreshCw size={15} /> Recargar ({total})
        </button>
      </div>

      {error && <div className="alert-error">{error}</div>}
      {feedback && <div className="alert-ok">{feedback}</div>}

      <div className="split-layout">
        <div className="card">
          <h3 className="card-title">Inbox de Incidentes ({total})</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Fecha UTC</th>
                  <th>Buzón</th>
                  <th>Sev.</th>
                  <th>Score</th>
                  <th>Clasificación</th>
                  <th>Estado</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr
                    key={item.incident_id}
                    className={`clickable ${selectedId === item.incident_id ? "selected" : ""}`}
                    onClick={() => setSelectedId(item.incident_id)}
                  >
                    <td className="mono">{item.created_at_utc.slice(0, 19)}</td>
                    <td>
                      <div className="mono">{item.mailbox_alias}</div>
                      {!hideAddresses && item.mailbox_address && (
                        <div className="mono" style={{ fontSize: "0.74rem", color: "var(--text-muted)" }}>
                          {item.mailbox_address}
                        </div>
                      )}
                    </td>
                    <td>
                      <span className={severityBadgeClass(item.severity)}>{item.severity}</span>
                    </td>
                    <td>{item.score}</td>
                    <td className="mono">{item.classification_label}</td>
                    <td>
                      <span className="badge badge-neutral">{item.status}</span>
                    </td>
                  </tr>
                ))}
                {items.length === 0 && (
                  <tr>
                    <td colSpan={6} style={{ color: "var(--text-muted)" }}>
                      No hay incidentes que coincidan con el filtro.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <h3 className="card-title">Evidencia Explicable & Triage TP/FP</h3>
          {!detail ? (
            <div style={{ color: "var(--text-muted)", fontSize: "0.86rem" }}>
              Selecciona un incidente de la lista para ver sus reglas R01–R10 y registrar veredicto.
            </div>
          ) : (
            <div>
              <div style={{ marginBottom: "0.85rem", fontSize: "0.84rem" }}>
                <div>
                  <strong>ID:</strong> <span className="mono">{detail.incident_id}</span>
                </div>
                <div>
                  <strong>Buzón:</strong> <span className="mono">{detail.mailbox_alias}</span>
                  {!hideAddresses && detail.mailbox_address && (
                    <span className="mono" style={{ color: "var(--text-muted)" }}>
                      {" "}
                      ({detail.mailbox_address})
                    </span>
                  )}{" "}
                  | <strong>Estado:</strong>{" "}
                  <span className="badge badge-neutral">{detail.status}</span>
                </div>
                <div>
                  <strong>Parseo:</strong>{" "}
                  <span className="mono">{detail.analysis.parse_status}</span> |{" "}
                  <strong>SHA-256 raw:</strong>{" "}
                  <span className="mono">{detail.analysis.raw_sha256.slice(0, 16)}…</span>
                </div>
                <div style={{ marginTop: "0.35rem", color: "var(--text-muted)" }}>
                  {detail.summary_redacted}
                </div>
              </div>

              <h4 style={{ margin: "0.75rem 0 0.4rem 0", fontSize: "0.86rem" }}>
                Análisis IA (Advisory — R11)
              </h4>
              <div
                className="card"
                style={{
                  marginBottom: "0.9rem",
                  padding: "0.75rem",
                  background: "var(--bg-elevated, var(--bg))",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: "0.5rem",
                    flexWrap: "wrap",
                    marginBottom: "0.45rem",
                  }}
                >
                  <span style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                    Solo señales redactadas (nunca rebaja malware ni reglas críticas).
                  </span>
                  {session.ai_enabled && canReview && (
                    <button
                      className="btn"
                      type="button"
                      onClick={() => void handleAiAnalyze()}
                      disabled={aiLoading}
                    >
                      <Cpu size={14} />{" "}
                      {aiLoading
                        ? "Analizando..."
                        : aiFinding
                          ? "Re-analizar con IA"
                          : "Analizar con IA"}
                    </button>
                  )}
                </div>
                {aiFinding ? (
                  <div style={{ fontSize: "0.82rem" }}>
                    <div style={{ marginBottom: "0.3rem" }}>
                      <span
                        className={`badge ${
                          aiFinding.state === "match" ? "badge-high" : "badge-neutral"
                        }`}
                      >
                        {String(aiEvidence.verdict ?? aiFinding.state)}
                      </span>{" "}
                      <strong>+{aiFinding.weight} pts</strong> |{" "}
                      <span>
                        Confianza: {(aiFinding.confidence * 100).toFixed(0)}%
                      </span>{" "}
                      |{" "}
                      <span className="mono">
                        {String(aiEvidence.model ?? session.ai_model ?? "ai")}
                      </span>
                    </div>
                    {typeof aiEvidence.explanation_es === "string" && (
                      <div style={{ marginBottom: "0.25rem" }}>
                        {aiEvidence.explanation_es}
                      </div>
                    )}
                    {Array.isArray(aiEvidence.tactics) && aiEvidence.tactics.length > 0 && (
                      <div style={{ color: "var(--text-muted)", marginBottom: "0.2rem" }}>
                        <strong>Tácticas:</strong>{" "}
                        {aiEvidence.tactics.map((t) => String(t)).join(", ")}
                      </div>
                    )}
                    {typeof aiEvidence.recommended_action_es === "string" && (
                      <div style={{ color: "var(--text-muted)", marginBottom: "0.2rem" }}>
                        <strong>Sugerencia:</strong> {aiEvidence.recommended_action_es}
                      </div>
                    )}
                    <div className="mono" style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
                      Modo: {String(aiEvidence.trigger_mode ?? "n/a")} | Tokens:{" "}
                      {String(aiEvidence.total_tok_count ?? aiEvidence.total_tokens ?? 0)} | Latencia:{" "}
                      {String(aiEvidence.latency_ms ?? 0)} ms
                    </div>
                  </div>
                ) : (
                  <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>
                    {session.ai_enabled
                      ? "Aún no evaluado con IA en este incidente."
                      : "Capa IA desactivada (ORION_AI_ENABLED=false)."}
                  </div>
                )}
              </div>

              <h4 style={{ margin: "0.75rem 0 0.4rem 0", fontSize: "0.86rem" }}>
                Hallazgos por Regla (cero cuerpo crudo)
              </h4>
              <div className="table-wrap" style={{ marginBottom: "0.9rem" }}>
                <table>
                  <thead>
                    <tr>
                      <th>Regla</th>
                      <th>Estado</th>
                      <th>Peso</th>
                      <th>Observación redactada</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detail.findings.map((f) => (
                      <tr key={f.id}>
                        <td className="mono">{f.rule_id}</td>
                        <td>
                          <span
                            className={`badge ${
                              f.state === "match"
                                ? "badge-high"
                                : f.state === "unknown"
                                  ? "badge-medium"
                                  : "badge-neutral"
                            }`}
                          >
                            {f.state}
                          </span>
                        </td>
                        <td>{f.weight}</td>
                        <td style={{ fontSize: "0.8rem" }}>{f.observation_redacted}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {detail.reviews.length > 0 && (
                <div style={{ marginBottom: "0.9rem" }}>
                  <h4 style={{ margin: "0 0 0.4rem 0", fontSize: "0.86rem" }}>
                    Historial de Revisiones
                  </h4>
                  {detail.reviews.map((rev) => (
                    <div
                      key={rev.id}
                      style={{
                        borderLeft: "2px solid var(--accent)",
                        paddingLeft: "0.6rem",
                        marginBottom: "0.45rem",
                        fontSize: "0.82rem",
                      }}
                    >
                      <strong>{rev.actor}</strong> → <span className="mono">{rev.decision}</span>{" "}
                      <span className="mono" style={{ color: "var(--text-muted)" }}>
                        ({rev.created_at_utc.slice(0, 19)})
                      </span>
                      {rev.notes_redacted && <div>{rev.notes_redacted}</div>}
                    </div>
                  ))}
                </div>
              )}

              {canReview ? (
                <form onSubmit={handleReviewSubmit}>
                  <h4 style={{ margin: "0 0 0.5rem 0", fontSize: "0.86rem" }}>
                    Registrar veredicto humano (solo DB local)
                  </h4>
                  <div className="filters-bar">
                    <select
                      className="select"
                      value={decision}
                      onChange={(e) => setDecision(e.target.value)}
                    >
                      <option value="false_positive">Falso Positivo (FP)</option>
                      <option value="benign_expected">Benigno esperado (archivo cifrado/legítimo)</option>
                      <option value="true_positive">Verdadero Positivo (TP)</option>
                      <option value="escalated">Escalar a cliente</option>
                    </select>
                    <button className="btn btn-primary" type="submit">
                      Guardar revisión
                    </button>
                  </div>
                  <textarea
                    className="textarea"
                    placeholder="Nota breve redactada (ej: ZIP cifrado esperado de cliente conocido)..."
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                  />
                </form>
              ) : (
                <div style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                  Tu rol (<span className="mono">{session.role}</span>) es de solo lectura.
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
