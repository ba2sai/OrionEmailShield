import { useEffect, useState, type FormEvent } from "react";
import { Trash2 } from "lucide-react";
import { api, type AllowlistItem, type SessionInfo } from "../api/client";

interface AllowlistTabProps {
  session: SessionInfo;
}

export function AllowlistTab({ session }: AllowlistTabProps) {
  const [items, setItems] = useState<AllowlistItem[]>([]);
  const [scopeType, setScopeType] = useState("registrable_domain");
  const [scopeValue, setScopeValue] = useState("");
  const [justification, setJustification] = useState("");
  const [expiresDays, setExpiresDays] = useState(14);
  const [error, setError] = useState<string | null>(null);
  const [okMsg, setOkMsg] = useState<string | null>(null);

  const isAdmin = session.role === "admin";

  async function load() {
    setError(null);
    try {
      const rows = await api.listAllowlists(true);
      setItems(rows);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error cargando allowlists");
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setOkMsg(null);
    try {
      await api.createAllowlist({
        scope_type: scopeType,
        scope_value: scopeValue.trim(),
        justification: justification.trim(),
        expires_in_days: expiresDays,
      });
      setScopeValue("");
      setJustification("");
      setOkMsg("Excepción creada con vencimiento obligatorio (nunca anula malware confirmado).");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error creando excepción");
    }
  }

  async function handleRevoke(id: string) {
    setError(null);
    setOkMsg(null);
    try {
      await api.revokeAllowlist(id, "Revocada por operador desde consola SOC");
      setOkMsg("Excepción revocada y registrada en auditoría.");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error revocando excepción");
    }
  }

  return (
    <div className="split-layout">
      <div className="card">
        <h3 className="card-title">Allowlist con Vencimiento (S15 / T41)</h3>
        {error && <div className="alert-error">{error}</div>}
        {okMsg && <div className="alert-ok">{okMsg}</div>}
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Alcance</th>
                <th>Valor</th>
                <th>Expira UTC</th>
                <th>Estado</th>
                <th>Justificación</th>
                <th>Acción</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id}>
                  <td className="mono">{item.scope_type}</td>
                  <td className="mono">{item.scope_value}</td>
                  <td className="mono">{item.expires_at_utc.slice(0, 10)}</td>
                  <td>
                    <span className={`badge ${item.is_active ? "badge-ok" : "badge-neutral"}`}>
                      {item.is_active ? "activa" : "revocada"}
                    </span>
                  </td>
                  <td style={{ fontSize: "0.8rem" }}>{item.justification}</td>
                  <td>
                    {isAdmin && item.is_active ? (
                      <button
                        className="btn btn-danger"
                        type="button"
                        onClick={() => void handleRevoke(item.id)}
                      >
                        <Trash2 size={14} /> Revocar
                      </button>
                    ) : (
                      "—"
                    )}
                  </td>
                </tr>
              ))}
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} style={{ color: "var(--text-muted)" }}>
                    Sin excepciones registradas.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <h3 className="card-title">Nueva Excepción Acotada</h3>
        <p style={{ fontSize: "0.82rem", color: "var(--text-muted)", marginBottom: "0.9rem" }}>
          Regla obligatoria: <strong>cannot_override_malware = true</strong>. Una excepción jamás
          suprime malware confirmado ni adjuntos cifrados no analizables.
        </p>

        {isAdmin ? (
          <form onSubmit={handleCreate}>
            <div className="form-field">
              <label htmlFor="scope-type">Tipo de alcance</label>
              <select
                id="scope-type"
                className="select"
                style={{ width: "100%" }}
                value={scopeType}
                onChange={(e) => setScopeType(e.target.value)}
              >
                <option value="registrable_domain">Dominio registrable (eTLD+1)</option>
                <option value="sender_address">Dirección exacta de remitente</option>
              </select>
            </div>

            <div className="form-field">
              <label htmlFor="scope-value">Dominio / Remitente</label>
              <input
                id="scope-value"
                className="input"
                type="text"
                required
                placeholder="proveedor-verificado.example"
                value={scopeValue}
                onChange={(e) => setScopeValue(e.target.value)}
              />
            </div>

            <div className="form-field">
              <label htmlFor="expires-days">Vigencia (1 a 90 días)</label>
              <input
                id="expires-days"
                className="input"
                type="number"
                min={1}
                max={90}
                required
                value={expiresDays}
                onChange={(e) => setExpiresDays(Number(e.target.value))}
              />
            </div>

            <div className="form-field">
              <label htmlFor="justif">Justificación documentada</label>
              <textarea
                id="justif"
                className="textarea"
                required
                minLength={3}
                placeholder="Ej: Dominio recién registrado de contraparte verificada fuera de banda."
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
              />
            </div>

            <button className="btn btn-primary" type="submit">
              Crear excepción temporal
            </button>
          </form>
        ) : (
          <div style={{ fontSize: "0.84rem", color: "var(--text-muted)" }}>
            Solo usuarios con rol <span className="mono">admin</span> pueden crear o revocar
            excepciones.
          </div>
        )}
      </div>
    </div>
  );
}
