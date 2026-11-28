import { useState, type FormEvent } from "react";
import { ShieldCheck } from "lucide-react";
import { api, type SessionInfo } from "../api/client";

interface LoginViewProps {
  onSuccess: (session: SessionInfo) => void;
}

export function LoginView({ onSuccess }: LoginViewProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const session = await api.login(username.trim(), password);
      onSuccess(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error de autenticación");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="login-wrapper">
      <div className="login-card">
        <div className="brand" style={{ marginBottom: "1rem" }}>
          <ShieldCheck size={28} color="#38bdf8" />
          <div>
            <div className="brand-title">Orion Email Shield</div>
            <div className="brand-sub">Consola SOC — Solo Lectura (MVP)</div>
          </div>
        </div>

        <p style={{ fontSize: "0.84rem", color: "var(--text-muted)", marginBottom: "1.1rem" }}>
          Acceso restringido a operadores autorizados por Twingate ZTNA. Sin cuerpos crudos ni IA activa.
        </p>

        {error && <div className="alert-error">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-field">
            <label htmlFor="username">Usuario</label>
            <input
              id="username"
              className="input"
              type="text"
              autoComplete="username"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>

          <div className="form-field">
            <label htmlFor="password">Contraseña</label>
            <input
              id="password"
              className="input"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>

          <button
            className="btn btn-primary"
            type="submit"
            disabled={submitting}
            style={{ width: "100%", justifyContent: "center" }}
          >
            {submitting ? "Verificando..." : "Iniciar sesión segura"}
          </button>
        </form>
      </div>
    </div>
  );
}
