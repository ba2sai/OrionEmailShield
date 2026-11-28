import { useEffect, useState } from "react";
import {
  Eye,
  EyeOff,
  FileText,
  Inbox,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Moon,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { api, type OverviewData, type SessionInfo } from "./api/client";
import { AllowlistTab } from "./components/AllowlistTab";
import { IncidentsTab } from "./components/IncidentsTab";
import { LoginView } from "./components/LoginView";
import { OverviewTab } from "./components/OverviewTab";
import { ReportsAuditTab } from "./components/ReportsAuditTab";

type ActiveTab = "overview" | "incidents" | "allowlist" | "reports";

export function App() {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [tab, setTab] = useState<ActiveTab>("overview");
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [hideAddresses, setHideAddresses] = useState(false);
  const [hours, setHours] = useState(48);
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [loadingOverview, setLoadingOverview] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    let active = true;
    api
      .me()
      .then((info) => {
        if (active) setSession(info);
      })
      .catch(() => {
        if (active) setSession(null);
      })
      .finally(() => {
        if (active) setCheckingAuth(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function refreshOverview(windowHours = hours) {
    if (!session) return;
    setLoadingOverview(true);
    try {
      const data = await api.getOverview(windowHours);
      setOverview(data);
    } finally {
      setLoadingOverview(false);
    }
  }

  useEffect(() => {
    if (session) {
      void refreshOverview(hours);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session, hours]);

  async function handleLogout() {
    try {
      await api.logout();
    } finally {
      setSession(null);
      setOverview(null);
    }
  }

  if (checkingAuth) {
    return (
      <div className="login-wrapper">
        <div className="card">Verificando sesión segura...</div>
      </div>
    );
  }

  if (!session) {
    return <LoginView onSuccess={(info) => setSession(info)} />;
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <ShieldCheck size={24} color="var(--accent)" />
          <div>
            <div className="brand-title">Orion Email Shield</div>
            <div className="brand-sub">
              Tenant <span className="mono">{session.tenant_id}</span>
            </div>
          </div>
        </div>

        <div className="topbar-controls">
          <span className="badge badge-ok">Solo Lectura M365</span>
          {session.ai_enabled ? (
            <span
              className="badge badge-medium"
              title={`Modo: ${session.ai_deployment_mode ?? "external_poc_approved"}`}
            >
              IA ADVISORY ON ({session.ai_model ?? "deepseek-chat"})
            </span>
          ) : (
            <span className="badge badge-neutral">IA Apagada</span>
          )}
          <span className="mono" style={{ fontSize: "0.82rem" }}>
            {session.username} ({session.role})
          </span>
          <button
            className="btn"
            type="button"
            onClick={() => setHideAddresses((prev) => !prev)}
            title="Ocultar o mostrar correos reales durante demostraciones"
          >
            {hideAddresses ? <Eye size={15} /> : <EyeOff size={15} />}
            {hideAddresses ? "Mostrar buzones" : "Ocultar correos"}
          </button>
          <button
            className="btn"
            type="button"
            onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
            title="Cambiar tema claro/oscuro"
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
          </button>
          <button className="btn" type="button" onClick={() => void handleLogout()}>
            <LogOut size={15} /> Salir
          </button>
        </div>
      </header>

      <div className="safety-banner">
        <span>
          <strong>Modo PoC post-delivery:</strong> sospecha heurística no equivale a fraude
          confirmado y nunca ejecuta borrado o cuarentena sobre M365.
        </span>
        <span className="mono">Sin cuerpos crudos ni PII real almacenados</span>
      </div>

      <nav className="nav-tabs">
        <button
          className={`nav-tab ${tab === "overview" ? "active" : ""}`}
          type="button"
          onClick={() => setTab("overview")}
        >
          <LayoutDashboard size={16} /> Resumen PoC & Salud
        </button>
        <button
          className={`nav-tab ${tab === "incidents" ? "active" : ""}`}
          type="button"
          onClick={() => setTab("incidents")}
        >
          <Inbox size={16} /> Inbox de Incidentes
        </button>
        <button
          className={`nav-tab ${tab === "allowlist" ? "active" : ""}`}
          type="button"
          onClick={() => setTab("allowlist")}
        >
          <ListChecks size={16} /> Allowlist
        </button>
        <button
          className={`nav-tab ${tab === "reports" ? "active" : ""}`}
          type="button"
          onClick={() => setTab("reports")}
        >
          <FileText size={16} /> Reportes & Auditoría
        </button>
      </nav>

      <main className="main-content">
        {tab === "overview" && (
          <OverviewTab
            data={overview}
            hours={hours}
            loading={loadingOverview}
            hideAddresses={hideAddresses}
            onChangeHours={(h) => setHours(h)}
            onRefresh={() => void refreshOverview(hours)}
          />
        )}
        {tab === "incidents" && (
          <IncidentsTab session={session} hideAddresses={hideAddresses} />
        )}
        {tab === "allowlist" && <AllowlistTab session={session} />}
        {tab === "reports" && <ReportsAuditTab />}
      </main>
    </div>
  );
}
