# apps/dashboard

Consola SOC en React + TypeScript + Vite para **Orion Email Shield** (`T40–T41`):

- **Resumen PoC & Salud:** KPIs de cobertura (`analyzed + partial / observed`), tasa de falsos positivos (`FP`), estado en vivo de buzones seudonimizados (`poc-mbx-01..05`), top reglas `R01–R10` y eventos de salud.
- **Inbox de Incidentes:** filtros por severidad, estado y clasificación, detalle explicable de reglas `R01–R10` (sin cuerpos crudos) y triage humano `TP`/`FP`/`Benigno`/`Escalado` con bitácora en `audit_event`.
- **Allowlist:** creación/revocación con expiración obligatoria (`1–90` días) y regla inmutable `cannot_override_malware = true`.
- **Reportes & Auditoría:** vista previa y descarga sanitizada (`.md`, `.csv` con protección anti-inyección de fórmulas, `.json` e impresión PDF).

Compilación local:
```bash
cd apps/dashboard
npm install
npm run build
```

Despliegue en la VM Proxmox vía Docker multi-stage + Caddy TLS: ver [docs/runbooks/dashboard-deployment.md](../../docs/runbooks/dashboard-deployment.md).
