# Backlog — Fase 1 (Fundaciones y Motor Offline) y Mapa de Fases

**Fuente de verdad:** PRD (`P01–P11`), Seguridad (`S01–S14`), Backlog (`T00–T62`).  
**Regla de avance:** No iniciar **Fase 2** ni acceder a buzones reales sin superar **G1** y contar con autorización escrita (**T00–T03**).

## Estado de Fase 1 (`T10–T16`, `G1`)

| ID | Dependencias | Estado | Descripción y alcance | Criterios de aceptación |
| :--- | :--- | :--- | :--- | :--- |
| **T10** | — | `done` | Scaffold de repo privado, `README.md`, `AGENTS.md`, `SECURITY.md`, `.gitignore`, `.env.example` sin secretos, `ADR-0001`, lockfiles Python 3.12, Docker Compose endurecido mínimo (`postgres` + `redis` fijados por digest), CI (`ruff`, `mypy`, `pytest`, `bandit`, `pip-audit`, `gitleaks`, SBOM) y stub `/v1/health`. | Build reproducible, Compose válido sin puertos públicos ni `root`, CI y checks locales pasan, cero secretos/PII. |
| **T11** | T10 | `done` | Contrato read-only `ProviderConnector`, DTO proveedor-neutral (`NormalizedEmailDTO`), redacción de logs y borrado efímero verificado, normalización IDNA/PSL offline, sanitizer HTML offline, inspector ZIP en memoria y `BoundedMimeParser` + corpus sintético RFC 2606. | Cero red y cero ejecución durante parseo; pruebas negativas de límites MIME, zip bomb, XSS, headers duplicados/spoofed, Unicode y borrado de raw pasan. |
| **T12** | T10, T11 | `done` | PostgreSQL + migraciones Alembic, Redis/jobs, idempotencia (`message_ref`, `job`, `incident`, `notification_outbox`), retry con jitter/`Retry-After`, DLQ, checkpoints durables posteriores al encolado, outbox, `audit_event` y reconciliación. | Replay o caída de worker no duplica incidencias; fallos observables y fail-closed; SQL parametrizado; integración real Postgres 16 + Redis 7.4 verificada. |
| **T13** | T11, T12 | `done` | Conector pasivo RDAP/DNS con PSL/IDNA (`packages/analyzers/rdap_dns`), caché TTL positivo y negative caching (memoria y Redis), sliding-window rate limit, guardia SSRF/confidencialidad y proveedores mock. | Registra fuente y timestamp UTC; error/timeout/sin fecha -> `unknown`/`timeout`/`error` (nunca limpio); bloquea dominios confidenciales, internos, IPs privadas y URLs con tokens; 100% tests offline. |
| **T14** | T11, T12 | `done` | Rspamd (modo scanner `/checkv2`) y ClamAV (`clamd` `INSTREAM`) aislados en red interna Docker (`profiles: scanners`), límites de recursos, verificación de frescura de firmas y manejo fail-closed de cifrados/límites/EICAR. | EICAR detectado en memoria (sin archivo literal en repo), archivos cifrados/error marcados no analizables, símbolos SMTP separados de contenido, cero puertos públicos ni `docker.sock`. |
| **T15** | T11, T13, T14 | `done` | Motor de reglas explicables y scoring `0–100` versionado (`packages/rules`), deduplicación de señales correlacionadas, soporte `unknown` (0 pts), allowlist con expiración (sin anular malware) y umbrales iniciales (`<30`, `30–59`, `60–79`, `>=80`). | Regla emite `rule_id`, `version`, observación redactada, fuente, timestamp, `confidence`, estado y peso; fixtures legítimos ES/EN/PT sin alertas críticas injustificadas; sospecha != fraude confirmado. |
| **T16** | T10–T15 | `done` | Revisión integral `S01–S14`, ampliación de threat model y pruebas negativas de SSRF, XSS, IDOR, secretos, logs, permisos, red aislada y retención/borrado. | Cero hallazgos críticos o altos sin mitigar; excepciones documentadas y aprobadas. |
| **G1** | T16 | `done` | **Gate 1:** Demo offline completa (`scripts/run_g1_offline_demo.py`), reporte de pruebas/cobertura/latencia p95 ([gate-G1-report.md](gate-G1-report.md)) y revisión de seguridad. | Aprobación explícita antes de iniciar Fase 2 o tocar cuentas reales. |

## Referencia de fases fuera de alcance actual (no implementar sin gate)

- **Fase 0 (`T00–T03`, `G0`):** Entrevistas, inventario sin credenciales, contrato piloto y Ley 81, corpus ampliado, autorización G0.
- **Fase 2 (`T20–T23`, `G2`):** Conector M365 (Entra app + certificado + Exchange Application RBAC scoped `Mail.Read`), delta sync, hardening Proxmox y piloto 14 días.
- **Fase 3 (`T30–T34`, `G3`):** Validación política Google API / `gmail.readonly`, conector Workspace, plantilla VPS dedicada y pilotos.
- **Fase 4 (`T40–T44`, `G4`):** API completa de incidentes/revisión/políticas, dashboard React mínimo (solo VPN), reportes, backups cifrados + restore drill, offboarding.
- **Fase 5 (`T50–T52`):** Control plane central de salud y métricas minimizadas por mTLS (sin cuerpos ni identidades).
- **Fase 6 (`T60–T62`, `G5`):** Evaluación offline de IA local estrictamente JSON sin herramientas y diseño de contención supervisada con aprobación contractual separada.
