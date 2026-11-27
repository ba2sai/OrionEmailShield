# Reporte de Revisión de Seguridad — Fase 1 (`T16` / `S01–S14`)

**Fecha:** 2026-11-27  
**Alcance:** Revisión integral de seguridad de la Fase 1 offline (`T10–T16`), modelado de amenazas STRIDE ampliado, remediaciones aplicadas y batería de pruebas negativas previa al **Gate G1**.

## 1. Metodología y criterios de aceptación (`T16`)

Se auditó el código fuente de `packages/`, `apps/`, `infra/`, `migrations/`, `scripts/`, `.github/workflows/ci.yml` y la suite `tests/` frente a los 14 controles obligatorios (`S01–S14`) y las reglas innegociables de `AGENTS.md`:

- **SSRF (`S05`):** validación de hosts, puertos, redirecciones, IPs privadas/CGNAT/metadata y DNS rebinding en RDAP, Rspamd y ClamAV.
- **XSS y seguridad API (`S07`):** sanitización HTML offline, encabezados HTTP (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control`), bloqueo de CORS `*` y manejo genérico de excepciones `500`.
- **IDOR y aislamiento por cliente (`S02`):** control estricto de `tenant_id` en lecturas y escrituras por ID (`message_ref_id`, `analysis_id`, `job`, `incident`, `finding`, `outbox`).
- **Secretos, logs y PII (`S03`, `S10`, `S11`):** redacción de credenciales/tokens/PEM/URLs con password, escáner de secretos y dominios sintéticos RFC 2606 en repositorio y fixtures.
- **Permisos, red aislada y supply chain (`S01`, `S04`, `S06`, `S09`, `S12`, `S13`, `S14`):** contrato read-only, Compose endurecido sin `0.0.0.0` ni `docker.sock`, digests `@sha256`, lockfiles exactos `==`, `bandit`, `pip-audit` y `ruff`.
- **Retención y borrado verificado (`S10`):** limpieza segura por TTL de temporales efímeros (protegida contra symlinks) y purga por retención en base de datos aislada por tenant.

## 2. Hallazgos remediados durante `T16`

| ID | Severidad detectada | Hallazgo en auditoría previa a cierre | Remediación implementada en `T16` |
| :--- | :--- | :--- | :--- |
| **REM-01** | Alta (IDOR) | `StorageRepository.record_findings` y `record_analysis_and_incident_idempotent` no verificaban la propiedad por `tenant_id` del `analysis_id` / `message_ref_id` padre antes de insertar registros hijos. | Se agregaron `get_analysis`, `get_incident`, `list_findings_for_analysis` acotados a `self.tenant_id` y verificación explícita que lanza `TenantIsolationError` ante IDs de otro tenant. |
| **REM-02** | Media (SSRF) | `ClamdTcpScanner` aceptaba cualquier `host` sin validar contra una lista blanca interna, a diferencia de `HttpRspamdScanner` y `HttpRdapProvider`. | Se añadió `DEFAULT_ALLOWED_CLAMAV_HOSTS` y validación fail-closed (`SsrfBlockedError`) antes de abrir sockets en `scan_bytes`, `check_version` y `ping`. |
| **REM-03** | Media (Retención / Symlink) | Faltaban rutinas automatizadas con pruebas para purgar temporales efímeros expirados (>24h) y registros históricos en PostgreSQL respetando `tenant_id` y alertas `pending`. | Se implementaron `purge_expired_ephemeral_files` (con zero-wipe + exclusión de symlinks) y `StorageRepository.purge_expired_records` con auditoría. |
| **REM-04** | Media (Logs / Secretos) | `redact_sensitive_text` no cubría cabeceras `Basic`, credenciales embebidas en URIs (`postgresql+psycopg://user:pass@...`, `redis://:...`), bloques PEM ni prefijos `AKIA`/`ghp_`/`xox*`; `check_secrets_and_pii.py` no bloqueaba extensiones `.pem`/`.key`/`.p12`/`.pfx`. | Se ampliaron las expresiones de `redaction.py` y el chequeo de extensiones prohibidas en `scripts/check_secrets_and_pii.py`. |
| **REM-05** | Media (XSS / CORS) | `html_sanitizer.py` no incluía `<template>`/`<math>`, atributos `srcset`/`poster`/`background`/`action` ni control characters en `href`; `ApiSettings` no rechazaba `cors_allow_origins=["*"]`. | Se añadieron ambos controles en `html_sanitizer.py` y `apps/api/config.py`, más alineación de `ruff` sobre `migrations` en `.github/workflows/ci.yml`. |

## 3. Evidencia de verificación automatizada (`T16`)

La batería [test_phase1_s01_s14_audit.py](file:///d:/Dev/OrionEmailShield/OrionEmailShield/tests/security/test_phase1_s01_s14_audit.py) junto con los módulos previos de `tests/security/` y `tests/unit/` verifican de forma reproducible y 100% offline:

- **SSRF:** bloqueo total de `169.254.169.254`, hosts externos, credenciales en URL, puertos no permitidos y DNS rebinding con zero I/O de red.
- **XSS / API:** bloqueo de `<template>`, `<math>`, `srcset`/`poster`/`background`/`action`, `data:`/`vbscript:`, CRLF en `href`, headers de seguridad HTTP, `404` en `/docs`/`/redoc`/`/openapi.json`, `500` sanitizado y rechazo de CORS `*`.
- **IDOR:** denegación de lecturas y escrituras cruzadas entre `tenant-alpha` y `tenant-beta`.
- **Secretos y logs:** redacción de `Basic`, `Bearer`, JWT, URI passwords, PEM y tokens sintéticos; detección de `.env`/`.pem`/claves/dominios reales en `scan_repository`.
- **Red y supply chain:** puertos dev ligados exclusivamente a `127.0.0.1`, zero `docker.sock`, digests `@sha256`, pinning `==` en lockfiles y modo `0600`/`0700` en POSIX.
- **Retención:** purga efímera sin seguir symlinks y purga de DB estrictamente acotada al tenant sin borrar eventos `pending`.

## 4. Dictamen de seguridad pre-G1

- **Hallazgos críticos sin mitigar:** `0`
- **Hallazgos altos sin mitigar:** `0`
- **Excepciones documentadas de Fase 1:** registradas en [STRIDE-initial.md](file:///d:/Dev/OrionEmailShield/OrionEmailShield/docs/threat-model/STRIDE-initial.md#L31-L37) (entorno Windows vs permisos POSIX verificados en VM Linux, escaneo de imágenes Docker previo a pilotos F2/F3, auth/RBAC/CSRF de endpoints completos en T40, conectores reales en T20/T30 e IA deshabilitada hasta F6).
- **Conclusión:** El entregable **T16** cumple los criterios de aceptación para avanzar al **Gate G1** (demo offline completa y reporte final de cobertura/latencia p95 en VM).
