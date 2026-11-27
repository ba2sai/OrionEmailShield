# Threat Model Inicial (STRIDE) — Fase 1 (Motor Offline y Base MVP)

**Alcance:** Repositorio base, Compose mínimo (`postgres`, `redis`), stub API (`/v1/health`), interfaz `ProviderConnector`, utilidades de privacidad/borrado efímero, normalizador IDNA/PSL, sanitizer HTML, inspector ZIP en memoria y `BoundedMimeParser`.

> Este threat model cubre T10–T11 y define las fronteras que deberán ampliarse en T12–T16 (DB/Redis/workers, RDAP/DNS, Rspamd/ClamAV) y Fases 2–3 (conectores M365/Workspace).

## 1. Activos críticos y fronteras de confianza
- **Activos:** tokens/credenciales futuros del proveedor, contenido efímero de correos y adjuntos, integridad del DTO normalizado y logs de auditoría, host/VM de ejecución.
- **Frontera 1 (Hostil):** MIME crudo, encabezados del remitente, HTML, URLs y adjuntos provenientes de terceros.
- **Frontera 2 (Interna confiable acotada):** API/worker internos, PostgreSQL y Redis en red interna Docker sin exposición pública.
- **Frontera 3 (Externa prohibida en T10–T11):** Cualquier conexión saliente durante el parsing/normalización (prohibida) o puertos entrantes en `0.0.0.0`.

## 2. Análisis STRIDE y mitigaciones verificables

| Categoría | Amenaza concreta | Impacto | Mitigación implementada / planeada | Verificación / Control |
| :--- | :--- | :--- | :--- | :--- |
| **Spoofing (S)** | Remitente falsifica `Authentication-Results`, duplica `From`/`Reply-To` o usa dominios homógrafos Unicode (IDN mixto). | Falsa confianza o suplantación de identidad jurídica. | DTO separa `trusted_upstream_auth` (default `unknown`) de `untrusted_auth_headers_observed`; preserva todos los `From`/`Reply-To` y registra anomalías; normalizador detecta IDN + scripts mixtos offline. | `test_mime_parser.py`, `test_domain_normalization.py` (S01, S07) |
| **Tampering (T)** | MIME smuggling, headers duplicados o alteración de dependencias/imágenes Docker. | Evasión de reglas o ejecución de código comprometido en build/runtime. | Parser preserva duplicados y marca anomalías; lockfiles (`requirements*.lock`), imágenes Compose fijadas por digest `@sha256`, CI con `pip-audit`, `bandit` y SBOM. | `docker compose config`, CI workflow, `test_mime_parser.py` (S06, S09) |
| **Repudiation (R)** | Imposibilidad de trazar qué versión/regla o límite afectó un mensaje, o pérdida de trazabilidad de borrado de raw. | Auditoría incompleta en incidentes. | `NormalizedEmailDTO` incluye `parser_version`, `parsed_at_utc`, hashes SHA-256 e indicadores de anomalía; `DeletionProof` registra SHA-256 y confirmación de borrado sin PII. | `test_ephemeral_privacy.py`, `test_dto.py` (S11) |
| **Information Disclosure (I)** | Fuga de secretos en Git/CI/logs; persistencia accidental de raw/cuerpos; tracking pixels remotos o tokens en URLs; fuga de PII en fixtures. | Violación de secreto profesional, Ley 81 o compromiso de credenciales. | `.env.example` solo placeholders; `redact_sensitive_text`/`SyncCursor` ocultan tokens; parser no carga recursos remotos ni abre sockets; `ExtractedUrl` elimina query strings; `raw_persisted=False`; fixtures 100% sintéticos RFC 2606 + script scanner. | `test_no_network_or_execution.py`, `test_xss_and_redaction.py`, `check_secrets_and_pii.py` (S03, S05, S10) |
| **Denial of Service (D)** | Zip bomb (alta compresión o anidada), MIME con miles de partes o profundidad excesiva, HTML gigante o timeout de parsing. | Caída del worker/API o bloqueo de análisis (ocultando correos maliciosos). | `MimeParserLimits` acota bytes raw, partes, profundidad, HTML, URLs, tiempo (`time.monotonic()`) y entradas/bytes/ratio/anidamiento ZIP en streaming en memoria. Fallos marcan `partial_limit_exceeded` o `suspicious_zip_bomb`, nunca limpio. | `test_mime_security_limits.py` (S06, S12) |
| **Elevation of Privilege (E)** | XSS desde HTML del correo hacia consola futura, path traversal en nombres de ZIP, ejecución de adjuntos, contenedores `root`/`docker.sock` o métodos write en conectores. | Compromiso de la instancia, navegador del analista o buzón del cliente. | HTML sanitizer estricto + headers CSP/nosniff; detección de path traversal en ZIP sin escribir a disco; cero ejecución (`subprocess`/`os.system` bloqueados en test); `ProviderConnector` solo read-only; Compose con `read_only`, `cap_drop: ALL`, `no-new-privileges`, sin `docker.sock` ni `0.0.0.0`. | `test_connector_contract.py`, `test_xss_and_redaction.py`, `test_no_network_or_execution.py` (S01, S04, S06, S07) |

## 3. Riesgos residuales en Fase 1 (T10–T11)
1. **Aislamiento OS/Permisos en Windows vs Linux:** En estación Windows, `chmod 0600` no aplica restricciones POSIX equivalentes a Ubuntu 24.04 LTS; validar permisos y `tmpfs` en VM Linux antes de G1/T14.
2. **Servicios aún pendientes de implementación (T12–T16):** Persistencia PostgreSQL/Redis, workers con DLQ, RDAP/DNS controlado, Rspamd/ClamAV aislados y pruebas IDOR/RBAC de endpoints autenticados.
