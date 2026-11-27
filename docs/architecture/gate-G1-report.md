# Gate G1 — Reporte de Evidencia y Cierre Técnico de Fase 1 (Offline)

**Fecha de generación:** 2026-11-27  
**Estado:** APROBADO por el operador (2026-11-27) — **Gate G1 cerrado**  
**Regla de gobierno:** No desplegar en buzones reales ni iniciar Fase 2/3 sin completar la autorización previa de **Fase 0 (`T00–T03` / `G0`)**.

---

## 1. Resumen ejecutivo de Fase 1 (`T10–T16`)

| Entregable | Estado | Artefacto / Evidencia clave |
| :--- | :--- | :--- |
| **T10** | `done` | Scaffold privado, governance (`AGENTS.md`, `SECURITY.md`), Compose endurecido, CI y `/v1/health` (`ADR-0001`). |
| **T11** | `done` | Contrato read-only `ProviderConnector`, `NormalizedEmailDTO`, `BoundedMimeParser`, sanitizador HTML, inspector ZIP en memoria y corpus RFC 2606. |
| **T12** | `done` | PostgreSQL 16 (14 tablas, Alembic `0001`), `StorageRepository` aislado por tenant, Redis queue/DLQ, retry con jitter + `Retry-After`, outbox y reconciliación (`ADR-0002`). |
| **T13** | `done` | Conector pasivo RDAP/DNS (`eTLD+1`), caché TTL negativa/positiva, rate limiter y guardia SSRF (`ADR-0003`). |
| **T14** | `done` | Clientes aislados Rspamd (`/checkv2`) y ClamAV (`INSTREAM`), perfiles Compose con digests `@sha256` y manejo fail-closed (`ADR-0004`). |
| **T15** | `done` | Motor de reglas explicables `R01–R10`, scoring `0–100`, deduplicación por grupo, `unknown=0`, allowlist con vencimiento (`ADR-0005`). |
| **T16** | `done` | Revisión integral `S01–S14`, threat model ampliado, remediaciones IDOR/SSRF/XSS/retención y pruebas negativas ([security-review-phase1-T16.md](security-review-phase1-T16.md)). |

---

## 2. Demo offline completa (`scripts/run_g1_offline_demo.py`)

Comando reproducible (100% offline, red bloqueada y datos 100% sintéticos RFC 2606):

```bash
python scripts/run_g1_offline_demo.py --iterations 10
```

Ejecución verificada sobre **11 fixtures sintéticos × 10 iteraciones = 110 corridas** (`2026-11-27`, Python `3.12.10`):

| Fixture | Parse | Score | Risk | Label | Allowlist | Incident | Reglas disparadas |
| :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- |
| `01_legit_es_consulta.eml` | `ok` | 0 | `low` | `low_risk_observed` | `False` | `False` | `-` |
| `02_legit_en_new_known_domain.eml` | `ok` | 0 | `low` | `low_risk_observed` | `True` | `False` | `R01_RECENT_DOMAIN (allowlisted)` |
| `03_legit_pt_contract_review.eml` | `ok` | 0 | `low` | `low_risk_observed` | `False` | `False` | `-` |
| `04_suspect_lawyer_pattern.eml` | `ok` | 75 | `high` | `suspicion` | `False` | `True` | `R01_RECENT_DOMAIN`, `R02_NEW_SENDER`, `R04_IDENTITY_MISMATCH`, `R07_FINANCIAL_SOCIAL_ENG` |
| `05_adversarial_html_xss_tracking.eml` | `ok` | 10 | `low` | `suspicion` | `False` | `False` | `R02_NEW_SENDER` |
| `06_unicode_homograph_idna.eml` | `ok` | 30 | `medium` | `suspicion` | `False` | `True` | `R02_NEW_SENDER`, `R03_LOOKALIKE_DOMAIN` |
| `07_duplicate_headers_spoofed_auth.eml` | `ok` | 25 | `low` | `suspicion` | `False` | `False` | `R02_NEW_SENDER`, `R04_IDENTITY_MISMATCH` |
| `08_malformed_truncated_mime.eml` | `ok` | 10 | `low` | `suspicion` | `False` | `False` | `R02_NEW_SENDER` |
| `09_benign_attachment_hash.eml` | `ok` | 0 | `low` | `low_risk_observed` | `False` | `False` | `-` |
| `10_synthetic_eicar_attachment.eml` | `ok` | 100 | `critical` | `confirmed_malware` | `False` | `True` | `R02_NEW_SENDER`, `R09_CONFIRMED_MALWARE` |
| `11_synthetic_encrypted_zip.eml` | `ok` | 0 | `low` | `unanalyzable` | `False` | `True` | `-` |

### Métricas de latencia e invariantes verificadas

- **Latencia end-to-end por mensaje (ms, 110 muestras):**
  - `min`: **7.823 ms**
  - `mean`: **13.362 ms**
  - `p50`: **10.884 ms**
  - `p95`: **27.177 ms**
  - `p99`: **30.752 ms**
  - `max`: **121.244 ms**
  - **Throughput medido:** **74.8 msgs/s**
- **Invariantes verificadas:**
  - `all_deletion_proofs_verified = True` y `residual_ephemeral_files = 0` (`raw_persisted = False`).
  - `incidents_opened = 4` y `replay_duplicate_incidents = 0` tras replay idempotente explícito.
  - Mensajes legítimos ES/EN/PT con score `0` (`low`); sospecha jurídica `04` en `75` (`suspicion`, no fraude confirmado); EICAR en `100` (`confirmed_malware`); ZIP cifrado en `unanalyzable` con incidente abierto (fail-closed).

---

## 3. Calidad, cobertura y postura de seguridad (`S01–S14`)

| Verificación | Entorno | Resultado |
| :--- | :--- | :--- |
| `pytest -v --cov=packages --cov=apps` | Windows (`Python 3.12.10`) | **67 passed, 1 skipped**, cobertura **88.46%** (`>= 85.0%`) |
| `ruff check packages apps tests scripts migrations` | Windows (`Python 3.12.10`) | **All checks passed!** |
| `mypy packages apps` | Windows (`Python 3.12.10`) | **Success: no issues found in 47 source files** |
| `bandit -r packages apps -c pyproject.toml` | Windows (`Python 3.12.10`) | **No issues identified.** (`5989` líneas) |
| `pip-audit` | Windows (`Python 3.12.10`) | **No known vulnerabilities found** |
| `python scripts/check_secrets_and_pii.py` | Windows (`Python 3.12.10`) | **`[OK]`** sin secretos ni dominios no sintéticos |
| `docker compose config -q` (base + `.dev.yml`) | VM Ubuntu (`Docker 29.10.1`, `Compose v5.8.1`) | **`COMPOSE_OK`** (sin `0.0.0.0`, sin `root`, sin `docker.sock`, `@sha256` fijados) |

> **Nota sobre test omitido:** `tests/integration/test_postgres_redis_integration.py::test_live_postgres_alembic_and_redis_worker_end_to_end` queda omitido por defecto salvo `ORION_RUN_INTEGRATION_TESTS=1` contra servicios PostgreSQL 16 y Redis 7.4 en vivo (verificado previamente en `T12`).  
> **Postura de seguridad:** **0 hallazgos críticos o altos sin mitigar**; excepciones documentadas de Fase 1 registradas en [STRIDE-initial.md](../threat-model/STRIDE-initial.md#L31-L37) y [security-review-phase1-T16.md](security-review-phase1-T16.md#L34-L39).

---

## 4. Checklist de aprobación de **Gate G1** (firma del operador)

- [x] Motor offline validado de extremo a extremo sobre corpus sintético (`11` fixtures) sin red ni secretos.
- [x] Suite completa de pruebas, cobertura (`>= 85%`), SAST, tipos, SCA y Compose validados.
- [x] Postura de seguridad `S01–S14` y excepciones de Fase 1 aceptadas para entorno de laboratorio.
- [x] Recordatorio de compuerta previa: **no** iniciar conectores ni cuentas reales de **Fase 2/3** sin completar **Fase 0 (`T00–T03` / `G0`)** con contrato y autorización escrita del cliente.
