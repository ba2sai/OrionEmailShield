# G0 — Checklist de Puerta de Aprobación Previa a Datos Reales (`T00–T03`)

**Propósito:** Verificar que las condiciones comerciales, jurídicas, sintéticas y arquitectónicas de **Fase 0 (`T00–T03`)** están cubiertas antes de habilitar integraciones reales (**Fase 2 M365** o **Fase 3 Workspace**).

## Estado de entregables de Fase 0

| ID | Entregable | Estado | Criterio de cierre |
| :--- | :--- | :--- | :--- |
| **T00** | Ficha de levantamiento sin credenciales ([T00-ficha-levantamiento-cliente.md](T00-ficha-levantamiento-cliente.md)) | `template_ready` | Entrevista realizada, 3–5 buzones piloto inventariados y alcance aprobado sin credenciales. |
| **T01** | Acuerdo piloto y Ley 81 ([T01-acuerdo-piloto-y-tratamiento-datos-ley81.md](T01-acuerdo-piloto-y-tratamiento-datos-ley81.md)) | `template_ready` | Región, subprocesadores, retención, revocación, horario y autorización confirmados por escrito. |
| **T02** | Corpus sintético ES/EN/PT + caso redactado con edad `unknown` y expected outcomes versionados ([manifest.json](../../tests/fixtures/mime/manifest.json), [test_phase0_corpus_outcomes.py](../../tests/unit/test_phase0_corpus_outcomes.py)) | `done` | 10 fixtures sintéticos RFC 2606 sin PII/secretos y expected outcomes `v1.0.0` verificados offline. |
| **T03** | ADR inicial, límites de seguridad y riesgos registrados ([ADR-0001](../adr/ADR-0001-mvp-architecture-and-security-boundaries.md), [ADR-0002](../adr/ADR-0002-persistence-queue-idempotency-and-outbox.md), [ADR-0003](../adr/ADR-0003-passive-rdap-dns-privacy-and-ssrf-guard.md), [ADR-0004](../adr/ADR-0004-isolated-rspamd-and-clamav-scanners.md), [ADR-0005](../adr/ADR-0005-explainable-risk-rules-and-scoring.md), [STRIDE-initial.md](../threat-model/STRIDE-initial.md)) | `ready_for_g0_approval` | Post-delivery, instancias dedicadas, solo lectura, sin IA, sin cambios MX y riesgos revisados para autorización G0. |

## Prerrequisitos técnicos ya verificados
- [x] **Gate G1 aprobado (2026-11-27):** Motor offline verificado con 0 hallazgos críticos/altos en [gate-G1-report.md](../architecture/gate-G1-report.md).
- [x] **Entorno de laboratorio Ubuntu disponible:** VM `OrionEmailShield` validada con Python `3.14.4`, Docker `29.10.1` y Compose `v5.8.1`.

## Firma de autorización **Gate G0** (pendiente de cliente)
- [ ] **T00** completado y aprobado para la firma piloto.
- [ ] **T01** confirmado por escrito por el responsable designado de la firma.
- [x] **T02** verificado en CI/local sin PII ni secretos (`manifest.json v1.1` / outcomes `1.0.0`).
- [ ] **T03** revisado y **Gate G0 autorizado explícitamente** para habilitar **T20** (M365) o **T30** (Workspace).

**Autorizado por (Operador / Cliente):** `___________________________` | **Fecha:** `__________`
