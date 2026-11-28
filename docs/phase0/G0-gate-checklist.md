# G0 — Checklist de Puerta de Aprobación Previa a Datos Reales (`T00–T03`)

**Propósito:** Verificar que las condiciones comerciales, jurídicas, sintéticas y arquitectónicas de **Fase 0 (`T00–T03`)** están cubiertas antes de habilitar integraciones reales (**Fase 2 M365** o **Fase 3 Workspace**).

## Estado de entregables de Fase 0

| ID | Entregable | Estado | Criterio de cierre |
| :--- | :--- | :--- | :--- |
| **T00** | Ficha de levantamiento sin credenciales ([T00-ficha-levantamiento-cliente.md](T00-ficha-levantamiento-cliente.md)) | `done` | Perfil PoC 7d M365 (50 buzones totales, 5 buzones piloto individuales `Inbox`, ES/EN, Proxmox on-premise, 4 dominios confidenciales locales, corte `2026-11-27`). |
| **T01** | Acuerdo piloto y Ley 81 ([T01-acuerdo-piloto-y-tratamiento-datos-ley81.md](T01-acuerdo-piloto-y-tratamiento-datos-ley81.md)) | `done` | PoC de 7 días aceptada por cliente en modo post-delivery read-only (respaldo escrito y datos reales fuera de Git). |
| **T02** | Corpus sintético ES/EN/PT + caso redactado con edad `unknown` y expected outcomes versionados ([manifest.json](../../tests/fixtures/mime/manifest.json), [test_phase0_corpus_outcomes.py](../../tests/unit/test_phase0_corpus_outcomes.py)) | `done` | 10 fixtures sintéticos RFC 2606 sin PII/secretos y expected outcomes `v1.0.0` verificados offline. |
| **T03** | ADR inicial, límites de seguridad y riesgos registrados ([ADR-0001](../adr/ADR-0001-mvp-architecture-and-security-boundaries.md), [ADR-0002](../adr/ADR-0002-persistence-queue-idempotency-and-outbox.md), [ADR-0003](../adr/ADR-0003-passive-rdap-dns-privacy-and-ssrf-guard.md), [ADR-0004](../adr/ADR-0004-isolated-rspamd-and-clamav-scanners.md), [ADR-0005](../adr/ADR-0005-explainable-risk-rules-and-scoring.md), [STRIDE-initial.md](../threat-model/STRIDE-initial.md)) | `done` | Post-delivery, instancias dedicadas, solo lectura, sin IA, sin cambios MX y riesgos revisados para autorización G0. |

## Prerrequisitos técnicos ya verificados
- [x] **Gate G1 aprobado (2026-11-27):** Motor offline verificado con 0 hallazgos críticos/altos en [gate-G1-report.md](../architecture/gate-G1-report.md).
- [x] **Entorno Proxmox on-premise del cliente disponible:** VM Ubuntu `OrionEmailShield` validada con Python `3.14.4`, Docker `29.10.1` y Compose `v5.8.1`.

## Firma de autorización **Gate G0**
- [x] **T00** completado y aprobado para el cliente PoC (alcance: 5 buzones individuales `Inbox`, Proxmox on-premise, 4 dominios confidenciales configurados solo en `.env` local).
- [x] **T01** aceptado por cliente para PoC controlada de 7 días (sin bloqueo ni escritura; confirmación escrita conservada fuera de Git).
- [x] **T02** verificado en CI/local sin PII ni secretos (`manifest.json v1.1` / outcomes `1.0.0`).
- [x] **T03** revisado y **Gate G0 autorizado (2026-11-27)** para habilitar **Fase 2 (`T20–T23`)** solo lectura sobre la VM Proxmox del cliente.

**Autorizado por (Operador / Global Admin PoC):** Aprobado por cliente PoC 7d y confirmado por operador | **Fecha:** `2026-11-27`
