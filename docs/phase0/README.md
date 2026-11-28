# Fase 0 — Validación Comercial, Alcance, Contrato y Laboratorio (`T00–T03`, `G0`)

**Objetivo:** Preparar y formalizar la autorización escrita del cliente, los límites de privacidad/Ley 81, el corpus sintético con resultados esperados versionados y el marco de arquitectura/riesgos antes de acceder a buzones reales o provisionar infraestructura de piloto en **Fase 2 (M365)** o **Fase 3 (Google Workspace)**.

## Reglas obligatorias de Fase 0
1. **Cero credenciales ni accesos reales en esta fase:** No solicitar contraseñas, tokens, secretos, certificados privados ni correos reales durante las entrevistas (`T00`).
2. **Privacidad y secreto profesional por defecto:** Todo documento de levantamiento y corpus de pruebas usa únicamente placeholders y dominios sintéticos RFC 2606 (`.example`, `.test`).
3. **Compuerta dura `G0`:** Ningún conector real (**T20** / **T30**) ni VPS/VM de piloto (**T22** / **T32**) puede activarse sin completar `T00–T03` y registrar la aprobación escrita de **G0**.

## Documentos de Fase 0

| Entregable | Archivo / Evidencia | Estado actual |
| :--- | :--- | :--- |
| **T00** | [T00-ficha-levantamiento-cliente.md](T00-ficha-levantamiento-cliente.md) | Completado con cliente PoC 7d (`done` — evidencia real fuera de Git) |
| **T01** | [T01-acuerdo-piloto-y-tratamiento-datos-ley81.md](T01-acuerdo-piloto-y-tratamiento-datos-ley81.md) | PoC 7d aprobada por cliente (`done` — confirmación escrita fuera de Git) |
| **T02** | [manifest.json](../../tests/fixtures/mime/manifest.json) y [test_phase0_corpus_outcomes.py](../../tests/unit/test_phase0_corpus_outcomes.py) | Completado y verificado offline (`done`) |
| **T03** | [ADR-0001](../adr/ADR-0001-mvp-architecture-and-security-boundaries.md), [STRIDE-initial.md](../threat-model/STRIDE-initial.md) y [security-controls-S01-S14.md](../architecture/security-controls-S01-S14.md) | Revisado y aprobado en G0 (`done`) |
| **G0** | [G0-gate-checklist.md](G0-gate-checklist.md) | **APROBADO (2026-11-27)** para PoC M365 Proxmox 7 días (5 buzones, `Inbox`, ES/EN) |
