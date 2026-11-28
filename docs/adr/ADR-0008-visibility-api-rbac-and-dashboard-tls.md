# ADR-0008: API de Visibilidad, RBAC/CSRF Local y Dashboard React Detrás de TLS Interno (T40–T41)

- **Estado:** Aceptado (Fase 4 adelantada en PoC — T40/T41)
- **Fecha:** 2026-11-28
- **Controles relacionados:** S01, S02, S03, S04, S07, S10, S11

## Contexto
Durante la ejecución de la PoC de 7 días (**T23**) sobre los 5 buzones Microsoft 365 en Proxmox, PostgreSQL ya almacena métricas de cobertura, mensajes seudonimizados (`message_ref`), análisis minimizados (`analysis`), hallazgos explicables `R01–R10` (`finding`), incidentes (`incident`), eventos de salud (`health_event`), auditoría (`audit_event`), veredictos humanos (`review`) y excepciones (`allowlist`).

El operador requiere una consola web de visibilidad y triage **accesible únicamente vía Twingate ZTNA**, sin exponer puertos al público (`0.0.0.0`), sin guardar cuerpos crudos ni PII real y con autenticación segura incluso operando en red privada.

## Decisión
1. **Autenticación, sesión y RBAC locales (`apps/api/auth.py`):**
   - Credenciales definidas fuera de Git en `/etc/orion-shield/.env` (`ORION_AUTH_USERS_JSON`) usando hashes **`scrypt`** (`n=16384, r=8, p=1, dklen=32`) con comparación en tiempo constante (`hmac.compare_digest`) y limitador de intentos por IP/usuario (`429`).
   - Sesión en cookie **`HttpOnly; Secure; SameSite=Strict`** firmada con **`HMAC-SHA256`** (`ORION_SESSION_SECRET`) y validación de token **`X-CSRF-Token`** en todos los métodos mutantes (`POST`, `DELETE`).
   - RBAC deny-by-default con 3 roles (`viewer`: lectura/exportación; `analyst`: revisión `TP`/`FP`; `admin`: gestión de `allowlist`).
2. **Privacidad y solo lectura hacia M365 (`S01`, `S10`):**
   - Ningún endpoint expone cuerpos MIME crudos ni `mailbox_id` directo cuando existe seudónimo (`poc-mbx-01..05`).
   - Las acciones de triage (`POST /v1/incidents/{id}/reviews`) y `allowlist` (`POST/DELETE /v1/allowlists`) actúan **exclusivamente** sobre PostgreSQL local; `ORION_READ_ONLY_MODE=true` y `ORION_AI_ENABLED=false` permanecen bloqueados.
   - `allowlist` siempre fuerza `cannot_override_malware=True` y vencimiento acotado (`1–90` días).
3. **Endurecimiento web (`S07`) y despliegue Docker + Caddy TLS:**
   - Endpoints `/v1/*` mantienen `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'` y `/docs`, `/redoc`, `/openapi.json` deshabilitados (`404`).
   - La SPA React estática aplica `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'` (cero `unsafe-inline` / `unsafe-eval`).
   - Las exportaciones CSV neutralizan fórmulas (`=`, `+`, `-`, `@`, `\t`, `\r`).
   - Contenedor multi-stage (`node:22-alpine` -> `python:3.12-slim`) fijado por `@sha256`, no-root (`10001`), `read_only: true`, `cap_drop: [ALL]`, acompañado de proxy TLS interno `caddy:2.8-alpine` (`tls internal`) publicado solo en `127.0.0.1` por defecto o en la IP privada alcanzada por Twingate vía `.env`.

## Consecuencias
- Node.js no necesita instalarse en la VM Proxmox; el bundle estático se compila dentro del build Docker multi-stage.
- La cookie `Secure` funciona correctamente en navegadores modernos sobre la IP privada Twingate gracias al cifrado HTTPS local de Caddy.
