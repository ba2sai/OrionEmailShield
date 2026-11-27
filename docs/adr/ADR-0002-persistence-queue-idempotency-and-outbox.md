# ADR-0002: Persistencia mínima, cola durable, idempotencia, DLQ y outbox

- **Estado:** Aceptado (Fase 1 — T12)
- **Fecha:** 2026-11-27
- **Decisores:** Arquitectura / Seguridad / Operación Orion Email Shield
- **Controles relacionados:** S02, S03, S07, S10, S11, S12

## Contexto
La etapa T12 introduce la capa de persistencia en PostgreSQL, migraciones versionadas con Alembic y procesamiento asíncrono sobre Redis y workers. Para evitar pérdida silenciosa de mensajes, duplicación de incidentes ante caídas o reintentos, fugas de PII/secretos en colas o bitácoras y accesos cruzados entre instancias, el diseño debe ser idempotente, observable y fail-closed.

## Decisión

1. **Esquema relacional de 14 tablas sin cuerpos crudos ni credenciales:**
   - Tablas: `instance_config`, `mailbox`, `sync_cursor`, `message_ref`, `job`, `rule_version`, `analysis`, `finding`, `incident`, `review`, `allowlist`, `audit_event`, `notification_outbox` y `health_event`.
   - Claves primarias UUID, timestamps UTC, llaves foráneas explícitas e índices por estado/fecha.
   - Ninguna tabla de aplicación almacena cuerpos de correo, bytes de adjuntos ni secretos/tokens OAuth en claro. Las excepciones de `allowlist` exigen `expires_at_utc` y `cannot_override_malware = true`.
   - Toda consulta y escritura pasa por SQL parametrizado (SQLAlchemy 2.0 ORM/Core) validando `tenant_id` en el repositorio (`TenantIsolationError` ante cualquier discrepancia).

2. **Idempotencia por llave única en ingesta, análisis, incidentes y outbox:**
   - `message_ref` impone unicidad sobre `(provider, tenant_id, mailbox_id, immutable_id)`.
   - `job`, `incident` y `notification_outbox` imponen unicidad sobre `(tenant_id, idempotency_key)`.
   - Reprocesar un mismo lote o recuperar un lease vencido tras caída del worker no genera duplicados.

3. **Invariante de checkpoint durable posterior al encolado:**
   - El worker persiste primero `message_ref` + `job` en PostgreSQL y empuja únicamente el UUID del job a la cola Redis (`orion:{tenant_id}:jobs`).
   - `sync_cursor` se actualiza **únicamente** después de confirmar persistencia y encolado duradero de todos los elementos del lote. Ante fallos de encolado, `401/403`, `404/410` (cursor expirado) o `429`, el checkpoint no avanza.

4. **Reintentos exponenciales con jitter, `Retry-After`, DLQ y Outbox transaccional:**
   - Errores transitorios (`429` / `5xx`) programan reintento respetando `Retry-After` cuando existe, acotado por `max_delay_seconds` y `max_attempts`.
   - Al agotar reintentos, el job pasa a `dead_lettered`, se registra en la cola DLQ (`orion:{tenant_id}:dlq`), `message_ref` queda en `dead_lettered` (jamás limpio) y se emite alerta sanitizada en `notification_outbox` + `health_event` + `audit_event`.
   - Desconexión del proveedor (`401/403`) marca `sync_cursor` y `health_event` como `disconnected` y genera alerta en `notification_outbox`.
   - Todo texto de error almacenado en `job`, `health_event`, `audit_event` o `notification_outbox` se redacta mediante `packages.privacy.redact_sensitive_text` / `redact_mapping`.

5. **Reconciliación explícita de buzón:**
   - `reconcile_mailbox` compara los mensajes observados desde la fecha de corte contra `message_ref` persistidos, encola faltantes de forma idempotente y reporta métricas de cobertura (`coverage_ratio`) y brechas observables.

## Consecuencias
- **Positivas:** garantiza entrega lógica única (at-least-once en cola con idempotencia en DB), cero pérdida silenciosa de mensajes ante caídas, trazabilidad auditable sin PII y paridad entre SQLite (tests unitarios rápidos) y PostgreSQL (integración/producción).
- **Costos:** requiere disciplina estricta en orden de commits (DB + cola antes de cursor) y limpieza periódica de leases vencidos.
