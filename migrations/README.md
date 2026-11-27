# migrations

Migraciones Alembic de PostgreSQL (**Fase 1 — T12**):

- Configuración: [alembic.ini](file:///alembic.ini) y [migrations/env.py](file:///migrations/env.py) (lee `ORION_DATABASE_URL` o `DATABASE_URL`; nunca guarda secretos en el repo).
- Revisión inicial: `0001_initial_phase1_schema` con las 14 tablas del modelo de datos (`instance_config`, `mailbox`, `sync_cursor`, `message_ref`, `job`, `rule_version`, `analysis`, `finding`, `incident`, `review`, `allowlist`, `audit_event`, `notification_outbox`, `health_event`).
- Comandos:
  - `alembic upgrade head`
  - `alembic downgrade base`
