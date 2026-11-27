# apps/worker

Worker asíncrono para Orion Email Shield (**Fase 1 — T12**):

- `apps/worker/retry.py`: `BackoffPolicy` exponencial con jitter acotado (`secrets.SystemRandom`) y soporte `Retry-After`.
- `apps/worker/queue.py`: abstracción `JobQueue` con `RedisJobQueue` (solo UUIDs de job y códigos DLQ redactados) e `InMemoryJobQueue` para pruebas deterministas.
- `apps/worker/processor.py`: `MessageJobWorker` con ingesta idempotente, invariante de checkpoint posterior al encolado duradero, manejo de `401/403` (desconexión), `404/410` (cursor expirado), `429` (`Retry-After`), DLQ fail-closed, despacho de `notification_outbox` y reconciliación de buzón (`reconcile_mailbox`).
