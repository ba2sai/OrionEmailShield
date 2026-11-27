# ADR-0001: Arquitectura base del MVP y límites de seguridad

- **Estado:** Aceptado (Fase 1 — T10)
- **Fecha:** 2026-11-27
- **Decisores:** Arquitectura / Seguridad / Operación Orion Email Shield
- **Controles relacionados:** S01, S02, S03, S04, S05, S06, S08, S10, S12, S13

## Contexto
Orion Email Shield (propuesta comercial: NibelProtect Email Security) provee detección explicable de amenazas de correo electrónico para firmas legales y pymes en Microsoft 365 y Google Workspace sin requerir licencias adicionales de seguridad del proveedor ni alterar el flujo SMTP/MX durante el MVP.

Existen conflictos potenciales entre conveniencia operativa (multitenancy compartido, persistencia de mensajes completos, uso temprano de IA o bloqueo automático) y la confidencialidad estricta exigida por firmas legales (secreto profesional y minimización de datos).

## Decisión
Se adopta la postura de seguridad más restrictiva como línea base innegociable:

1. **Detección post-delivery y estrictamente read-only en el MVP:**
   - No se modifican registros DNS/MX ni se interpone gateway SMTP.
   - `ProviderConnector` expone exclusivamente operaciones de lectura, sincronización incremental, salud y revocación (`list_authorized_mailboxes`, `initial_sync`, `sync`, `fetch_message_mime`, `fetch_attachment`, `healthcheck`, `revoke`).
   - Quedan prohibidas en código y permisos las operaciones de envío, borrado, movimiento o cuarentena durante Fases 1–4.
2. **Aislamiento físico/lógico mediante instancia dedicada por cliente:**
   - Un mismo artefacto de código/imagen sirve a cada firma en una instancia Docker Compose dedicada (VM on-prem Proxmox o VPS dedicado por cliente), con bases de datos, Redis, claves, redes y backups separados.
   - El control plane central queda diferido a Fase 5 y nunca recibirá cuerpos, adjuntos ni identidades en claro.
3. **Privacidad por defecto y manejo efímero de raw MIME:**
   - `NormalizedEmailDTO` prohíbe explícitamente persistir raw MIME o bytes de adjuntos (`raw_persisted = False`).
   - Cuando se requiera archivo temporal para análisis (p. ej. ClamAV/Rspamd en T14), se usa almacenamiento efímero cifrado/aislado con TTL <= 24h y borrado verificado inmediato tras finalizar el análisis.
   - Se eliminan query strings/tokens de URLs extraídas antes de persistir metadatos.
4. **Entrada hostil y fail-closed:**
   - Todo correo y adjunto es hostil: el parser MIME impone límites duros (tamaño, partes, profundidad, tiempo, ratio anti-zip-bomb), bloquea HTML remoto/scripts y no ejecuta archivos ni resuelve URLs del mensaje.
   - Cualquier error de parseo, límite excedido o archivo cifrado/corrupto marca estado explícito de fallo o parcial (`partial_limit_exceeded`, `failed`, `unanalyzable_encrypted`, `suspicious_zip_bomb`); nunca se convierte en resultado seguro.
5. **IA y feeds externos desactivados por defecto:**
   - `ORION_AI_ENABLED=false` durante el MVP.
   - Sin envío de adjuntos, URLs con tokens o hashes sensibles a servicios públicos.
6. **Resolución de conflictos:**
   - Ante cualquier ambigüedad entre requisitos funcionales y seguridad/privacidad, prevalece la alternativa más restrictiva y se documenta un nuevo ADR.

## Consecuencias
- **Positivas:** minimiza superficie de ataque, elimina riesgo de acceso cruzado entre firmas en el plano de datos, simplifica auditoría y protege el secreto profesional.
- **Costos / compromisos:** mayor uso base de infraestructura por cliente (instancia separada), imposibilidad de bloqueo inline pre-entrega en el MVP (mitigado mediante alertas claras y documentación explícita al cliente), y necesidad de análisis local determinista sin LLM en las primeras fases.
- **Reversibilidad:** Fase 5 (control plane de métricas minimizadas) y Fase 6 (IA local y contención supervisada) solo podrán activarse mediante gates explícitos (`G4`/`G5`) y aprobación contractual separada.
