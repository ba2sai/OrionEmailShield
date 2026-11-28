# ADR-0006: Conector Microsoft 365 Graph Solo Lectura, Autenticación por Certificado y Application RBAC

- **Estado:** Aceptado (Fase 2 — T20/T21)
- **Fecha:** 2026-11-27
- **Decisores:** Arquitectura / Seguridad / Operación Orion Email Shield
- **Controles relacionados:** S01, S02, S03, S04, S05, S06, S10, S12, S13

## Contexto
Para habilitar la PoC autorizada de 7 días (5 buzones individuales en Microsoft 365, carpeta `Inbox`, despliegue on-premise en Proxmox Ubuntu), Orion Email Shield debe sincronizar mensajes entrantes sin modificar el flujo SMTP/MX, sin almacenar secretos en Git y garantizando acceso estrictamente limitado a los buzones aprobados.

En Microsoft Entra ID existen dos patrones comunes con riesgos opuestos:
1. Otorgar `Mail.Read` global a nivel de aplicación en Entra ID permite leer **todos** los buzones del tenant (incluyendo buzones directivos o sensibles fuera del piloto), violando el privilegio mínimo (`S01`) y exponiendo datos innecesarios (`S10`).
2. Usar `client_secret` estático en texto plano aumenta la superficie frente a robo o rotación manual.

## Decisión
Se adoptan las siguientes medidas obligatorias para el conector Microsoft Graph (`packages/connectors/graph`):

1. **Autenticación app-only basada exclusivamente en certificado X.509 (`RS256`):**
   - El conector firma aserciones JWT (`client_assertion`, RFC 7523) usando clave privada RSA almacenada en el host Ubuntu fuera de Git (`/etc/orion-shield/secrets/`, permisos `0600`).
   - El token de acceso permanece únicamente en memoria del proceso y se invalida mediante `revoke()`.
2. **Privilegio mínimo mediante Exchange Online Application RBAC scoped:**
   - **Prohibido** conceder el permiso global `Mail.Read` (Application) de Microsoft Graph en Entra ID cuando se utiliza scoping Exchange RBAC.
   - Se crea un `ServicePrincipal` + `ManagementScope` (`MemberOfGroup`) restringido al grupo de seguridad que contiene únicamente los buzones piloto aprobados, asignando el rol `Application Mail.Read`.
   - Antes de habilitar la sincronización real, el operador ejecuta `scripts/m365/verify_m365_scope.py` para comprobar acceso `200` sobre un buzón autorizado y denegación explícita `403` sobre un buzón fuera del alcance (`probe_mailbox_access_denied`).
3. **Contrato estrictamente read-only y tolerante a fallos:**
   - `GraphMailConnector` implementa únicamente `ProviderConnector` (`list_authorized_mailboxes`, `initial_sync`, `sync`, `fetch_message_mime`, `fetch_attachment`, `healthcheck`, `revoke`), sin métodos de envío, borrado ni movimiento (`S01`, `S13`).
   - Usa `Prefer: IdType="ImmutableId"` y `/users/{id}/mailFolders/{folder}/messages/delta`.
   - Excluye borradores (`isDraft`), tombstones (`@removed`) y mensajes anteriores a `cutoff_utc`.
4. **Protección SSRF y límites de descarga (`S05`, `S06`, `S12`):**
   - Solo se permiten hosts explícitos `login.microsoftonline.com` y `graph.microsoft.com` por `HTTPS` puerto `443` sin redirecciones (`follow_redirects=False`), validando cada `@odata.nextLink`, `@odata.deltaLink` y `SyncCursor`.
   - Descarga en streaming con límite estricto de bytes (`ConnectorLimitExceededError`), respeto de `Retry-After` en `429` (`ConnectorRateLimitError`), resync acotado ante `410` (`ConnectorCursorExpiredError`) y errores redactados sin exponer tokens (`S03`).

## Consecuencias
- **Positivas:** Limita el acceso técnico en Microsoft 365 únicamente a los 5 buzones piloto aprobados, evita secretos compartidos estáticos y garantiza paridad exacta con el DTO normalizado del motor offline.
- **Costos / compromisos:** Requiere ejecutar el script PowerShell de Exchange Online RBAC al aprobar el piloto y mantener protegido el archivo `.key` en la VM Proxmox del cliente.
