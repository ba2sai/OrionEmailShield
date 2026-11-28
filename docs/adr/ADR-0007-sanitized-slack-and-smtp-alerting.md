# ADR-0007: Alertas Salientes Sanitizadas por Slack Webhook y SMTP TLS (Separadas de ProviderConnector)

- **Estado:** Aceptado (Fase 2 — T22)
- **Fecha:** 2026-11-27
- **Controles relacionados:** S01, S03, S05, S07, S10, S11, S12, S14

## Contexto
Durante la PoC de 7 días en infraestructura Proxmox on-premise (`T22`–`T23`), el operador requiere recibir:
1. **Alertas inmediatas** (Slack + correo SMTP a buzón de alertas del operador) cuando ocurra un incidente de severidad alta/crítica, `confirmed_malware`, `unanalyzable` o degradación operativa (`provider_disconnected`, `job_dead_lettered`, `reconciliation_gap`).
2. **Resumen diario sanitizado** (correo SMTP a TI del cliente y al operador + notificación breve en Slack) para clasificación conjunta de falsos positivos/verdaderos positivos.

Sin embargo, el contrato `ProviderConnector` (`GraphMailConnector`, `ADR-0006`) es estrictamente **de solo lectura** y tiene prohibido solicitar `Mail.Send` o cualquier permiso de escritura/envío sobre el tenant Microsoft 365 monitoreado.

## Decisión
1. **Canal de notificaciones desacoplado (`packages/notifications/`):**
   - El envío de alertas operativas NO utiliza `ProviderConnector` ni la Entra App de Microsoft Graph.
   - Se implementa `CompositeAlertDispatcher` conectado al `NotificationOutboxRecord` existente (`MessageJobWorker.dispatch_outbox`) con soporte para:
     - `SlackWebhookSender`: envío vía Webhook entrante HTTPS.
     - `SmtpAlertSender`: envío vía SMTP dedicado del operador configurado exclusivamente en `/etc/orion-shield/.env`.
2. **Ruteo separado de destinatarios por función:**
   - `ORION_ALERT_IMMEDIATE_SMTP_TO`: destinatarios de alertas inmediatas de riesgo alto/crítico y fallos críticos de operación.
   - `ORION_ALERT_SUMMARY_SMTP_TO`: destinatarios del resumen diario operativo y de PoC.
3. **Protecciones de seguridad obligatorias:**
   - **Anti-SSRF Slack (S05):** `NotificationConfig` y `SlackWebhookSender` solo aceptan URLs `https://hooks.slack.com/services/...` con al menos 3 segmentos, sin credenciales embebidas y con `follow_redirects=False`.
   - **Transporte SMTP cifrado obligatorio:** Se prohíbe SMTP en texto plano; debe habilitarse `STARTTLS` (`smtp_use_starttls=true`) o `SMTP_SSL` (`smtp_use_ssl=true`) con validación de certificado TLS por defecto.
   - **Anti-inyección de cabeceras (S07):** rechazo estricto de `\r`, `\n` y bytes nulos en remitente, destinatarios y `Subject`.
   - **Minimización y redacción (S10):** las alertas y resúmenes jamás incluyen cuerpos crudos, adjuntos ni URLs con tokens; pasan por `redact_sensitive_text` e incluyen aviso explícito de naturaleza heurística (`sospecha != fraude confirmado`).
   - **Fail-closed:** si algún canal habilitado falla al despachar un evento inmediato del outbox, se lanza `NotificationDeliveryError` para que `MessageJobWorker.dispatch_outbox` programe reintento exponencial o mueva el evento a DLQ.

## Consecuencias
- El conector Microsoft Graph conserva exactamente cero permisos de escritura/envío (`Application Mail.Read` acotado por RBAC).
- Los destinatarios y secretos reales permanecen exclusivamente en `/etc/orion-shield/.env` (`0600`), nunca en el repositorio Git ni en fixtures.
