# ADR-0004: Escáneres Rspamd y ClamAV aislados en red interna (T14)

- **Estado:** Aceptado (Fase 1 — T14)
- **Fecha:** 2026-11-27
- **Decisores:** Arquitectura / Seguridad / Operación Orion Email Shield
- **Controles relacionados:** S04, S06, S09, S12, S14

## Contexto
Orion Email Shield requiere detección local de malware en adjuntos y evaluación de señales de contenido mediante ClamAV y Rspamd sin exponer servicios SMTP (puerto 25), sin montar `docker.sock`, sin permisos de `root` y sin convertir errores o archivos cifrados en resultados limpios.

## Decisión

1. **Aislamiento de contenedores (`infra/compose/docker-compose.yml`):**
   - `rspamd` (`rspamd/rspamd:3.11@sha256:...`) y `clamav` (`clamav/clamav:1.4@sha256:...`) se ejecutan bajo el perfil `scanners` en la red `orion_internal` (`internal: true`), sin puertos públicos en `0.0.0.0`.
   - Ambos aplican `read_only: true`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, usuarios no-root, límites explícitos de CPU/RAM/PIDs y cero montaje de `docker.sock`.
   - Las configuraciones `clamd.conf` y `worker-normal.inc` se montan en modo `:ro`.

2. **ClamAV vía streaming TCP `INSTREAM` (`packages/analyzers/scanners/clamav.py`):**
   - El cliente `ClamdTcpScanner` valida `max_stream_bytes` antes de abrir el socket, transmite bloques acotados por `zINSTREAM\0` con timeout estricto y distingue explícitamente:
     - `OK` → `clean`
     - `Encrypted` → `unanalyzable_encrypted`
     - `Limits.Exceeded` → `unanalyzable_limit_exceeded`
     - Malware / EICAR → `malware_confirmed` (nunca anulable por allowlist)
     - Timeout / `ERROR` / respuesta vacía → `timeout` / `error` (fail-closed)
   - `check_version` consulta `zVERSION\0` y marca `signatures_stale=True` si la base supera `max_signature_age_hours` (S14).

3. **Rspamd en modo scanner HTTP post-delivery (`packages/analyzers/scanners/rspamd.py`):**
   - Se utiliza exclusivamente el endpoint interno `/checkv2` y `/ping`, nunca en flujo SMTP/Milter ni reenviando mensajes.
   - `HttpRspamdScanner` valida el endpoint contra `allowed_hosts` (evitando SSRF), deshabilita redirecciones (`follow_redirects=False`) y separa `content_symbols` de `smtp_dependent_symbols` (`R_SPF_*`, `R_DKIM_*`, `DMARC_*`, `RBL_*`, `RECEIVED_*`, `HFILTER_*`) para que encabezados o ausencia de peer SMTP en modo post-delivery no se interpreten erróneamente como autenticación verificada.

4. **Higiene de pruebas EICAR:**
   - Ningún archivo estático del repositorio contiene la cadena EICAR literal; las pruebas unitarias/seguridad la ensamblan dinámicamente en memoria para evitar interferencia de antivirus en estaciones de desarrollo.

## Consecuencias
- **Positivas:** minimiza superficie ante adjuntos maliciosos, protege disponibilidad con límites de CPU/RAM/PIDs y evita falsos negativos por archivos cifrados o firmas obsoletas.
- **Costos:** ClamAV requiere ~2 GB de RAM asignada en despliegue cuando el perfil `scanners` está activo (a considerar en el dimensionamiento KVM 4 / VM Proxmox).
