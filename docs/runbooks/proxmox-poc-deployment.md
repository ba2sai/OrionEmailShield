# Runbook — Despliegue PoC en VM Ubuntu Proxmox, Alertas Slack/SMTP y Backup Cifrado (T22)

Este runbook guía el despliegue controlado de **Orion Email Shield** en la VM Ubuntu dedicada dentro de Proxmox, con acceso solo lectura a Microsoft 365 (`T20`/`T21`), alertas sanitizadas por **Slack + SMTP TLS** (`ADR-0007`) y respaldo cifrado.

> **Regla de privacidad (S03/S10):** todas las credenciales, correos reales, webhook URLs y contraseñas SMTP van **únicamente** en `/etc/orion-shield/.env` (`0600`) en la VM. Nunca guardarlos en Git.

---

## 1. Requisitos previos cumplidos
- `T20` verificado en la VM con `scripts/m365/verify_m365_scope.py` (`HTTP 200` en buzón autorizado y `HTTP 403` en buzón fuera del alcance RBAC).
- Repositorio actualizado y `.venv` instalado en `~/dev/OrionEmailShield`.
- Archivo `/etc/orion-shield/.env` con modo `0600` y certificado/llave X.509 en `/etc/orion-shield/secrets/`.

---

## 2. Configurar alertas Slack + SMTP y dominios protegidos en `/etc/orion-shield/.env`

Editar `/etc/orion-shield/.env` (asegurar `chmod 600 /etc/orion-shield/.env`) y definir:

### A. Slack Incoming Webhook (opcional pero recomendado)
- `ORION_ALERT_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...`  
  *(Solo se acepta `https://hooks.slack.com/services/...` sin redirecciones, control S05).*

### B. Salida SMTP TLS (desacoplada de Microsoft Graph)
> Como `GraphMailConnector` es estrictamente **solo lectura**, las alertas SMTP salientes usan un relay o buzón de envío dedicado configurado únicamente aquí:
- `ORION_SMTP_HOST=` *(ej. relay SMTP TLS autorizado o servidor SMTP)*
- `ORION_SMTP_PORT=587` *(587 con STARTTLS o 465 con SSL)*
- `ORION_SMTP_USERNAME=`
- `ORION_SMTP_PASSWORD=` *(contraseña/app-password real, nunca en Git)*
- `ORION_SMTP_FROM=` *(remitente técnico de alertas)*
- `ORION_SMTP_USE_STARTTLS=true` *(usar `false` y `ORION_SMTP_USE_SSL=true` si es puerto 465)*
- `ORION_SMTP_USE_SSL=false`
- **Enrutamiento por rol de destinatarios:**
  - `ORION_ALERT_IMMEDIATE_SMTP_TO=` -> **solo el buzón de alertas inmediatas del operador** (recibe alertas de severidad Alta/Crítica, malware confirmado, adjuntos no analizables y caídas del conector).
  - `ORION_ALERT_SUMMARY_SMTP_TO=` -> **lista separada por coma con el correo de TI del cliente y el correo de alertas del operador** (recibe el resumen diario sanitizado).
- `ORION_IMMEDIATE_ALERT_MIN_SEVERITY=high`
- `ORION_PROTECTED_DOMAINS=` *(dominios propios a proteger contra lookalike)*
- `ORION_EPHEMERAL_DIR=/var/lib/orion-shield/ephemeral`

---

## 3. Levantar Docker Compose (solo `127.0.0.1`) y aplicar migraciones Alembic

Desde `~/dev/OrionEmailShield`:

```bash
set -a; source /etc/orion-shield/.env; set +a
docker compose --env-file /etc/orion-shield/.env \
  -f infra/compose/docker-compose.yml \
  -f infra/compose/docker-compose.onprem.yml \
  --profile scanners up -d
```

Verificar contenedores sanos (`postgres`, `redis`, `rspamd`, `clamav`):
```bash
docker compose -f infra/compose/docker-compose.yml -f infra/compose/docker-compose.onprem.yml --profile scanners ps
```

Nota: como los workers `systemd` corren en la VM host contra `127.0.0.1`, validar que en `/etc/orion-shield/.env`:
- `ORION_DATABASE_URL` apunte a `127.0.0.1:5432`
- `ORION_REDIS_URL` apunte a `127.0.0.1:6379`
- `ORION_CLAMAV_HOST=127.0.0.1`
- `ORION_RSPAMD_URL=http://127.0.0.1:11333`

Aplicar migraciones de base de datos:
```bash
source .venv/bin/activate
set -a; source /etc/orion-shield/.env; set +a
alembic upgrade head
```

---

## 4. Endurecimiento de host Ubuntu (UFW y permisos `0700`/`0600`)

Auditar en modo lectura primero:
```bash
bash infra/onprem/harden_ubuntu_proxmox.sh
```
Si hay certeza del CIDR VPN/administración SSH (`--admin-cidr`), aplicar:
```bash
bash infra/onprem/harden_ubuntu_proxmox.sh --apply --admin-cidr <TU_IP_O_SUBRED_VPN/32>
```

---

## 5. Prueba de alertas, primer ciclo PoC y resumen diario

1. **Probar alertas Slack + ambos roles SMTP (inmediatas y resumen):**
   ```bash
   set -a; source /etc/orion-shield/.env; set +a
   PYTHONPATH=. python -m scripts.m365.send_test_alert --include-summary
   ```
2. **Ejecutar primer ciclo completo PoC (5 buzones, `Inbox`):**
   ```bash
   PYTHONPATH=. python -m scripts.m365.run_poc_cycle --reconcile
   ```
3. **Generar resumen diario sanitizado en consola (sin enviar aún) o enviarlo (`--send`):**
   ```bash
   PYTHONPATH=. python -m scripts.m365.generate_daily_summary --hours 24
   ```

---

## 6. Habilitar temporizadores `systemd` (ciclo 2 min, resumen 18:00, purga 03:00)

```bash
sudo cp infra/onprem/systemd/*.service infra/onprem/systemd/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now orion-poc-cycle.timer orion-daily-summary.timer orion-retention-purge.timer
systemctl list-timers 'orion-*'
```

---

## 7. Respaldo cifrado y prueba de restauración (RTO)

Crear passphrase aleatoria con modo `0600`:
```bash
umask 077
openssl rand -base64 48 > /etc/orion-shield/secrets/backup.passphrase
chmod 600 /etc/orion-shield/secrets/backup.passphrase
```
Ejecutar respaldo cifrado y drill de restauración aislada:
```bash
bash infra/backup/backup_postgres_encrypted.sh
LATEST=$(ls -1t /var/backups/orion-shield/orion_pg_*.dump.enc | head -n1)
bash infra/backup/restore_postgres_drill.sh "$LATEST"
```

---

## 8. Procedimiento de rollback / detención rápida
1. Detener temporizadores PoC:
   `sudo systemctl disable --now orion-poc-cycle.timer orion-daily-summary.timer orion-retention-purge.timer`
2. Bajar servicios Docker:
   `docker compose --env-file /etc/orion-shield/.env -f infra/compose/docker-compose.yml -f infra/compose/docker-compose.onprem.yml --profile scanners down`
3. Si se requiere revocar el acceso en Microsoft 365, eliminar/deshabilitar la Entra App o remover el `New-ServicePrincipal` / `New-ManagementScope` en Exchange Online.
