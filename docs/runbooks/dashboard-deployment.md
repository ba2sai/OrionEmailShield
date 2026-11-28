# Runbook — Despliegue del Dashboard SOC y API de Visibilidad (T40–T41)

Este runbook guía el despliegue del contenedor multi-stage `orion_dashboard` + proxy TLS interno `orion_caddy` en la VM Proxmox, accesible únicamente por **Twingate ZTNA** sin exponer puertos al público (`ADR-0008`).

---

## 1. Generar usuario y secreto de sesión (solo en `/etc/orion-shield/.env`)

En la VM Proxmox:
```bash
cd ~/dev/OrionEmailShield
source .venv/bin/activate
PYTHONPATH=. python -m scripts.m365.generate_dashboard_auth --username operator --role admin
```

Agregar las dos líneas impresas (`ORION_SESSION_SECRET=...` y `ORION_AUTH_USERS_JSON='...'`) al final de `/etc/orion-shield/.env`, junto con el binding privado alcanzable por Twingate:
```bash
ORION_COOKIE_SECURE=true
ORION_DASHBOARD_BIND_IP=<IP_PRIVADA_TWINGATE_VM>
ORION_DASHBOARD_HTTPS_PORT=8443
```
*(Por defecto en `.env.example`, `ORION_DASHBOARD_BIND_IP=127.0.0.1` para impedir exposición en `0.0.0.0`).*

Asegurar permisos `0600`:
```bash
chmod 600 /etc/orion-shield/.env
```

---

## 2. Compilar y levantar `orion_dashboard` + `orion_caddy`

```bash
cd ~/dev/OrionEmailShield
docker compose --env-file /etc/orion-shield/.env \
  -f infra/compose/docker-compose.yml \
  -f infra/compose/docker-compose.onprem.yml \
  -f infra/compose/docker-compose.dashboard.yml \
  --profile scanners --profile dashboard up -d --build
```

Verificar estado `healthy` y puertos:
```bash
docker compose --env-file /etc/orion-shield/.env \
  -f infra/compose/docker-compose.yml \
  -f infra/compose/docker-compose.onprem.yml \
  -f infra/compose/docker-compose.dashboard.yml \
  --profile scanners --profile dashboard ps
```

---

## 3. Acceso desde navegador (vía Twingate)
Abrir `https://<IP_PRIVADA_TWINGATE_VM>:8443`:
1. Aceptar el certificado TLS interno de Caddy la primera vez (generado localmente sin dependencia externa).
2. Iniciar sesión con el usuario y contraseña definidos en el paso 1.
3. Si Caddy está detrás de la IP privada, revisar el panel **Resumen PoC & Salud** y clasificar falsos positivos en **Inbox de Incidentes**.
