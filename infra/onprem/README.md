# infra/onprem

Plantillas de endurecimiento y operación para VM Ubuntu Linux sobre Proxmox (**Fase 2 — T22**):

- [`harden_ubuntu_proxmox.sh`](harden_ubuntu_proxmox.sh): verificación e imposición (`--apply`) de permisos `0700`/`0600` sobre `/etc/orion-shield`, `.env`, llave X.509 y keyfile de backup; auditoría de sockets `ss` para prohibir `0.0.0.0`; configuración UFW deny-by-default.
- [`systemd/`](systemd): temporizadores `systemd` (`orion-poc-cycle.timer` cada 2 min, `orion-daily-summary.timer` diario a las 18:00 y `orion-retention-purge.timer` diario a las 03:00).
- Compose loopback-only: [`../compose/docker-compose.onprem.yml`](../compose/docker-compose.onprem.yml).
- Guía paso a paso: [`../../docs/runbooks/proxmox-poc-deployment.md`](../../docs/runbooks/proxmox-poc-deployment.md).
