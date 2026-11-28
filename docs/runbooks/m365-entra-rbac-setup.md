# Runbook T20 — Aprovisionamiento M365 Solo Lectura (Entra App + Certificado + Exchange RBAC Scoped)

**Objetivo:** Configurar una aplicación Microsoft Entra ID dedicada en el tenant del cliente con autenticación por **certificado X.509** y permiso **Exchange Online Application RBAC `Application Mail.Read`** acotado exclusivamente a los **5 buzones piloto aprobados**, garantizando que cualquier buzón fuera de ese grupo devuelva `403 Forbidden`.

> **Regla crítica (`S01`):** **NO** conceder `Mail.Read` ni `Mail.ReadWrite` ni `Mail.Send` en *Microsoft Graph → API Permissions* dentro de Entra ID. Si se concede `Mail.Read` global en Entra, invalida la restricción por buzón de Exchange Application RBAC.

---

## Paso 1 — Generar par certificado/clave en la VM Proxmox Ubuntu

Ejecutar como usuario de despliegue en la VM Ubuntu Proxmox (nunca en este repositorio ni en máquinas sin disco cifrado/protegido):

```bash
sudo install -d -m 700 -o "$USER" -g "$USER" /etc/orion-shield/secrets
umask 077
openssl req -x509 -newkey rsa:2048 -sha256 -nodes \
  -days 90 \
  -subj "/CN=orion-email-shield-m365-poc" \
  -keyout /etc/orion-shield/secrets/m365-client.key \
  -out /etc/orion-shield/secrets/m365-client.crt
chmod 600 /etc/orion-shield/secrets/m365-client.key
chmod 644 /etc/orion-shield/secrets/m365-client.crt
```

- Subir únicamente `/etc/orion-shield/secrets/m365-client.crt` (certificado público) en Entra ID.
- La clave privada `/etc/orion-shield/secrets/m365-client.key` **jamás** abandona la VM Proxmox ni entra a Git.

## Paso 2 — Crear Entra ID App Registration (Global Admin del cliente)

1. En **Microsoft Entra Admin Center → App registrations → New registration**:
   - Nombre: `OrionEmailShield-PoC-ReadOnly`
   - Supported account types: *Accounts in this organizational directory only (Single tenant)*
2. Ir a **Certificates & secrets → Certificates → Upload certificate**:
   - Cargar `m365-client.crt`.
3. Ir a **API permissions**:
   - Verificar que **NO** exista `Microsoft Graph -> Mail.Read`, `Mail.ReadWrite` ni `Mail.Send`.
   - Dejar únicamente el permiso por defecto (`User.Read` Delegated, sin usar) o sin permisos globales de aplicación Graph; Exchange RBAC otorgará el acceso acotado.
4. Registrar en **Enterprise applications** el **Object ID** del Service Principal de `OrionEmailShield-PoC-ReadOnly` (y el **Application (client) ID** + **Directory (tenant) ID**).

## Paso 3 — Grupo de los 5 buzones PoC + Exchange Online Application RBAC

1. Crear en Exchange Admin Center o Entra ID un **Mail-enabled security group** (por ejemplo `sg-orion-poc-mailboxes@despacho.example`) que contenga **únicamente los 5 buzones piloto aprobados**.
2. Desde PowerShell con el módulo `ExchangeOnlineManagement`, ejecutar [setup_exchange_rbac_scope.ps1](../../scripts/m365/setup_exchange_rbac_scope.ps1):

```powershell
.\scripts\m365\setup_exchange_rbac_scope.ps1 `
  -AppId "<ENTRA_APPLICATION_CLIENT_ID>" `
  -ServicePrincipalObjectId "<ENTERPRISE_APP_OBJECT_ID>" `
  -SecurityGroupEmail "sg-orion-poc-mailboxes@despacho.example"
```

> **Propagación Microsoft:** Tras ejecutar `New-ManagementRoleAssignment`, Exchange Online puede tardar **15–60 minutos** en propagar el scope RBAC.

## Paso 4 — Verificación positiva y negativa (`200` vs `403`) en la VM Proxmox

Configurar las variables reales únicamente en el archivo local `/etc/orion-shield/.env` (`chmod 600`), cargar el entorno y ejecutar:

```bash
set -a && source /etc/orion-shield/.env && set +a
. .venv/bin/activate
python scripts/m365/verify_m365_scope.py \
  --authorized "buzon-piloto-01@despacho.example" \
  --unauthorized "buzon-fuera-de-alcance@despacho.example"
```

Criterio obligatorio antes de sincronizar correos reales:
- El buzón piloto autorizado devuelve `[PASS] healthcheck` y `[PASS] initial_sync (ImmutableId / Inbox)`.
- El buzón fuera del grupo devuelve `[PASS] unauthorized mailbox denied (HTTP 403 Forbidden)`.
- Si el buzón no autorizado devuelve `HTTP 200`, detener de inmediato y eliminar cualquier permiso global `Mail.Read` en Entra ID.

## Paso 5 — Revocación instantánea / Offboarding tras 7 días

1. Eliminar el certificado en Entra ID (*Certificates & secrets*) o revocar el rol en Exchange Online:
   ```powershell
   Remove-ManagementRoleAssignment -Identity "Orion-PoC-MailRead-Scoped" -Confirm:$false
   ```
2. Ejecutar revocación y borrado seguro local si el cliente no continúa tras los 7 días (`rm -P` / `shred -u` sobre `.key`, purga DB y volúmenes Docker).
