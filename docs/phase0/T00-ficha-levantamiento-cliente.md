# T00 — Ficha de Levantamiento e Inventario de Cliente (SIN CREDENCIALES)

> **ADVERTENCIA OBLIGATORIA:** Esta ficha **NO** debe contener contraseñas, secretos de aplicación, refresh tokens, llaves privadas, cabeceras reales de correo ni adjuntos confidenciales. Conservar en repositorio privado o carpeta segura del cliente sin PII de terceros.

## 1. Identificación del prospecto y responsables
- **Razón social / Firma (placeholder o nombre autorizado):** `___________________________`
- **Jurisdicción principal:** República de Panamá (`[ ]` otra: `___________`)
- **Identificador de instancia dedicado propuesto (`ORION_TENANT_ID`):** `cliente-piloto-01`
- **Socio / Responsable aprobador (decide alcance y piloto):** Nombre / Cargo / Contacto corporativo: `___________________________`
- **Responsable técnico / TI:** Nombre / Cargo / Contacto: `___________________________`
- **Responsable de privacidad / cumplimiento (Ley 81 de 2019):** Nombre / Cargo: `___________________________`
- **Canal seguro para alertas y reportes sanitizados:** `[ ]` Correo corporativo dedicado `[ ]` Slack/Teams privado `[ ]` Portal bajo VPN

## 2. Plataforma de correo y licenciamiento
- **Proveedor principal:** `[ ]` Microsoft 365  `[ ]` Google Workspace  `[ ]` Híbrido (detallar)
- **Licencia vigente en el tenant:** `___________________________` *(Orion MVP no exige licencias adicionales de Microsoft Defender)*
- **Controles actuales activos:** `[ ]` MFA obligatorio para administradores `[ ]` SSO / Acceso condicional `[ ]` DKIM/SPF/DMARC publicados
- **Política de autenticación aceptada para MVP (solo lectura):**
  - *M365:* App Entra dedicada por firma + certificado + Exchange Online Application RBAC scoped a buzones piloto (`Mail.Read`). Nunca `Mail.Send` ni `Mail.ReadWrite`.
  - *Google Workspace:* Proyecto OAuth del cliente + `gmail.readonly` por consentimiento explícito para piloto 3–5 buzones (DWD excluido salvo aprobación escrita separada).

## 3. Inventario de dominios, volumen y buzones piloto
- **Dominio(s) corporativo(s) propios de la firma:** `despacho.example`, `__________________`
- **Volumen diario estimado total (correos entrantes / día):** `_______` mensajes/día (picos: `_______`)
- **Total de buzones activos:** `_______` (individuales: `___`, compartidos: `___`)
- **Subconjunto autorizado para Piloto de 14 días (3–5 buzones máximo):**

| Alias seudonimizado (sin PII) | Tipo (`individual` / `shared`) | Carpetas incluidas (`Inbox`, `Junk`, otras) | Reglas de reenvío/archivo internas existentes |
| :--- | :--- | :--- | :--- |
| `mbx-piloto-01` | | | |
| `mbx-piloto-02` | | | |
| `mbx-piloto-03` | | | |
| `mbx-piloto-04` | | | |
| `mbx-piloto-05` | | | |

- **Fecha/hora de corte para `initial_sync` (`cutoff_utc`):** `YYYY-MM-DDT00:00:00Z`
- **Dominios confidenciales excluidos de consultas pasivas RDAP/DNS (clientes VIP/sensibles):** `__________________`

## 4. Entorno de despliegue e infraestructura
- **Modalidad propuesta:**
  - `[ ]` **On-premise (VM Proxmox del cliente):** 4 vCPU, 8–12 GB RAM, 100 GB SSD, VLAN separada, acceso exclusivamente vía WireGuard VPN.
  - `[ ]` **Cloud VPS dedicado por firma:** KVM 2 (2 vCPU / 8 GB RAM / 100 GB) o KVM 4 preferido (4 vCPU / 16 GB RAM / 200 GB), región acordada: `___________`.
- **Requisitos de acceso y firewall:** `default deny inbound`, SSH solo por VPN con llave pública, DB/Redis/Rspamd/ClamAV sin puertos públicos, sin cambios de registros MX ni interposición SMTP.
- **Ventana de mantenimiento y respaldos cifrados:** Ventana `___________` / Destino backup cifrado separado: `___________`.

## 5. Operación, incidentes previos y criterios de éxito
- **Historial reciente de incidentes o sospechas (sin adjuntar correos reales):** `[ ]` Suplantación bancaria `[ ]` Fraude inmobiliario `[ ]` Compromiso credenciales `[ ]` Otro: `___________`
- **Horario de atención y revisión de alertas:** Lunes a Viernes `__:__–__:__` (zona horaria `America/Panama`, sin SLA 24/7 en piloto MVP).
- **Retención deseada para revisar en `T01`:** Temporales efímeros `<= 24 h` (borrado verificado), hallazgos `90 días`, auditoría `180 días`, backups cifrados `30 días`.
- **Presupuesto referencial aceptado para evaluar piloto y conversión mensual:** Confirmado `[ ]` / Pendiente `[ ]`.

## 6. Aprobación del alcance de levantamiento (`T00`)
- [ ] Confirmado que no se entregaron ni almacenaron credenciales en esta ficha.
- [ ] Confirmados los 3–5 buzones piloto elegibles y la modalidad de despliegue.
- **Responsable de la firma:** Nombre: `__________________` | Cargo: `__________________` | Fecha: `__________` | Firma: `__________________`
