# T01 — Acuerdo de Piloto Controlado y Tratamiento de Datos (Ley 81 de 2019 — Borrador Operativo)

> **Nota legal y operativa:** Este documento constituye una plantilla operativa técnica-contractual para revisión y aprobación escrita del responsable de la firma cliente (y su asesoría legal) conforme a la **Ley 81 de 2019 sobre Protección de Datos Personales (República de Panamá)** y el deber de **secreto profesional**. No iniciar sincronización con cuentas reales hasta contar con confirmación escrita.

## 1. Partes, objeto y duración del piloto
- **Cliente (Responsable del Tratamiento):** Firma identificada en la ficha aprobada (`T00`).
- **Operador del Servicio (Encargado del Tratamiento):** Consultoría operadora de **Orion Email Shield** (propuesta comercial: **NibelProtect Email Security**).
- **Objeto:** Evaluar en entorno aislado y de instancia única dedicada la detección explicable de amenazas de correo **posterior a la entrega (post-delivery)** y en **modo estrictamente solo lectura** sobre un máximo de **3 a 5 buzones piloto autorizados** definidos en `T00`.
- **Duración y fecha de corte:** **14 días calendario** de observación a partir de la activación técnica con fecha/hora explícita de corte (`cutoff_utc`). No se analizarán buzones fuera del alcance autorizado.
- **Contraprestación y no gratuidad por defecto:** Condiciones comerciales y honorarios del piloto acordados por escrito entre las partes; no implica licencia ilimitada ni servicio SOC 24/7.

## 2. Exclusiones y límites técnicos del servicio MVP
1. El servicio opera como **segunda capa de alerta y visibilidad**; no sustituye a Microsoft Defender/EOP, a los filtros nativos de Google Workspace ni al criterio humano.
2. **Cero cambios en MX ni SMTP:** No se intercepta el tráfico de entrada ni se bloquean correos antes de la entrega.
3. **Cero contención o borrado automático:** El conector del MVP carece de permisos y métodos de envío, modificación, movimiento o eliminación de mensajes.
4. **IA apagada por defecto (`ORION_AI_ENABLED=false`):** No se envían correos, adjuntos ni metadatos del cliente a modelos de lenguaje externos o internos en esta etapa.
5. **Etiquetado explícito de hallazgos:** Toda anomalía heurística se clasifica como *sospecha* o *no analizable* (p. ej. archivo cifrado o timeout), nunca como fraude confirmado sin verificación independiente.

## 3. Permisos mínimos, aislamiento y separación de plano
- **Instancia dedicada:** Una VM/VPS aislada, base de datos PostgreSQL cifrada, Redis, claves de aplicación, red interna Docker y respaldos cifrados exclusivos por firma. Cero datos compartidos entre clientes.
- **Microsoft 365:** Registro de aplicación Entra dedicado del cliente con certificado y rol Exchange Online Application RBAC (`Mail.Read`) restringido a los buzones piloto, con verificación negativa previa sobre buzón no autorizado.
- **Google Workspace:** Proyecto OAuth propiedad del cliente con scope `gmail.readonly` para buzones piloto aprobados. El uso de Domain-Wide Delegation (DWD) queda excluido del piloto por defecto y requeriría autorización escrita adicional de superadministrador tras evaluación de riesgos.

## 4. Minimización, privacidad por defecto y retención de datos (Ley 81)
- **Principio de minimización:** No se persisten cuerpos completos crudos (`raw MIME`) ni bytes de adjuntos en base de datos ni en colas (`raw_persisted = false`).
- **Archivos temporales efímeros:** Cualquier copia MIME temporal necesaria para inspección local (ClamAV/Rspamd en red interna) reside cifrada/aislada y se sobrescribe y elimina inmediatamente tras el análisis (`DeletionProof`), con TTL máximo de **24 horas**.
- **Región de procesamiento y subprocesadores aprobados:**
  - *Infraestructura de cómputo y respaldo cifrado:* Únicamente la infraestructura local del cliente (`on-prem`) o el proveedor VPS dedicado en la región acordada en `T00` (`________________`).
  - *Consultas externas pasivas mínimas:* Consultas RDAP/DNS limitadas estrictamente al dominio registrable (`eTLD+1`) público no confidencial; **nunca** se envían cuerpos, asuntos, remitentes individuales, URLs completas con tokens ni hashes de documentos confidenciales a servicios públicos de terceros.
- **Tabla de retención propuesta (sujeta a ajuste contractual):**

| Categoría de dato | Retención máxima | Disposición al vencimiento / offboarding |
| :--- | :--- | :--- |
| MIME crudo y adjuntos efímeros | `<= 24 horas` (borrado inmediato tras análisis) | Sobrescritura en cero y eliminación verificada (`DeletionProof`) |
| Análisis minimizados, hallazgos (`RuleFinding`) e incidentes | `90 días` | Purga automatizada acotada al tenant (`StorageRepository.purge_expired_records`) |
| Eventos de auditoría correlacionables (sin cuerpos ni secretos) | `180 días` | Purga acotada al tenant salvo *legal hold* documentado por escrito |
| Respaldos cifrados offsite / local | `30 días` | Rotación y destrucción criptográfica al concluir ciclo o baja |

## 5. Horario, soporte, incidentes, revocación y offboarding
- **Horario de operación:** Monitoreo y revisión en horario laboral acordado (`______________`, zona `America/Panama`). Degradaciones de cuota API o expiración de credenciales generan alerta técnica para atención programada.
- **Respuesta ante brecha o sospecha de exposición (`S14`):** Notificación inmediata al responsable de privacidad designado, revocación instantánea de tokens/certificados (`ProviderConnector.revoke`), aislamiento de instancia y preservación de trazas de auditoría sin PII.
- **Revocación y terminación anticipada (offboarding):** El cliente puede revocar el acceso en Microsoft Entra o Google Workspace en cualquier momento. Al concluir el piloto o terminar el acuerdo, el operador revoca sesiones locales, entrega reporte final sanitizado y ejecuta la eliminación certificada de instancias, volúmenes y respaldos dentro de los plazos pactados.

## 6. Confirmación y autorización escrita del responsable (`T01`)
- **Responsable designado por la firma:** `___________________________`
- **Cargo:** `___________________________`
- **Entorno y región aprobados:** `___________________________`
- **Subprocesadores y tabla de retención aceptados:** `[ ]` Sí, con ajustes adjuntos: `[ ]` No / Adjunto v.`___`
- **Confirmación escrita (firma / fecha / referencia de correo formal de autorización):** `___________________________`
