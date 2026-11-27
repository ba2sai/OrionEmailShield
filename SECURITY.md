# Security Policy — Orion Email Shield

## Modelo de confianza y alcance
Orion Email Shield procesa metadatos y contenido potencialmente malicioso de correo electrónico en modo **post-delivery y solo lectura**. Todo mensaje y adjunto entrante se trata como **entrada hostil no confiable**.

## Controles obligatorios (S01–S14)
La trazabilidad completa de controles vive en [docs/architecture/security-controls-S01-S14.md](docs/architecture/security-controls-S01-S14.md) y el modelo de amenazas en [docs/threat-model/STRIDE-initial.md](docs/threat-model/STRIDE-initial.md).

Resumen de garantías clave:
- **S01 / S02 — Privilegio mínimo y aislamiento:** una instancia dedicada por cliente; interfaz `ProviderConnector` estrictamente read-only; sin acceso cruzado entre clientes.
- **S03 — Gestión de secretos:** ningún secreto en Git, imágenes, frontend, logs o fixtures de pruebas. `.env.example` contiene únicamente placeholders `CHANGE_ME_*`.
- **S04 / S05 — Red y anti-SSRF:** sin puertos públicos de DB/Redis/analizadores; en el MVP no se realizan peticiones HTTP/DNS hacia URLs extraídas del correo.
- **S06 — Protección frente a malware y MIME hostil:** parsing MIME acotado (tamaño, partes, profundidad, tiempo), inspección de archivos ZIP en memoria con detección de zip bombs y archivos cifrados, conversión HTML offline sin renderizado ni ejecución.
- **S08 / S10 — IA apagada y minimización:** LLM deshabilitado (`ORION_AI_ENABLED=false`); raw MIME no persistido por defecto y limpiado mediante borrado efímero determinista.
- **S09 — Supply chain:** lockfiles fijados, imágenes Docker por digest `@sha256`, `pip-audit`, `bandit`, `gitleaks` y SBOM CycloneDX en CI.

## Manejo de incidentes y reporte
- Repositorio privado; no publicar artefactos ni reportar detalles sensibles en canales públicos.
- Ante sospecha de exposición de credenciales o vulnerabilidad en dependencias: revocar/rotar credenciales afectadas de inmediato, aislar la instancia y documentar el incidente siguiendo `S14` antes de continuar despliegues.
