# Especificaciones Técnicas Redactadas (Sin PII)

Este directorio resume los requisitos funcionales (`P01–P11`) y fronteras del producto para desarrollo offline. El caso motivador original se representa únicamente como un patrón sintético redactado con dominios RFC 2606 (sin nombres, correos, teléfonos ni documentos reales).

## Requisitos funcionales del producto

| ID | Requisito | Fase objetivo | Criterio clave |
| :--- | :--- | :--- | :--- |
| **P01** | Incorporar buzones autorizados M365 | MVP (F2) | Application RBAC scoped `Mail.Read` o OAuth delegado; delta sync reanudable; prueba negativa de buzón fuera de alcance |
| **P02** | Incorporar Google Workspace | MVP Cloud (F3) | `gmail.readonly`, proyecto OAuth por cliente; DWD solo tras aprobación explícita (no sustituye scoping) |
| **P03** | Evaluar mensajes entrantes | MVP (F1) | Procesamiento único lógico (idempotencia), límites hostiles, fail-closed y evidencias trazables |
| **P04** | Clasificar con explicación | MVP (F1) | Riesgo `bajo`/`medio`/`alto`/`crítico` + estado `unknown`; reglas versionadas; sospecha nunca etiquetada como fraude confirmado |
| **P05** | Consultar alertas | MVP (F4) | Filtros por fecha, riesgo, regla, buzón seudonimizado y estado; exportación sanitizada |
| **P06** | Gestionar revisión humana | MVP (F4) | Abrir, asignar, marcar falso positivo, confirmar y cerrar con auditoría |
| **P07** | Reporte de servicio | MVP (F4) | Cobertura, volumen, latencia p95, señales y recomendaciones sin contenido confidencial |
| **P08** | Administración de políticas | MVP (F4) | Umbrales y allowlists estrechas con caducidad y justificación (sin anular malware confirmado) |
| **P09** | Operación central | Posterior (F5) | Salud y métricas minimizadas por mTLS; nunca cuerpos ni adjuntos |
| **P10** | IA contextual privada | Posterior (F6) | Desactivada en MVP; experimental local, salida JSON estricta, sin herramientas ni entrenamiento con datos del cliente |
| **P11** | Contención supervisada | Posterior (F6) | Permisos separados, confirmación humana por acción, vista previa y reversión |
