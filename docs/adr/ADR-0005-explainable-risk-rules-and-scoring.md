# ADR-0005: Motor de reglas explicables, scoring acotado y manejo de incertidumbre (T15)

- **Estado:** Aceptado (Fase 1 — T15)
- **Fecha:** 2026-11-27
- **Decisores:** Arquitectura / Seguridad / Operación Orion Email Shield
- **Controles relacionados:** P04, S07, S10, S11, S12

## Contexto
El motor de detección debe combinar señales de normalización MIME, inteligencia pasiva RDAP/DNS, ClamAV/Rspamd y patrones multilingües (ES/EN/PT) produciendo explicaciones trazables para revisión humana, evitando doble conteo, sesgos por idioma o nacionalidad, falsos negativos cuando hay incertidumbre o errores, y evitando acusar fraude confirmado a partir de sospechas heurísticas.

## Decisión

1. **Política versionada y pesos explícitamente hipotéticos (`policy_version = "0.1.0-hypothesis"`):**
   - Cada evaluación emite `rule_id`, `rule_version`, `correlation_group`, `state` (`match|no_match|unknown`), `weight`, `confidence`, `source`, `observed_at_utc`, `observation_redacted` y `evidence_redacted`.
   - Umbrales iniciales: `0–29` (`low`), `30–59` (`medium`), `60–79` (`high`), `80–100` (`critical`). Los pesos iniciales son hipótesis de arranque para calibración en piloto con corpus etiquetado, no ML calibrado.

2. **Deduplicación de señales correlacionadas:**
   - El cálculo del score agrupa las reglas activas (`state == "match"`) por `correlation_group` y toma `max(weight)` por grupo antes de sumar y acotar con `min(100, sum)`. Esto evita que múltiples variantes dentro de la misma categoría inflen artificialmente el puntaje.

3. **`unknown` nunca suma puntos y es fail-closed en clasificación:**
   - RDAP sin fecha de registro o con timeout, ausencia de evidencia independiente para dirección/teléfono (`VerifiedContactEvidence`), ausencia de autenticación upstream confiable o fallo/timeout de escáneres producen `state = "unknown"` y `weight = 0`.
   - Cuando hay parsing degradado/fallido, archivo cifrado/zip-bomb o fallo de escáner (`R10_UNANALYZABLE_SIGNAL`), el resultado marca `has_unknown_or_unanalyzable = True` y `classification_label = "unanalyzable"` si no hay malware confirmado.

4. **Sospecha frente a confirmación y no discriminación lingüística:**
   - Solo `R09_CONFIRMED_MALWARE` (ClamAV `malware_confirmed`) asigna `classification_label = "confirmed_malware"`.
   - Cualquier alerta heurística, de dominio reciente, identidad o ingeniería social asigna `classification_label = "suspicion"` con aviso explícito de que requiere verificación humana.
   - Los detectores ES/EN/PT evalúan combinaciones de cambio de cuenta bancaria o solicitud financiera/credenciales + urgencia/confidencialidad, sin penalizar idioma ni nacionalidad y sin castigar un dominio reciente por sí solo como crítico.

5. **Allowlist acotada con expiración obligatoria:**
   - Toda excepción requiere `expires_at_utc` vigente respecto al reloj de evaluación y justificación registrada.
   - Las allowlists **nunca** pueden suprimir `R09_CONFIRMED_MALWARE` (`cannot_override_malware = True`).

6. **No confiar en encabezados `Authentication-Results` del remitente:**
   - `R08_TRUSTED_AUTH_FAILURE` evalúa únicamente `dto.trusted_upstream_auth`, ignorando `untrusted_auth_headers_observed` y símbolos SMTP-dependientes de Rspamd en modo post-delivery.

## Consecuencias
- **Positivas:** explicabilidad completa para analistas y clientes, inmunidad frente a `Authentication-Results` falsificados, imposibilidad de anular malware confirmado mediante allowlist y trazabilidad lista para persistirse en `finding`.
- **Costos:** los pesos e indicadores requerirán ajuste empírico durante el piloto de 14 días (Fases 2–3) sin modificar la invariante de privacidad ni fail-closed.
