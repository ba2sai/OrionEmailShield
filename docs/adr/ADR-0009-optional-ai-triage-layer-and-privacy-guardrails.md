# ADR-0009: Capa Opcional de Triaje con IA (API OpenAI-Compatible y Guardrails S08/S10)

- **Estado:** Aceptado (Extensión controlada PoC / Preparación GPU On-Prem)
- **Fecha:** 2026-11-28
- **Decisores:** Arquitectura / Seguridad / Operador Orion Email Shield (con aprobación explícita del cliente para semana de prueba)
- **Controles relacionados:** S03, S05, S07, S08, S10, S11, S12

## Contexto
Durante la PoC on-premise en Proxmox, el host actual carece de GPU dedicada y de espacio de almacenamiento adicional para desplegar pesos de LLM locales (Ollama / vLLM). Al mismo tiempo, la firma cliente autorizó explícitamente evaluar durante la semana de PoC una capa de triaje con IA externa (DeepSeek API, `https://api.deepseek.com/v1`, modelo `deepseek-chat`) para detectar ingeniería social/BEC avanzada en zona gris y recopilar telemetría real de consumo de tokens y latencia que permita dimensionar posteriormente un servidor GPU on-premise propio.

Esto introduce una tensión directa con `ADR-0001` y el control `S08` (`ORION_AI_ENABLED=false` por defecto en el MVP), así como riesgos de exfiltración de PII bajo Ley 81, *prompt injection* desde correos hostiles, SSRF hacia endpoints arbitrarios y rebaja indebida de alertas deterministas.

## Decisión
Se implementa un módulo proveedor-agnóstico OpenAI-compatible (`packages/analyzers/ai/`) que mantiene **`ORION_AI_ENABLED=false` como valor por defecto inmutable en código, Git, `.env.example` y tests base**, habilitándose únicamente mediante **opt-in multifactor explícito** en `/etc/orion-shield/.env`:

1. **Opt-in multifactor obligatorio (Fail-Closed):**
   - Activar `ORION_AI_ENABLED=true` falla en validación (`ApiSettings` / `AiAnalyzerConfig`) si falta:
     - `ORION_AI_CONSENT_REF` válido (mínimo 8 caracteres y sin prefijo `CHANGE_ME_`, referenciando la autorización escrita del cliente).
     - `ORION_AI_BASE_URL` validado contra el modo de despliegue (`external_poc_approved` vs `local_gpu`).
     - `ORION_AI_API_KEY` real (no placeholder) en modo `external_poc_approved`.

2. **Dos modos de despliegue portables sin cambios de código:**
   - `external_poc_approved`: exige esquema `https`, prohíbe IPs literales, credenciales embebidas en URI o query strings, y restringe el hostname a una allowlist explícita (`ORION_AI_ALLOWED_EXTERNAL_HOSTS`, p. ej. `api.deepseek.com`). `follow_redirects=False` en `httpx` (`S05`).
   - `local_gpu`: pensado para migrar tras la PoC a un servidor local/VLAN con GPU (`vLLM` / `Ollama` / OpenAI-compatible), permitiendo únicamente `localhost`, `127.0.0.1`, RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) o nombres internos de red Docker/LAN, bloqueando siempre `169.254.0.0/16` (cloud metadata), `0.0.0.0`, CGNAT y link-local IPv6.

3. **Minimización y Scrubber PII/Secretos previo al envío (`S10`):**
   - Nunca se envían archivos MIME crudos, adjuntos, cabeceras crudas completas, direcciones de buzones reales ni parámetros de consulta con tokens.
   - Todo texto enviado en cascada automática pasa antes por `scrub_text_for_ai(...)`:
     - Redacta secretos (`Bearer`, JWT, claves, credenciales URI),
     - Sustituye dominios confidenciales (`ORION_CONFIDENTIAL_DOMAINS`) por `[CONFIDENTIAL_DOMAIN]` y dominios protegidos (`ORION_PROTECTED_DOMAINS`) por `[INTERNAL_DOMAIN]`,
     - Enmascara correos (`[EMAIL]`), cuentas financieras/tarjetas/IBAN (`[FINANCIAL_ACCOUNT]`), documentos/RUC (`[GOV_ID]`), teléfonos (`[PHONE]`), IPs (`[IP_ADDR]`) y etiquetas de delimitación falsificadas,
     - Trunca el extracto a `ORION_AI_MAX_EXCERPT_CHARS` (`1,500` caracteres por defecto).
   - En ejecución **bajo demanda** desde el Dashboard (`POST /v1/incidents/{id}/ai-analyze`), dado que el sistema no persiste cuerpos crudos en PostgreSQL, el análisis utiliza exclusivamente las señales deterministas redactadas persistidas (`content_mode="signals_only"`).

4. **Aislamiento contra Prompt Injection y regla aditiva sin degradación (`S08`):**
   - Cero `tools` / `function_calling`, `temperature=0.0`, `response_format={"type": "json_object"}` y validación Pydantic estricta (`extra="forbid"`) sobre `AiStructuredOutput`.
   - El extracto redactado se envuelve en `<untrusted_email_excerpt>...</untrusted_email_excerpt>` instruyendo al modelo tratarlo solo como datos pasivos.
   - La regla `R11_AI_BEC_ADVISORY` únicamente puede **sumar** entre `0` y `+25` puntos (`ORION_AI_MAX_ADDITIVE_WEIGHT`, y siempre `0` si `verdict` es `benign_likely` o `uncertain`). **Nunca** puede reducir un puntaje previo, ocultar reglas deterministas ni degradar alertas de `confirmed_malware` o `unanalyzable`.
   - Cualquier timeout, error HTTP, JSON malformado o tope diario (`ORION_AI_MAX_CALLS_PER_DAY`) falla de forma segura (`status="timeout"|"error"|"invalid_output"|"skipped_daily_cap"`), preservando íntegro el score determinista.

5. **Trazabilidad y dimensionamiento GPU (`S11`):**
   - Cada invocación registra métricas sin PII ni claves en `health_event` (`component="ai_analyzer"`, modelo, modo, `prompt_tokens`, `completion_tokens`, `total_tokens`, `latency_ms`, `verdict`, `redaction_counts`) y evento de auditoría en `audit_event`, alimentando tanto la consola SOC como el reporte PoC para dimensionar el futuro servidor GPU local.

## Consecuencias
- **Positivas:** Permite demostrar detección semántica/BEC con DeepSeek en la PoC actual con riesgo acotado y migración trivial a GPU on-premise (`ORION_AI_DEPLOYMENT_MODE=local_gpu`) sin reescribir código.
- **Compromisos:** La calidad de detección semántica sobre el cuerpo ocurre en el pipeline de ingesta (`MessageJobWorker` con cascada automática); el botón bajo demanda del dashboard re-evalúa únicamente señales redactadas almacenadas, preservando el principio `raw_persisted=false`.
- **Reversibilidad:** Poner `ORION_AI_ENABLED=false` en `.env` desactiva completamente toda llamada externa o local de IA sin afectar ningún otro control.
