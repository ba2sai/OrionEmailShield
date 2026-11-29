# ADR-0010: Arquitectura Híbrida de Listas Negras de Dominios (DNSBL + Feeds Locales + Regla R12)

- **Estado:** Aceptado (Fase 2 / Extensión defensiva pasiva)
- **Fecha:** 2026-11-28
- **Decisores:** Arquitectura / Seguridad / Operación Orion Email Shield
- **Controles relacionados:** S03, S05, S06, S10, S11, S12

## Contexto
El motor determinista (`R01–R10`) ya evalúa antigüedad RDAP, postura DNS (`MX`/`SPF`/`DMARC`), similitud *lookalike* (`R03`) y escaneo MIME/ClamAV/Rspamd, pero no consultaba listas negras de reputación de dominios para detectar dominios ya reportados por phishing, malware o spam en remitentes y URLs.

Durante pruebas de campo en la VM on-premise del cliente se verificó un riesgo crítico operativo: cuando un resolvedor DNS local reenvía consultas hacia un resolvedor público abierto, zonas como `dbl.spamhaus.org` devuelven códigos administrativos (`127.255.255.254` / `127.255.255.255`) para **cualquier** dominio (incluido `example.com`). Tratar cualquier respuesta DNS `A` en `127.x.x.x` como dominio listado provocaría **100% de falsos positivos**. Adicionalmente, consultar DNSBL externas por correo sobre dominios confidenciales filtraría relaciones de la firma fuera del entorno (`S10`).

## Decisión
Se adopta una arquitectura híbrida de dos capas bajo `packages/analyzers/blacklists/` y la regla explicable **`R12_DOMAIN_BLACKLIST`**:

1. **Capa 1 — DNSBL pasiva estrictamente acotada y validada:**
   - Activa por defecto únicamente **`multi.uribl.com`** (verificada operativa en el entorno del cliente) con soporte configurable (`ORION_DNSBL_ZONES`) y soporte opcional para **Spamhaus DQS** (`ORION_SPAMHAUS_DQS_KEY`), manteniendo la clave DQS redactada (`repr=False`, reportando `source="dnsbl:spamhaus_dqs"` sin exponer jamás el token en logs, hallazgos o dashboard).
   - Solo consulta dominios públicos no confidenciales previamente validados por `evaluate_domain_eligibility` (excluyendo `ORION_CONFIDENTIAL_DOMAINS`, `ORION_PROTECTED_DOMAINS`, TLDs internos/RFC 2606, IPs literales, correos y URLs completas con query tokens).
   - **Validación estricta de códigos DNSBL (`classify_dnsbl_reply`):**
     - `multi.uribl.com`: interpreta exclusivamente la máscara de bits (`2=black`, `4=grey`, `8=red`), rechazando `127.0.0.1` (bloqueo de resolvedor) como `rate_limited`.
     - Spamhaus DBL (`dbl.spamhaus.org` / `*.dbl.dq.spamhaus.net`): clasifica únicamente códigos explícitos (`127.0.1.2/4/5/6/102-106`), tratando `127.255.255.*` como `rate_limited` y nunca como positivo.
     - `multi.surbl.org`: interpreta máscara excluyendo bit `1` (`127.0.0.1`).
   - Caché TTL positiva/negativa en Redis/memoria (`dnsbl:<zona>:<dominio>`) y limitador de tasa por ventana deslizante (`S05`/`S12`).

2. **Capa 2 — Feeds locales sincronizados + Denylist manual (Cero fuga DNS por correo):**
   - Sincronización periódica cada 6 horas vía `scripts/m365/sync_threat_feeds.py` y temporizador `systemd` (`orion-threat-feeds-sync.timer`) desde fuentes allowlisted HTTPS verificadas con `validate_rdap_endpoint_url` (`malware-filter.gitlab.io` para URLhaus —ya que `urlhaus.abuse.ch` retiró exportaciones sin API key devolviendo `410 Gone`— y `phishing.army`), `follow_redirects=False`, límite de 20 MB por feed y escritura atómica en `ORION_THREAT_FEEDS_DIR`.
   - Permite búsquedas `O(1)` locales (< 1 ms, cero consultas DNS salientes por correo) más dominios manuales en `ORION_LOCAL_DENYLIST_DOMAINS`.
   - Los dominios protegidos de la propia firma (`ORION_PROTECTED_DOMAINS`) se excluyen de coincidencias contra feeds públicos para evitar auto-bloqueos ante envenenamiento de feeds, respetando siempre la denylist manual explícita.

3. **Regla `R12_DOMAIN_BLACKLIST` y postura *fail-closed*:**
   - Se integra en `RuleEngine` bajo `correlation_group="domain_reputation"`:
     - `+40` pts (`weight_blacklist_high_risk`) ante coincidencia en listas/categorías de alto riesgo (phishing, malware, botnet C2, `uribl:black`, `uribl:red`, `spamhaus_dbl`, `urlhaus`, `phishing_army`, `local_denylist`).
     - `+25` pts (`weight_blacklist_medium_risk`) ante listas de spam/riesgo medio (`uribl:grey`, `uribl:spam`).
     - `state="unknown"` (`0` pts) si hay timeouts, errores DNS o `rate_limited` sin coincidencia positiva; nunca convierte errores en "limpio".
   - Las coincidencias `high` de `R12_DOMAIN_BLACKLIST` **no** son suprimibles automáticamente por allowlist salvo revisión humana explícita.

## Consecuencias
- **Positivas:** Añade detección inmediata de infraestructura maliciosa conocida en remitentes y URLs del correo sin comprometer secreto profesional, sin falsos positivos por bloqueos de resolvedor abierto y alimentando con evidencia determinista tanto al Dashboard como al análisis IA (`R11`).
- **Compromisos:** Requiere habilitar el timer `orion-threat-feeds-sync.timer` en la VM para mantener actualizados URLhaus y Phishing Army cada 6 horas.
