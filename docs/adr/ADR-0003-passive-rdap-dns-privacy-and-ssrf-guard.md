# ADR-0003: Consultas pasivas RDAP/DNS con minimización, caché y protección SSRF

- **Estado:** Aceptado (Fase 1 — T13)
- **Fecha:** 2026-11-27
- **Decisores:** Arquitectura / Seguridad / Operación Orion Email Shield
- **Controles relacionados:** S04, S05, S10, S12

## Contexto
Para detectar dominios recientemente registrados o sin postura básica de autenticación (MX/SPF/DMARC) sin filtrar información confidencial de firmas legales ni abrir vectores SSRF, las consultas RDAP y DNS deben estar estrictamente acotadas, ser pasivas y manejar fallos de forma fail-closed.

## Decisión

1. **Minimización estricta al dominio registrable (`eTLD+1`):**
   - `DomainIntelService` normaliza la entrada mediante `normalize_domain` (IDNA UTS-46 + Public Suffix List) y transmite a proveedores externos únicamente el dominio registrable (nunca subdominios específicos de expedientes, direcciones de correo, rutas ni URLs con query tokens).
   - Cualquier entrada que contenga `://`, `/`, `?`, `#`, `@` o espacios es rechazada antes de consultar caché o red.

2. **Exclusión de dominios confidenciales, internos y no públicos:**
   - Todo dominio listado en `DomainLookupPolicy.confidential_domains` (coincidencia exacta o subdominio) devuelve `skipped_confidential` sin consultar caché externa ni red.
   - Literales IP, TLDs internos/reservados (`.local`, `.internal`, `.lan`, `.corp`, `.home`, `.arpa`, `.localhost`, `.invalid`) y dominios RFC 2606 cuando `allow_reserved_test_domains=False` devuelven `skipped_non_public` sin salir a red.

3. **Guardia SSRF para endpoints RDAP (`S05`):**
   - `validate_rdap_endpoint_url` exige esquema `https`, puerto ausente o `443`, ausencia de credenciales embebidas (`user:pass@`), host presente en `allowed_rdap_hosts`, rechazo de literales IP y bloqueo de cualquier IP resuelta en rangos privados, loopback, link-local, metadata cloud (`169.254.169.254`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), ULA, multicast o reservado.
   - `HttpRdapProvider` utiliza `httpx.Client(follow_redirects=False, timeout=...)` tratando respuestas `3xx` como `error` (`redirect_blocked`).

4. **Caché positivo/negativo, rate limit y fail-closed (`S12`):**
   - Resultados exitosos (`status == "ok"`) se cachean con `positive_ttl_seconds`; respuestas `unknown`, `not_found`, `timeout` y `error` se cachean con `negative_ttl_seconds` más corto para proteger disponibilidad sin envenenar indefinidamente.
   - Al exceder `SlidingWindowRateLimiter`, se devuelve `rate_limited` sin invocar proveedores ni sobrescribir caché.
   - Toda consulta registra `source` y `observed_at_utc`. Si falta fecha de registro en RDAP, hay timeout, NXDOMAIN o error, el resultado es explícitamente `unknown` / `not_found` / `timeout` / `error` (jamás limpio ni maduro) y nunca se interpreta como prueba automática de fraude.

## Consecuencias
- **Positivas:** evita fugas de subdominios o tokens hacia terceros, previene SSRF y DNS rebinding en consultas RDAP, reduce tráfico externo mediante caché TTL/negativo y permite pruebas 100% offline deterministas con `MockRdapProvider` / `MockDnsProvider`.
- **Costos:** requiere mantener `allowed_rdap_hosts` y `confidential_domains` configurados por instancia en despliegue.
