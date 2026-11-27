# Orion Email Shield

> **Marca interna:** Orion Email Shield · **Marca comercial (propuesta):** NibelProtect Email Security  
> **Estado actual:** Fase 1 (T10–T11) — Motor offline y pruebas sintéticas únicamente.

Servicio administrado de detección explicable y respuesta supervisada a amenazas de correo para firmas legales y pymes de servicios profesionales, compatible en diseño con **Microsoft 365** y **Google Workspace**.

## Principios arquitectónicos (MVP)

- **Post-delivery y read-only:** no modifica DNS/MX, no actúa como gateway SMTP, no bloquea, elimina ni mueve correos durante el MVP.
- **Instancia dedicada por cliente:** una instancia Docker Compose por firma (VM Proxmox o VPS dedicado), con base de datos, Redis, secretos, backups y redes aisladas.
- **Privacidad por defecto:** sin persistencia de cuerpos ni adjuntos en claro; manejo efímero acotado con borrado verificado y registros redactados sin PII.
- **Fail-closed:** errores de parsing, límites excedidos, archivos cifrados o zip bombs nunca se clasifican como limpios.
- **Sin IA ni control plane en MVP:** `ORION_AI_ENABLED=false` y sin telemetría externa por defecto.

## Estructura del repositorio

```text
.
├── apps/
│   ├── api/                 # API FastAPI (/v1/health en Fase 1)
│   ├── worker/              # Cola/workers (Fase 1 T12+)
│   └── dashboard/           # UI React mínima (Fase 4)
├── packages/
│   ├── connectors/
│   │   ├── base/            # Interfaz ProviderConnector read-only y modelos
│   │   ├── graph/           # Placeholder conector M365 (Fase 2)
│   │   └── gmail/           # Placeholder conector Workspace (Fase 3)
│   ├── normalization/       # DTO proveedor-neutral, IDNA/PSL, sanitizer HTML, parser MIME
│   ├── privacy/             # Redacción de logs y ciclo de vida efímero con borrado verificado
│   ├── analyzers/           # RDAP/DNS, Rspamd, ClamAV (Fase 1 T13–T14)
│   └── rules/               # Motor de reglas explicables y scoring (Fase 1 T15)
├── infra/
│   ├── compose/             # Docker Compose endurecido (base interna + override dev loopback)
│   ├── onprem/              # Guías/plantillas Proxmox (Fase 2)
│   ├── vps/                 # Guías/plantillas VPS dedicado (Fase 3)
│   └── backup/              # Estrategia de respaldo cifrado y restore drill (Fase 4)
├── migrations/              # Migraciones Alembic (Fase 1 T12+)
├── docs/
│   ├── adr/                 # Architecture Decision Records
│   ├── architecture/        # Matriz S01–S14 y backlog de Fase 1
│   ├── threat-model/        # Threat model STRIDE
│   ├── specs/               # Resúmenes redactados sin PII de PRD/S01–S14
│   └── runbooks/            # Runbooks operativos y desarrollo local
├── tests/
│   ├── fixtures/mime/       # Corpus sintético RFC 2606 sin PII
│   ├── unit/                # Pruebas unitarias
│   ├── security/            # Pruebas negativas, límites MIME, no-red, XSS/redacción
│   └── integration/         # Pruebas de integración (Fase 1 T12+)
└── scripts/                 # Verificaciones locales (secretos/PII)
```

## Requisitos y ejecución local (Python 3.12–3.14)

Ver [docs/runbooks/local-development.md](docs/runbooks/local-development.md) para Linux (Ubuntu 24.04 LTS / 26.04 LTS) y Windows:

```bash
# 1. Crear entorno virtual con Python 3.12–3.14 e instalar lockfile
python3 -m venv .venv
source .venv/bin/activate        # En Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.lock
pip install -e . --no-deps

# 2. Ejecutar suite de pruebas, cobertura y controles de seguridad
pytest -v --cov=packages --cov=apps --cov-report=term-missing
ruff check packages apps tests scripts
mypy packages apps
bandit -r packages apps -c pyproject.toml
pip-audit
python scripts/check_secrets_and_pii.py

# 3. Validar configuración Docker Compose
docker compose -f infra/compose/docker-compose.yml config -q
```

## Compuerta actual

No avanzar a **Fase 2 (piloto M365)** ni conectar cuentas reales sin superar el gate **G1** y contar con autorización escrita (**T00–T03**).
