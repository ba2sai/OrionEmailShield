# Runbook de Desarrollo Local (Fase 1 — Offline)

## Requisitos previos
- **Python 3.12–3.14** (compatible con Ubuntu 24.04 LTS y Ubuntu 26.04 LTS).
- **Docker Engine + Docker Compose v2** (para validación de configuración y T12+ en adelante).
- **Git** con soporte LF (`.gitattributes`).

## Configuración reproducible

### Linux (Ubuntu 24.04 LTS / 26.04 LTS)
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements-dev.lock
pip install -e . --no-deps
```

### Windows (PowerShell)
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.lock
.\.venv\Scripts\python.exe -m pip install -e . --no-deps
```

## Suite de verificación obligatoria

### Linux
```bash
pytest -v --cov=packages --cov=apps --cov-report=term-missing
ruff check packages apps tests scripts
mypy packages apps
bandit -r packages apps -c pyproject.toml
pip-audit
python scripts/check_secrets_and_pii.py
docker compose -f infra/compose/docker-compose.yml config -q
docker compose -f infra/compose/docker-compose.yml -f infra/compose/docker-compose.dev.yml config -q
```

### Windows (PowerShell)
```powershell
.\.venv\Scripts\python.exe -m pytest -v --cov=packages --cov=apps --cov-report=term-missing
.\.venv\Scripts\python.exe -m ruff check packages apps tests scripts
.\.venv\Scripts\python.exe -m mypy packages apps
.\.venv\Scripts\python.exe -m bandit -r packages apps -c pyproject.toml
.\.venv\Scripts\python.exe -m pip_audit
.\.venv\Scripts\python.exe scripts/check_secrets_and_pii.py
docker compose -f infra/compose/docker-compose.yml config -q
docker compose -f infra/compose/docker-compose.yml -f infra/compose/docker-compose.dev.yml config -q
```

## Arrancar API stub en loopback (solo laboratorio)
```bash
uvicorn apps.api.main:app --host 127.0.0.1 --port 8000
```
Luego consultar `http://127.0.0.1:8000/v1/health`.
