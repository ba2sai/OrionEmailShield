#!/usr/bin/env bash
# Encrypted PostgreSQL backup (pg_dump custom format -> AES-256-CBC PBKDF2) without plaintext secrets.

set -euo pipefail
umask 077

ENV_FILE="${ORION_ENV_FILE:-/etc/orion-shield/.env}"
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[FAIL] Missing env file: ${ENV_FILE}" >&2
  exit 1
fi

# shellcheck disable=SC1090
set -a
source "${ENV_FILE}"
set +a

BACKUP_DIR="${ORION_BACKUP_DIR:-/var/backups/orion-shield}"
KEY_FILE="${ORION_BACKUP_KEY_FILE:-/etc/orion-shield/secrets/backup.passphrase}"
RETENTION_DAYS="${ORION_RETENTION_BACKUPS_DAYS:-30}"
PG_CONTAINER="${ORION_PG_CONTAINER:-orion_postgres}"

if [[ ! -f "${KEY_FILE}" ]]; then
  echo "[FAIL] Missing backup passphrase keyfile: ${KEY_FILE}" >&2
  exit 1
fi

KEY_MODE=$(stat -c '%a' "${KEY_FILE}")
if [[ "${KEY_MODE}" != "600" && "${KEY_MODE}" != "400" ]]; then
  echo "[FAIL] Insecure permissions (${KEY_MODE}) on ${KEY_FILE}; require 0600 or 0400." >&2
  exit 1
fi

install -d -m 700 "${BACKUP_DIR}"
TS=$(date -u +"%Y%m%dT%H%M%SZ")
OUT_FILE="${BACKUP_DIR}/orion_pg_${TS}.dump.enc"

docker exec "${PG_CONTAINER}" pg_dump -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" --format=custom --no-owner \
  | openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt -pass "file:${KEY_FILE}" -out "${OUT_FILE}"

chmod 600 "${OUT_FILE}"
sha256sum "${OUT_FILE}" > "${OUT_FILE}.sha256"
chmod 600 "${OUT_FILE}.sha256"

find "${BACKUP_DIR}" -maxdepth 1 -type f -name 'orion_pg_*.dump.enc*' -mtime +"${RETENTION_DAYS}" -delete

echo "[PASS] Encrypted backup written: ${OUT_FILE}"
