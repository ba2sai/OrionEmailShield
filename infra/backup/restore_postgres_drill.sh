#!/usr/bin/env bash
# Isolated PostgreSQL encrypted backup restore drill & RTO verification (S12 / T22).

set -euo pipefail
umask 077

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <path-to-backup.dump.enc>" >&2
  exit 2
fi

BACKUP_FILE="$1"
ENV_FILE="${ORION_ENV_FILE:-/etc/orion-shield/.env}"
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[FAIL] Missing env file: ${ENV_FILE}" >&2
  exit 1
fi

# shellcheck disable=SC1090
set -a
source "${ENV_FILE}"
set +a

KEY_FILE="${ORION_BACKUP_KEY_FILE:-/etc/orion-shield/secrets/backup.passphrase}"
PG_CONTAINER="${ORION_PG_CONTAINER:-orion_postgres}"
DRILL_DB="orion_restore_drill"

if [[ ! -f "${BACKUP_FILE}" ]]; then
  echo "[FAIL] Backup file not found: ${BACKUP_FILE}" >&2
  exit 1
fi
if [[ -f "${BACKUP_FILE}.sha256" ]]; then
  sha256sum -c "${BACKUP_FILE}.sha256"
fi
if [[ ! -f "${KEY_FILE}" ]]; then
  echo "[FAIL] Missing backup keyfile: ${KEY_FILE}" >&2
  exit 1
fi

cleanup() {
  docker exec "${PG_CONTAINER}" psql -U "${POSTGRES_USER}" -d postgres \
    -c "DROP DATABASE IF EXISTS ${DRILL_DB};" >/dev/null 2>&1 || true
}
trap cleanup EXIT

START_TS=$(date +%s)
docker exec "${PG_CONTAINER}" psql -U "${POSTGRES_USER}" -d postgres \
  -c "DROP DATABASE IF EXISTS ${DRILL_DB};" \
  -c "CREATE DATABASE ${DRILL_DB};" >/dev/null

openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass "file:${KEY_FILE}" -in "${BACKUP_FILE}" \
  | docker exec -i "${PG_CONTAINER}" pg_restore -U "${POSTGRES_USER}" -d "${DRILL_DB}" --no-owner --exit-on-error

TABLE_COUNT=$(docker exec "${PG_CONTAINER}" psql -U "${POSTGRES_USER}" -d "${DRILL_DB}" -tAc \
  "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public';")

END_TS=$(date +%s)
RTO_SECONDS=$((END_TS - START_TS))

echo "[PASS] Restore drill verified: tables=${TABLE_COUNT}, rto_seconds=${RTO_SECONDS}"
