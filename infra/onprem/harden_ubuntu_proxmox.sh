#!/usr/bin/env bash
# Hardening & verification script for Ubuntu Proxmox VM hosting Orion Email Shield (T22 / S03 / S04).
# Safe by default (--dry-run); pass --apply to enforce UFW rules and strict 0700/0600 permissions.

set -euo pipefail

APPLY=0
ADMIN_CIDR=""
WIREGUARD_PORT="51820"
ENV_FILE="${ORION_ENV_FILE:-/etc/orion-shield/.env}"
SECRETS_DIR="/etc/orion-shield/secrets"
BACKUP_DIR="/var/backups/orion-shield"
EPHEMERAL_DIR="/var/lib/orion-shield/ephemeral"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply)
      APPLY=1
      shift
      ;;
    --admin-cidr)
      ADMIN_CIDR="${2:-}"
      shift 2
      ;;
    --wireguard-port)
      WIREGUARD_PORT="${2:-51820}"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

echo "[INFO] Mode: $([[ $APPLY -eq 1 ]] && echo 'APPLY' || echo 'DRY-RUN')"
echo "[INFO] Checking critical directories and file modes..."

for dir_path in "/etc/orion-shield" "${SECRETS_DIR}" "${BACKUP_DIR}" "${EPHEMERAL_DIR}"; do
  if [[ -d "${dir_path}" ]]; then
    mode=$(stat -c '%a' "${dir_path}")
    echo "[CHECK] ${dir_path} mode=${mode} (expected 700)"
    if [[ $APPLY -eq 1 ]]; then
      chmod 700 "${dir_path}"
    fi
  else
    echo "[WARN] Missing directory: ${dir_path}"
    if [[ $APPLY -eq 1 ]]; then
      install -d -m 700 "${dir_path}"
    fi
  fi
done

for secret_file in "${ENV_FILE}" "${SECRETS_DIR}/m365-client.key" "${SECRETS_DIR}/backup.passphrase"; do
  if [[ -f "${secret_file}" ]]; then
    mode=$(stat -c '%a' "${secret_file}")
    echo "[CHECK] ${secret_file} mode=${mode} (expected 600)"
    if [[ $APPLY -eq 1 ]]; then
      chmod 600 "${secret_file}"
    fi
  else
    echo "[INFO] Optional/pending secret file not present yet: ${secret_file}"
  fi
done

if [[ -f "${SECRETS_DIR}/m365-client.crt" ]] && [[ $APPLY -eq 1 ]]; then
  chmod 644 "${SECRETS_DIR}/m365-client.crt"
fi

echo "[CHECK] Auditing listening sockets for forbidden 0.0.0.0 bindings on internal ports..."
if command -v ss >/dev/null 2>&1; then
  if ss -tulpn | grep -E '0\.0\.0\.0:(5432|6379|11333|3310|8000)\b'; then
    echo "[FAIL] Forbidden 0.0.0.0 listener detected on internal service ports!" >&2
    exit 1
  else
    echo "[PASS] Zero 0.0.0.0 listeners on PostgreSQL/Redis/Rspamd/ClamAV/API ports."
  fi
fi

if command -v ufw >/dev/null 2>&1; then
  if [[ $APPLY -eq 1 ]]; then
    echo "[APPLY] Configuring UFW default deny incoming / allow outgoing..."
    sudo ufw default deny incoming
    sudo ufw default allow outgoing
    if [[ -n "${ADMIN_CIDR}" ]]; then
      sudo ufw allow from "${ADMIN_CIDR}" to any port 22 proto tcp comment "Orion Admin SSH"
    else
      echo "[WARN] --admin-cidr not supplied; leaving existing SSH rule untouched to prevent lockout."
    fi
    sudo ufw allow "${WIREGUARD_PORT}/udp" comment "Orion WireGuard VPN"
    sudo ufw --force enable
    sudo ufw status verbose
  else
    echo "[DRY-RUN] Would run: ufw default deny incoming; ufw default allow outgoing; ufw allow ${WIREGUARD_PORT}/udp"
    sudo -n ufw status verbose 2>/dev/null || echo "[INFO] Run with sudo to inspect active UFW rules."
  fi
else
  echo "[WARN] ufw is not installed; install ufw before exposing host." >&2
fi
