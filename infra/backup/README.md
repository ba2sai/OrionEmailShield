# infra/backup

Respaldos cifrados de PostgreSQL (`pg_dump` custom format + `openssl enc -aes-256-cbc -pbkdf2`) sin secretos en claro (**T22 / S12**):

- [`backup_postgres_encrypted.sh`](backup_postgres_encrypted.sh): exige keyfile con permisos `0600` (`ORION_BACKUP_KEY_FILE`), genera `.dump.enc` + `.sha256` con modo `0600` y aplica retención (`ORION_RETENTION_BACKUPS_DAYS`).
- [`restore_postgres_drill.sh`](restore_postgres_drill.sh): verifica checksum SHA-256, descifra en streaming y restaura sobre una base temporal aislada (`orion_restore_drill`) validando tablas y midiendo RTO antes de limpiar.
