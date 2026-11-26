#!/usr/bin/env bash
set -euo pipefail

# Automated restore verification into an ephemeral Postgres container
BACKUP_FILE="${1:-/var/backups/vibe-app/latest.sql.zst}"
TEST_CONTAINER="vibe-restore-verify-$$"

if [[ ! -f "$BACKUP_FILE" ]]; then
  echo "[ERR] Backup file not found: $BACKUP_FILE"
  exit 1
fi

cleanup() {
  docker rm -f "$TEST_CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d --name "$TEST_CONTAINER" -e POSTGRES_PASSWORD=verify postgres:16-alpine >/dev/null
sleep 3
zstd -dc "$BACKUP_FILE" | docker exec -i "$TEST_CONTAINER" psql -U postgres -d postgres >/dev/null
echo "[OK] Restore verification passed for $BACKUP_FILE"
