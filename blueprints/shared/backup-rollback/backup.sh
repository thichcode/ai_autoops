#!/usr/bin/env bash
set -euo pipefail

# 3-2-1 Compressed PostgreSQL Backup -> Local + S3/Cloudflare R2
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/vibe-app}"
DB_CONTAINER="${DB_CONTAINER:-vibe-postgres}"
PGUSER="${POSTGRES_USER:-postgres}"
PGDATABASE="${POSTGRES_DB:-app}"
S3_BUCKET="${BACKUP_S3_BUCKET:-}"
S3_ENDPOINT="${BACKUP_S3_ENDPOINT:-}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"

mkdir -p "$BACKUP_DIR"
OUT_FILE="${BACKUP_DIR}/${PGDATABASE}-${TIMESTAMP}.sql.zst"

docker exec "$DB_CONTAINER" pg_dump -U "$PGUSER" -d "$PGDATABASE" --no-owner --no-acl \
  | zstd -T0 -6 -o "$OUT_FILE"

ln -sfn "$OUT_FILE" "${BACKUP_DIR}/latest.sql.zst"

if [[ -n "$S3_BUCKET" ]]; then
  AWS_ARGS=()
  if [[ -n "$S3_ENDPOINT" ]]; then
    AWS_ARGS+=(--endpoint-url "$S3_ENDPOINT")
  fi
  aws s3 cp "$OUT_FILE" "s3://${S3_BUCKET}/db/${PGDATABASE}-${TIMESTAMP}.sql.zst" "${AWS_ARGS[@]}"
fi

find "$BACKUP_DIR" -name "*.sql.zst" -type f -mtime +"$RETENTION_DAYS" -delete
echo "[OK] Backup created: $OUT_FILE"
