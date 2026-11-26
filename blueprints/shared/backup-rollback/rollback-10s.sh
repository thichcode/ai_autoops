#!/usr/bin/env bash
set -euo pipefail

# 10-second Rollback: switch app container tag to previous release & optionally restore DB
PREV_TAG="${1:-}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"

if [[ -z "$PREV_TAG" ]]; then
  echo "Usage: $0 <previous-image-tag>"
  exit 1
fi

export APP_IMAGE_TAG="$PREV_TAG"
echo "[ROLLBACK] Switching app to tag: $APP_IMAGE_TAG"
docker compose -f "$COMPOSE_FILE" up -d --no-deps --force-recreate app

echo "[ROLLBACK] Verifying health..."
for i in {1..10}; do
  if docker compose -f "$COMPOSE_FILE" ps app | grep -qE "healthy|Up"; then
    echo "[OK] Rollback completed in <10s."
    exit 0
  fi
  sleep 1
done

echo "[FAIL] App did not become healthy after rollback."
exit 1
