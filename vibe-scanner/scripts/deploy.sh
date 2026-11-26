#!/usr/bin/env bash
set -euo pipefail

# Graceful deploy: wait until all queued/running scans finish before rebuilding/restarting
HEALTH_URL="${HEALTH_URL:-http://localhost:8000/health}"
MAX_WAIT_SECONDS="${MAX_WAIT_SECONDS:-600}"
ELAPSED=0

while true; do
  ACTIVE=$(curl -fsS "$HEALTH_URL" 2>/dev/null | python3 -c "import sys,json; print(json.load(sys.stdin).get('active_scans', 0))" 2>/dev/null || echo "0")
  if [[ "$ACTIVE" == "0" ]]; then
    echo "[DEPLOY] No active scans. Proceeding with rebuild & restart..."
    break
  fi
  if (( ELAPSED >= MAX_WAIT_SECONDS )); then
    echo "[ERR] Timed out after ${MAX_WAIT_SECONDS}s waiting for ${ACTIVE} active scan(s) to finish."
    exit 1
  fi
  echo "[WAIT] ${ACTIVE} scan(s) still running/queued (${ELAPSED}s/${MAX_WAIT_SECONDS}s)..."
  sleep 5
  ELAPSED=$((ELAPSED + 5))
done

sudo docker compose up -d --build vibe-scanner
sleep 3
curl -fsS "$HEALTH_URL"
echo ""
