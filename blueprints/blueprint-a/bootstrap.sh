#!/usr/bin/env bash
set -euo pipefail

# Bootstrap Blueprint A (VPS -> Production in < 30 minutes)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHARED_DIR="${SCRIPT_DIR}/../shared"

if [[ ! -f "${SCRIPT_DIR}/.env" ]]; then
  echo "[ERR] Missing ${SCRIPT_DIR}/.env (copy from .env.example first)"
  exit 1
fi

docker network inspect vibe_internal >/dev/null 2>&1 || docker network create vibe_internal

echo "[1/4] Starting Blueprint A core stack (Caddy, App, Postgres, Redis)..."
docker compose -f "${SCRIPT_DIR}/docker-compose.yml" up -d

echo "[2/4] Starting AI Cost-Guard Gateway..."
docker compose --env-file "${SCRIPT_DIR}/.env" -f "${SHARED_DIR}/ai-cost-guard/docker-compose.cost-guard.yml" up -d

echo "[3/4] Starting Edge Tunnel (if CLOUDFLARE_TUNNEL_TOKEN is set)..."
if grep -qE '^CLOUDFLARE_TUNNEL_TOKEN=.+' "${SCRIPT_DIR}/.env"; then
  docker compose --env-file "${SCRIPT_DIR}/.env" -f "${SHARED_DIR}/edge-shield/docker-compose.tunnel.yml" up -d
fi

echo "[4/4] Starting Observability & Self-Healing..."
docker compose --env-file "${SCRIPT_DIR}/.env" -f "${SHARED_DIR}/observability/docker-compose.obs.yml" up -d

if [[ "${RUN_CIS_OS_HARDENING:-false}" == "true" ]]; then
  echo "[CIS] Applying CIS Level 1 OS hardening..."
  sudo bash "${SHARED_DIR}/cis-hardening/cis-os.sh"
fi

echo "[CIS] Running compliance check..."
bash "${SHARED_DIR}/cis-hardening/cis-check.sh" || true

echo "[OK] Blueprint A production stack is live."
