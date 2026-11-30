#!/usr/bin/env bash
set -euo pipefail

# CIS Docker Benchmark Level 1 Daemon Hardening
# Usage: sudo ./cis-docker.sh [--dry-run]
DRY_RUN=false
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=true
fi

DAEMON_JSON="/etc/docker/daemon.json"
log() { echo "[CIS-DOCKER] $*"; }

if $DRY_RUN; then
  log "(dry-run) Would back up $DAEMON_JSON and enforce icc=false, no-new-privileges=true, userland-proxy=false, live-restore=true, log rotation"
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[ERR] Please run as root (sudo ./cis-docker.sh)" >&2
  exit 1
fi

mkdir -p /etc/docker
if [[ -f "$DAEMON_JSON" ]]; then
  cp "$DAEMON_JSON" "${DAEMON_JSON}.bak.$(date +%s)"
fi

python3 - "$DAEMON_JSON" << 'PYEOF'
import json, sys
path = sys.argv[1]
try:
    with open(path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
except Exception:
    cfg = {}

cfg.update({
    "icc": False,
    "no-new-privileges": True,
    "userland-proxy": False,
    "live-restore": True,
    "log-driver": "json-file",
    "log-opts": {"max-size": "50m", "max-file": "5"},
})

with open(path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PYEOF

systemctl reload docker || systemctl restart docker
log "CIS Level 1 Docker daemon hardening applied ($DAEMON_JSON)."
