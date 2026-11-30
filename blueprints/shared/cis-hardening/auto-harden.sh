#!/usr/bin/env bash
set -euo pipefail

# Auto-detect OS, Docker, and Kubernetes on host, apply CIS Level 1 hardening, and verify.
# Usage:
#   sudo bash auto-harden.sh --dry-run
#   sudo bash auto-harden.sh --apply [--token <ONE_TIME_AUDIT_TOKEN>] [--api-url https://149-118-131-163.sslip.io]

MODE="dry-run"
AUDIT_TOKEN=""
API_URL="${VIBE_API_URL:-https://149-118-131-163.sslip.io}"
SCRIPT_SRC="${BASH_SOURCE[0]:-}"
SCRIPT_DIR="$(if [[ -n "$SCRIPT_SRC" ]]; then cd "$(dirname "$SCRIPT_SRC")" && pwd; fi)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --apply) MODE="apply"; shift ;;
    --token) AUDIT_TOKEN="$2"; shift 2 ;;
    --api-url) API_URL="${2%/}"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

log() { echo "[AUTO-HARDEN] $*"; }

MANIFEST_JSON=""
if [[ -z "$SCRIPT_DIR" ]]; then
  MANIFEST_JSON="$(curl -fsSL "${API_URL}/api/v1/cis/manifest.json" 2>/dev/null || true)"
fi

fetch_or_local() {
  local fname="$1"
  if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/${fname}" ]]; then
    cat "${SCRIPT_DIR}/${fname}"
    return 0
  fi
  local tmp_dl
  tmp_dl="$(mktemp)"
  curl -fsSL "${API_URL}/scripts/cis/${fname}" > "$tmp_dl"
  if [[ -n "$MANIFEST_JSON" ]] && command -v sha256sum >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    local expected actual
    expected="$(python3 -c 'import sys,json; m=json.loads(sys.argv[1]); print((m.get("files") or {}).get(sys.argv[2], {}).get("sha256",""))' "$MANIFEST_JSON" "$fname" 2>/dev/null || true)"
    if [[ -n "$expected" ]]; then
      actual="$(sha256sum "$tmp_dl" | awk '{print $1}')"
      if [[ "$actual" != "$expected" ]]; then
        rm -f "$tmp_dl"
        echo "[ERR] SHA-256 mismatch for $fname (expected $expected, got $actual)" >&2
        exit 1
      fi
    fi
  fi
  cat "$tmp_dl"
  rm -f "$tmp_dl"
}

run_cis_script() {
  local fname="$1"
  local flag="$2"
  local tmp
  tmp="$(mktemp)"
  fetch_or_local "$fname" > "$tmp"
  chmod +x "$tmp"
  bash "$tmp" "$flag"
  rm -f "$tmp"
}

FLAG="--dry-run"
if [[ "$MODE" == "apply" ]]; then
  FLAG=""
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "[ERR] --apply requires root (run with sudo)." >&2
    exit 1
  fi
fi

log "Mode: $MODE | Detecting environment..."

# 1. Linux OS (Ubuntu/Debian)
if [[ -f /etc/os-release ]] && grep -qiE 'ubuntu|debian' /etc/os-release; then
  log "Detected Debian/Ubuntu OS -> running cis-os.sh ${FLAG}"
  run_cis_script "cis-os.sh" "${FLAG:-}"
else
  log "Non-Debian/Ubuntu OS detected -> skipping cis-os.sh"
fi

# 2. Docker Daemon
if command -v docker >/dev/null 2>&1 && systemctl is-active docker >/dev/null 2>&1; then
  log "Detected active Docker daemon -> running cis-docker.sh ${FLAG}"
  run_cis_script "cis-docker.sh" "${FLAG:-}"
else
  log "Docker daemon not active -> skipping cis-docker.sh"
fi

# 3. Kubernetes / RKE2
if command -v kubectl >/dev/null 2>&1 && kubectl cluster-info >/dev/null 2>&1; then
  if [[ "$MODE" == "dry-run" ]]; then
    log "Detected reachable Kubernetes cluster -> (dry-run) would apply cis-k8s-policy.yaml"
  else
    log "Detected reachable Kubernetes cluster -> applying cis-k8s-policy.yaml"
    tmp_k8s="$(mktemp)"
    fetch_or_local "cis-k8s-policy.yaml" > "$tmp_k8s"
    kubectl apply -f "$tmp_k8s"
    rm -f "$tmp_k8s"
  fi
else
  log "No reachable Kubernetes cluster -> skipping cis-k8s-policy.yaml"
fi

# 4. Post-hardening verification
log "Running local CIS verification (cis-check.sh)..."
run_cis_script "cis-check.sh" "" || true

if [[ -n "$AUDIT_TOKEN" ]]; then
  log "Submitting post-hardening verification evidence to $API_URL..."
  curl -fsSL "${API_URL}/scripts/infra-audit.sh" | bash -s -- --token "$AUDIT_TOKEN" --api-url "$API_URL"
fi

log "Auto-detect & hardening flow finished ($MODE)."
