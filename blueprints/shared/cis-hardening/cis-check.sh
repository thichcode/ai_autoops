#!/usr/bin/env bash
set -euo pipefail

# Read-only CIS Level 1 Compliance Audit (OS + Docker + PostgreSQL)
PASS=0
FAIL=0

check() {
  local label="$1"
  local ok="$2"
  if [[ "$ok" == "true" ]]; then
    echo "[PASS] $label"
    PASS=$((PASS + 1))
  else
    echo "[FAIL] $label"
    FAIL=$((FAIL + 1))
  fi
}

# 1. OS & Kernel checks
aslr=$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null || echo 0)
check "CIS OS: ASLR enabled (randomize_va_space=2)" "$([[ "$aslr" == "2" ]] && echo true || echo false)"

syncookies=$(cat /proc/sys/net/ipv4/tcp_syncookies 2>/dev/null || echo 0)
check "CIS OS: TCP SYN cookies enabled" "$([[ "$syncookies" == "1" ]] && echo true || echo false)"

suid_dump=$(cat /proc/sys/fs/suid_dumpable 2>/dev/null || echo 1)
check "CIS OS: Core dumps disabled (fs.suid_dumpable=0)" "$([[ "$suid_dump" == "0" ]] && echo true || echo false)"

dmesg_rest=$(cat /proc/sys/kernel/dmesg_restrict 2>/dev/null || echo 0)
check "CIS OS: dmesg restricted (kernel.dmesg_restrict=1)" "$([[ "$dmesg_rest" == "1" ]] && echo true || echo false)"

check "CIS OS: auditd active" "$(systemctl is-active auditd >/dev/null 2>&1 && echo true || echo false)"

sshd_effective=$(sshd -T 2>/dev/null || true)
if [[ -n "$sshd_effective" ]]; then
  check "CIS SSH: PermitRootLogin disabled" "$(echo "$sshd_effective" | grep -qi '^permitrootlogin no' && echo true || echo false)"
  check "CIS SSH: PasswordAuthentication disabled" "$(echo "$sshd_effective" | grep -qi '^passwordauthentication no' && echo true || echo false)"
else
  echo "[WARN] CIS SSH: sshd -T unreadable (run with sudo for SSH checks)"
fi
check "CIS OS: fail2ban active" "$(systemctl is-active fail2ban >/dev/null 2>&1 && echo true || echo false)"

# 2. Docker & DB checks (if running)
if command -v docker >/dev/null 2>&1; then
  if docker_ports=$(docker ps --format '{{.Ports}}' 2>/dev/null); then
    pg_exposed=$(echo "$docker_ports" | grep -E '0\.0\.0\.0:5432|:::5432' || true)
    check "CIS DB: PostgreSQL port 5432 not exposed publicly" "$([[ -z "$pg_exposed" ]] && echo true || echo false)"
  else
    echo "[WARN] CIS DB: docker ps permission denied (run with sudo for Docker checks)"
  fi
fi

echo "=== CIS Level 1 Summary: ${PASS} passed, ${FAIL} failed ==="
