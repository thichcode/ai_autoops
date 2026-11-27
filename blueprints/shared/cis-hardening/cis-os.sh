#!/usr/bin/env bash
set -euo pipefail

# CIS Benchmark Level 1 Hardening for Ubuntu 22.04 / 24.04
# Usage: sudo ./cis-os.sh [--dry-run]
DRY_RUN=false
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=true
fi

log() { echo "[CIS-OS] $*"; }

apply_sysctl() {
  local file="/etc/sysctl.d/99-cis-network.conf"
  if $DRY_RUN; then
    log "(dry-run) Would write $file and run sysctl --system"
    return 0
  fi
  cat > "$file" << 'EOF'
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
kernel.randomize_va_space = 2
EOF
  sysctl --system >/dev/null
  log "Applied kernel & network sysctl hardening."
}

apply_ssh() {
  local file="/etc/ssh/sshd_config.d/99-cis-hardening.conf"
  if $DRY_RUN; then
    log "(dry-run) Would write $file and validate with sshd -t"
    return 0
  fi
  mkdir -p /etc/ssh/sshd_config.d
  cat > "$file" << 'EOF'
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
AllowAgentForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
  sshd -t
  systemctl reload ssh || systemctl reload sshd
  log "Applied & verified SSH hardening."
}

apply_packages() {
  if $DRY_RUN; then
    log "(dry-run) Would ensure fail2ban and unattended-upgrades are installed"
    return 0
  fi
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban unattended-upgrades >/dev/null
  systemctl enable --now fail2ban
  log "Enabled fail2ban & unattended-upgrades."
}

apply_sysctl
apply_ssh
apply_packages
log "CIS Level 1 OS hardening complete."
