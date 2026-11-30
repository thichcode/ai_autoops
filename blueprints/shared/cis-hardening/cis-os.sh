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
    log "(dry-run) Would write $file (network + kernel ASLR/ptrace/coredump) and run sysctl --system"
    return 0
  fi
  cat > "$file" << 'EOF'
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
fs.suid_dumpable = 0
EOF
  sysctl --system >/dev/null
  log "Applied kernel & network sysctl hardening."
}

apply_core_and_fs() {
  local limits_file="/etc/security/limits.d/99-cis-core.conf"
  local modprobe_file="/etc/modprobe.d/99-cis-fs.conf"
  if $DRY_RUN; then
    log "(dry-run) Would disable core dumps ($limits_file) and unused filesystems ($modprobe_file)"
    return 0
  fi
  mkdir -p /etc/security/limits.d /etc/modprobe.d
  printf "* hard core 0\n" > "$limits_file"
  cat > "$modprobe_file" << 'EOF'
install cramfs /bin/true
install freevxfs /bin/true
install hfs /bin/true
install hfsplus /bin/true
install jffs2 /bin/true
install udf /bin/true
EOF
  log "Disabled core dumps and unused kernel filesystems."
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
AllowTcpForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 60
LogLevel VERBOSE
EOF
  sshd -t
  systemctl reload ssh || systemctl reload sshd
  log "Applied & verified SSH hardening."
}

apply_firewall() {
  if $DRY_RUN; then
    log "(dry-run) Would configure UFW default deny incoming and allow 22, 80, 443/tcp"
    return 0
  fi
  if command -v ufw >/dev/null 2>&1; then
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw allow 22/tcp >/dev/null
    ufw allow 80/tcp >/dev/null
    ufw allow 443/tcp >/dev/null
    ufw --force enable >/dev/null
    log "Configured UFW firewall (allow 22, 80, 443)."
  fi
}

apply_packages_and_auditd() {
  if $DRY_RUN; then
    log "(dry-run) Would install fail2ban, unattended-upgrades, auditd and configure audit rules"
    return 0
  fi
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban unattended-upgrades auditd >/dev/null
  systemctl enable --now fail2ban auditd
  mkdir -p /etc/audit/rules.d
  cat > /etc/audit/rules.d/99-cis-identity.rules << 'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
EOF
  augenrules --load >/dev/null 2>&1 || systemctl restart auditd
  log "Enabled fail2ban, unattended-upgrades & auditd CIS rules."
}

apply_sysctl
apply_core_and_fs
apply_ssh
apply_firewall
apply_packages_and_auditd
log "CIS Level 1 OS hardening complete."
