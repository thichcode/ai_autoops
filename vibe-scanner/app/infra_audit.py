from __future__ import annotations

import json
from pathlib import Path
from pydantic import BaseModel, Field
from app.models import AuditSummary, Finding, Severity, ToolStatus

_CATALOG_CACHE: dict[str, tuple[float, dict]] = {}


def load_cis_catalog(data_dir: Path | None = None) -> dict:
    """Load cis-rules.json with mtime-based hot-reload (no container restart needed)."""
    candidates: list[Path] = []
    if data_dir is not None:
        candidates.append(data_dir / "hardening-kit" / "blueprints" / "shared" / "cis-hardening" / "cis-rules.json")
    candidates.append(Path(__file__).resolve().parent.parent.parent / "blueprints" / "shared" / "cis-hardening" / "cis-rules.json")

    for path in candidates:
        if path.is_file():
            mtime = path.stat().st_mtime
            cached = _CATALOG_CACHE.get(str(path))
            if cached and cached[0] == mtime:
                return cached[1]
            data = json.loads(path.read_text(encoding="utf-8"))
            _CATALOG_CACHE[str(path)] = (mtime, data)
            return data
    return {"catalog_version": "builtin", "rules": {}}


class InfraEvidence(BaseModel):
    """Raw read-only evidence collected from a target Linux/Windows host or K8s cluster."""

    os_type: str = "linux"  # "linux" | "windows"
    hostname: str = "unknown-host"
    os_release: str = ""
    # Linux CIS fields
    linux_is_root: bool | None = None
    aslr: str = ""
    tcp_syncookies: str = ""
    sshd_readable: bool | None = None
    sshd_config: str = ""
    fail2ban_active: str = ""
    ufw_status: str = ""
    # Windows CIS fields
    win_is_admin: bool | None = None
    win_firewall_profiles: dict[str, bool] = Field(default_factory=dict)
    win_defender_enabled: bool | None = None
    win_smbv1_enabled: bool | None = None
    win_rdp_enabled: bool | None = None
    win_rdp_nla: bool | None = None
    # Docker fields
    docker_present: bool | None = None
    docker_accessible: bool | None = None
    docker_ps: list[str] = Field(default_factory=list)
    docker_privileged: list[str] = Field(default_factory=list)
    # Kubernetes fields
    k8s_present: bool = False
    k8s_error: str = ""
    k8s_netpol_count: int = 0
    k8s_root_containers: list[str] = Field(default_factory=list)
    k8s_unlimited_containers: list[str] = Field(default_factory=list)
    k8s_cluster_admin_bindings: list[str] = Field(default_factory=list)
    k8s_insecure_ingresses: list[str] = Field(default_factory=list)
    # Live Database fields
    db_postgres_detected: bool = False
    db_postgres_ssl: bool | None = None
    db_postgres_trust_auth: bool | None = None
    db_redis_detected: bool = False
    db_redis_requirepass: bool | None = None


class InfraAuditIntake(BaseModel):
    """Payload submitted by infra-audit.sh or infra-audit.ps1 using a one-time token."""

    token: str
    evidence: InfraEvidence


def _rule_cfg(
    rules: dict,
    rule_id: str,
    default_title: str,
    default_sev: Severity,
    default_rem: str,
) -> tuple[bool, str, Severity, str]:
    entry = rules.get(rule_id) or {}
    enabled = bool(entry.get("enabled", True))
    title = str(entry.get("title") or default_title)
    raw_sev = str(entry.get("severity") or default_sev.value).lower()
    try:
        sev = Severity(raw_sev)
    except ValueError:
        sev = default_sev
    rem = str(entry.get("remediation") or default_rem)
    return enabled, title, sev, rem


def _eval_linux_os(ev: InfraEvidence, rules: dict | None = None) -> tuple[list[Finding], list[str]]:
    rules = rules or {}
    out: list[Finding] = []
    missing: list[str] = []
    if not ev.aslr.strip():
        missing.append("ASLR")
    elif ev.aslr.strip() != "2":
        en, title, sev, rem = _rule_cfg(
            rules,
            "LINUX-ASLR-001",
            "CIS OS: Kernel ASLR is not fully enabled (randomize_va_space != 2)",
            Severity.HIGH,
            "Set kernel.randomize_va_space = 2 in /etc/sysctl.d/99-cis-network.conf and run sysctl --system.",
        )
        if en:
            out.append(Finding(layer="infra", severity=sev, title=title, file_path="/proc/sys/kernel/randomize_va_space", evidence=f"randomize_va_space={ev.aslr.strip()}", remediation=rem))
    if not ev.tcp_syncookies.strip():
        missing.append("SYN-cookies")
    elif ev.tcp_syncookies.strip() != "1":
        en, title, sev, rem = _rule_cfg(
            rules,
            "LINUX-SYN-001",
            "CIS OS: TCP SYN cookies disabled",
            Severity.MEDIUM,
            "Set net.ipv4.tcp_syncookies = 1 in /etc/sysctl.d/99-cis-network.conf.",
        )
        if en:
            out.append(Finding(layer="infra", severity=sev, title=title, file_path="/proc/sys/net/ipv4/tcp_syncookies", evidence=f"tcp_syncookies={ev.tcp_syncookies.strip()}", remediation=rem))
    if ev.sshd_readable is False:
        missing.append("sshd -T")
    else:
        sshd_low = ev.sshd_config.lower()
        if "permitrootlogin no" not in sshd_low:
            en, title, sev, rem = _rule_cfg(
                rules,
                "LINUX-SSH-001",
                "CIS SSH: Root login is not disabled (PermitRootLogin != no)",
                Severity.CRITICAL,
                "Set PermitRootLogin no in /etc/ssh/sshd_config.d/99-cis-hardening.conf and reload sshd.",
            )
            if en:
                out.append(Finding(layer="infra", severity=sev, title=title, file_path="/etc/ssh/sshd_config", evidence="PermitRootLogin != no", remediation=rem))
        if "passwordauthentication no" not in sshd_low:
            en, title, sev, rem = _rule_cfg(
                rules,
                "LINUX-SSH-002",
                "CIS SSH: Password authentication is enabled",
                Severity.HIGH,
                "Set PasswordAuthentication no and enforce SSH key-only authentication.",
            )
            if en:
                out.append(Finding(layer="infra", severity=sev, title=title, file_path="/etc/ssh/sshd_config", evidence="PasswordAuthentication != no", remediation=rem))
    if ev.fail2ban_active.strip().lower() != "active":
        en, title, sev, rem = _rule_cfg(
            rules,
            "LINUX-F2B-001",
            "CIS OS: fail2ban intrusion prevention service is not active",
            Severity.MEDIUM,
            "Install and enable fail2ban (apt install -y fail2ban && systemctl enable --now fail2ban).",
        )
        if en:
            out.append(Finding(layer="infra", severity=sev, title=title, file_path="systemd:fail2ban", evidence=f"status={ev.fail2ban_active.strip() or 'inactive'}", remediation=rem))
    if missing:
        out.append(
            Finding(
                layer="infra",
                severity=Severity.MEDIUM,
                title=f"CIS Linux: Incomplete host telemetry ({', '.join(missing)})",
                file_path="bash",
                evidence=f"linux_is_root={ev.linux_is_root}; unreadable={','.join(missing)}",
                remediation="Re-run the audit command with sudo / root privileges.",
            )
        )
    return out, missing


def _eval_windows_os(ev: InfraEvidence, rules: dict | None = None) -> tuple[list[Finding], list[str]]:
    rules = rules or {}
    out: list[Finding] = []
    missing: list[str] = []

    if not ev.win_firewall_profiles:
        missing.append("Firewall")
    else:
        disabled_fw = [k for k, enabled in ev.win_firewall_profiles.items() if not enabled]
        if disabled_fw:
            en, title, sev, rem = _rule_cfg(
                rules,
                "WIN-FW-001",
                f"CIS Windows: Windows Firewall disabled on profile(s): {', '.join(disabled_fw)}",
                Severity.HIGH,
                "Enable all firewall profiles: Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True.",
            )
            if en:
                out.append(Finding(layer="infra", severity=sev, title=f"{title} ({', '.join(disabled_fw)})" if "profile" not in title.lower() else title, file_path="NetFirewallProfile", evidence=", ".join(f"{k}=False" for k in disabled_fw), remediation=rem))
    if ev.win_defender_enabled is None:
        missing.append("Defender")
    elif ev.win_defender_enabled is False:
        en, title, sev, rem = _rule_cfg(
            rules,
            "WIN-EDR-001",
            "CIS Windows: Microsoft Defender Real-Time Protection is disabled",
            Severity.CRITICAL,
            "Enable real-time protection: Set-MpPreference -DisableRealtimeMonitoring $false.",
        )
        if en:
            out.append(Finding(layer="infra", severity=sev, title=title, file_path="MpComputerStatus", evidence="RealTimeProtectionEnabled=False", remediation=rem))
    if ev.win_smbv1_enabled is None:
        missing.append("SMBv1")
    elif ev.win_smbv1_enabled is True:
        en, title, sev, rem = _rule_cfg(
            rules,
            "WIN-SMB-001",
            "CIS Windows: Legacy SMBv1 protocol is enabled",
            Severity.CRITICAL,
            "Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force.",
        )
        if en:
            out.append(Finding(layer="infra", severity=sev, title=title, file_path="SmbServerConfiguration", evidence="EnableSMB1Protocol=True", remediation=rem))
    if ev.win_rdp_enabled is None:
        missing.append("RDP")
    elif ev.win_rdp_enabled is True and ev.win_rdp_nla is False:
        en, title, sev, rem = _rule_cfg(
            rules,
            "WIN-RDP-001",
            "CIS Windows: RDP is enabled without Network Level Authentication (NLA)",
            Severity.HIGH,
            "Enable NLA on RDP or restrict RDP behind VPN / Bastion.",
        )
        if en:
            out.append(Finding(layer="infra", severity=sev, title=title, file_path="HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", evidence="fDenyTSConnections=0, UserAuthentication=0", remediation=rem))
    if missing:
        out.append(
            Finding(
                layer="infra",
                severity=Severity.MEDIUM,
                title=f"CIS Windows: Incomplete host telemetry ({', '.join(missing)})",
                file_path="PowerShell",
                evidence=f"win_is_admin={ev.win_is_admin}; unreadable={','.join(missing)}",
                remediation="Re-run the audit command in an elevated PowerShell (Run as Administrator).",
            )
        )
    return out, missing


def evaluate_infra_evidence(
    ev: InfraEvidence,
    data_dir: Path | None = None,
) -> tuple[list[Finding], list[ToolStatus], AuditSummary]:
    """Evaluate raw OS, Docker, and K8s evidence server-side against CIS/production rules."""
    catalog = load_cis_catalog(data_dir)
    catalog_ver = str(catalog.get("catalog_version", "builtin"))
    rules = catalog.get("rules") or {}
    is_windows = ev.os_type.strip().lower() == "windows"
    if is_windows:
        os_findings, os_missing = _eval_windows_os(ev, rules)
    else:
        os_findings, os_missing = _eval_linux_os(ev, rules)

    docker_findings: list[Finding] = []
    docker_inaccessible = ev.docker_present is True and ev.docker_accessible is False
    if docker_inaccessible:
        docker_findings.append(
            Finding(
                layer="infra",
                severity=Severity.MEDIUM,
                title="CIS Docker: Docker daemon is not accessible (permission denied or daemon stopped)",
                file_path="docker.sock",
                evidence="docker_present=True, docker_accessible=False",
                remediation="Run the audit with sudo/Admin or ensure the Docker daemon is running.",
            )
        )
    for line in ev.docker_ps:
        if any(port in line for port in ("0.0.0.0:5432", ":::5432", "0.0.0.0:6379", ":::6379", "0.0.0.0:2375", ":::2375")):
            docker_findings.append(
                Finding(
                    layer="infra",
                    severity=Severity.CRITICAL,
                    title="CIS Docker/DB: Sensitive database or Docker port exposed on 0.0.0.0",
                    file_path="docker-ps",
                    evidence=line[:160],
                    remediation="Bind internal services (5432, 6379) to internal Docker networks only; never expose 2375.",
                )
            )
    for cname in ev.docker_privileged:
        docker_findings.append(
            Finding(
                layer="infra",
                severity=Severity.HIGH,
                title=f"CIS Docker: Privileged container detected ({cname})",
                file_path=f"container:{cname}",
                evidence="HostConfig.Privileged=true",
                remediation="Remove privileged: true and use cap_drop: ALL with no-new-privileges:true.",
            )
        )

    k8s_findings: list[Finding] = []
    if ev.k8s_present:
        if ev.k8s_error:
            k8s_findings.append(
                Finding(
                    layer="infra",
                    severity=Severity.MEDIUM,
                    title="K8s Audit: Incomplete cluster telemetry (RBAC permission or API error)",
                    file_path="k8s:API",
                    evidence=ev.k8s_error[:160],
                    remediation="Run with a kubeconfig that has cluster-wide read-only (view) permissions.",
                )
            )
        if ev.k8s_netpol_count == 0 and not ev.k8s_error:
            k8s_findings.append(
                Finding(
                    layer="infra",
                    severity=Severity.HIGH,
                    title="K8s Security: No NetworkPolicy resources found in cluster",
                    file_path="k8s:NetworkPolicy",
                    evidence="netpol_count=0",
                    remediation="Define default-deny ingress/egress NetworkPolicies in production namespaces.",
                )
            )
        if ev.k8s_root_containers:
            k8s_findings.append(
                Finding(
                    layer="infra",
                    severity=Severity.HIGH,
                    title=f"K8s Security: {len(ev.k8s_root_containers)} container(s) missing runAsNonRoot=true",
                    file_path="k8s:PodSecurityContext",
                    evidence=", ".join(ev.k8s_root_containers[:10]),
                    remediation="Set securityContext.runAsNonRoot: true and allowPrivilegeEscalation: false.",
                )
            )
        if ev.k8s_unlimited_containers:
            k8s_findings.append(
                Finding(
                    layer="infra",
                    severity=Severity.MEDIUM,
                    title=f"K8s Reliability: {len(ev.k8s_unlimited_containers)} container(s) missing CPU/memory limits",
                    file_path="k8s:Resources",
                    evidence=", ".join(ev.k8s_unlimited_containers[:10]),
                    remediation="Define resources.requests and resources.limits on every production container.",
                )
            )
        if ev.k8s_cluster_admin_bindings:
            k8s_findings.append(
                Finding(
                    layer="infra",
                    severity=Severity.HIGH,
                    title=f"K8s RBAC: {len(ev.k8s_cluster_admin_bindings)} non-system cluster-admin binding(s) found",
                    file_path="k8s:ClusterRoleBinding",
                    evidence=", ".join(ev.k8s_cluster_admin_bindings[:10]),
                    remediation="Replace cluster-admin bindings with namespace-scoped least-privilege Roles.",
                )
            )
        if ev.k8s_insecure_ingresses:
            k8s_findings.append(
                Finding(
                    layer="infra",
                    severity=Severity.HIGH,
                    title=f"K8s Ingress: {len(ev.k8s_insecure_ingresses)} Ingress(es) missing TLS configuration",
                    file_path="k8s:Ingress",
                    evidence=", ".join(ev.k8s_insecure_ingresses[:10]),
                    remediation="Configure spec.tls with cert-manager or valid TLS secrets on every public Ingress.",
                )
            )

    db_findings: list[Finding] = []
    db_present = ev.db_postgres_detected or ev.db_redis_detected
    if ev.db_postgres_detected:
        if ev.db_postgres_ssl is False:
            db_findings.append(
                Finding(
                    layer="infra",
                    severity=Severity.HIGH,
                    title="CIS Database: PostgreSQL SSL/TLS encryption is disabled",
                    file_path="postgresql.conf",
                    evidence="ssl=off",
                    remediation="Enable ssl = on in postgresql.conf with valid server certificates.",
                )
            )
        if ev.db_postgres_trust_auth is True:
            db_findings.append(
                Finding(
                    layer="infra",
                    severity=Severity.CRITICAL,
                    title="CIS Database: PostgreSQL pg_hba.conf allows unauthenticated 'trust' access",
                    file_path="pg_hba.conf",
                    evidence="auth_method=trust",
                    remediation="Replace 'trust' with 'scram-sha-256' in pg_hba.conf and reload PostgreSQL.",
                )
            )
    if ev.db_redis_detected and ev.db_redis_requirepass is False:
        db_findings.append(
            Finding(
                layer="infra",
                severity=Severity.CRITICAL,
                title="CIS Database: Redis instance has no requirepass authentication configured",
                file_path="redis.conf",
                evidence="requirepass=empty",
                remediation="Configure requirepass / ACL users in Redis and bind only to localhost/internal network.",
            )
        )

    findings = [*os_findings, *docker_findings, *k8s_findings, *db_findings]
    os_has_fail = any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in os_findings)
    os_status = "fail" if os_has_fail else ("error" if os_missing else "pass")
    os_detail = (
        f"Incomplete checks ({', '.join(os_missing)}) — run {'PowerShell as Administrator' if is_windows else 'with sudo'}"
        if os_missing
        else (
            "Server-verified from Firewall, Defender, SMBv1 & RDP/NLA state"
            if is_windows
            else "Server-verified from raw sysctl, sshd -T & systemd output"
        )
    )
    docker_has_fail = any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in docker_findings)
    docker_status = (
        "skipped"
        if ev.docker_present is False
        else ("fail" if docker_has_fail else ("error" if docker_inaccessible else "pass"))
    )
    docker_detail = (
        "Docker CLI not installed on host"
        if ev.docker_present is False
        else (
            "Docker daemon not accessible — run as Admin/sudo or start Docker"
            if docker_inaccessible
            else "Checked exposed DB/Docker ports & privileged containers"
        )
    )
    k8s_has_fail = any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in k8s_findings)
    k8s_status = (
        "skipped"
        if not ev.k8s_present
        else ("fail" if k8s_has_fail else ("error" if ev.k8s_error else "pass"))
    )
    k8s_detail = (
        "kubectl not configured on host"
        if not ev.k8s_present
        else (ev.k8s_error[:120] if ev.k8s_error else "Checked NetworkPolicy, runAsNonRoot, limits, RBAC & Ingress TLS")
    )
    tool_statuses = [
        ToolStatus(
            name="CIS Windows Host Hardening" if is_windows else "CIS OS & SSH Hardening",
            status=os_status,
            findings_count=len(os_findings),
            detail=os_detail,
        ),
        ToolStatus(
            name="Docker Runtime Hardening",
            status=docker_status,
            findings_count=len(docker_findings),
            detail=docker_detail,
        ),
        ToolStatus(
            name="Kubernetes Cluster Policy",
            status=k8s_status,
            findings_count=len(k8s_findings),
            detail=k8s_detail,
        ),
        ToolStatus(
            name="Database Security Hardening",
            status=(
                "skipped"
                if not db_present
                else ("fail" if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in db_findings) else "pass")
            ),
            findings_count=len(db_findings),
            detail=(
                "No local PostgreSQL/Redis detected"
                if not db_present
                else "Checked PostgreSQL SSL/pg_hba & Redis requirepass"
            ),
        ),
    ]

    crit = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in findings if f.severity == Severity.HIGH)
    med = sum(1 for f in findings if f.severity == Severity.MEDIUM)
    summary = AuditSummary(
        critical_count=crit,
        high_count=high,
        medium_count=med,
        executive_summary=(
            f"Server-side CIS & infrastructure evaluation for {ev.hostname} ({ev.os_type}, catalog {catalog_ver}) completed: "
            f"{crit} critical, {high} high, and {med} medium issue(s) identified from raw host evidence."
        ),
        business_risks=[f.title for f in findings[:5]] or ["No critical or high infrastructure misconfigurations detected."],
        recommended_next_steps=[f.remediation for f in findings[:5]] or ["Maintain periodic CIS compliance checks."],
    )
    return findings, tool_statuses, summary


def build_infra_audit_script(api_base_url: str) -> str:
    """Render the read-only Linux bash collector script that posts raw evidence to Vibe-Scanner."""
    return f"""#!/usr/bin/env bash
set -euo pipefail

TOKEN=""
API_URL="{api_base_url.rstrip('/')}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --token) TOKEN="$2"; shift 2 ;;
    --api-url) API_URL="${{2%/}}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$TOKEN" ]]; then
  echo "[ERR] Missing --token <ONE_TIME_TOKEN>" >&2
  exit 1
fi

LINUX_IS_ROOT="false"
if [[ "$(id -u)" -eq 0 ]]; then LINUX_IS_ROOT="true"; else echo "[Vibe-Audit] WARN: Not running as root; sshd -T or docker checks may be incomplete." >&2; fi

HOSTNAME_VAL="$(hostname -f 2>/dev/null || hostname)"
OS_REL="$(grep -E '^(ID|VERSION_ID)=' /etc/os-release 2>/dev/null | tr '\\n' ' ' || true)"
ASLR_VAL="$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null || echo '')"
SYN_VAL="$(cat /proc/sys/net/ipv4/tcp_syncookies 2>/dev/null || echo '')"
SSHD_READABLE="false"
SSHD_VAL=""
if SSHD_RAW="$(sshd -T 2>/dev/null)"; then
  SSHD_READABLE="true"
  SSHD_VAL="$(echo "$SSHD_RAW" | grep -iE '^(permitrootlogin|passwordauthentication|maxauthtries|x11forwarding) ' || true)"
fi
F2B_VAL="$(systemctl is-active fail2ban 2>/dev/null || echo 'inactive')"
UFW_VAL="$(ufw status 2>/dev/null | head -n 10 || true)"

DOCKER_PRESENT="false"
DOCKER_ACCESSIBLE="false"
DOCKER_PS_JSON="[]"
DOCKER_PRIV_JSON="[]"
if command -v docker >/dev/null 2>&1; then
  DOCKER_PRESENT="true"
  if DOCKER_OUT="$(docker ps --format '{{{{.Names}}}}|{{{{.Image}}}}|{{{{.Ports}}}}' 2>/dev/null)"; then
    DOCKER_ACCESSIBLE="true"
    DOCKER_PS_JSON="$(echo "$DOCKER_OUT" | python3 -c 'import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))' 2>/dev/null || echo '[]')"
    DOCKER_PRIV_JSON="$(for c in $(docker ps -q 2>/dev/null); do docker inspect --format '{{{{.Name}}}} {{{{.HostConfig.Privileged}}}}' "$c" 2>/dev/null; done | awk '$2=="true"{{gsub(/^\\//,"",$1); print $1}}' | python3 -c 'import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))' 2>/dev/null || echo '[]')"
  fi
fi

K8S_PRESENT="false"
K8S_ERROR=""
K8S_NETPOL=0
K8S_ROOT="[]"
K8S_UNLIM="[]"
K8S_ADMIN="[]"
K8S_ING="[]"
if command -v kubectl >/dev/null 2>&1 && kubectl cluster-info >/dev/null 2>&1; then
  K8S_PRESENT="true"
  K8S_NETPOL="$(kubectl get networkpolicy -A --no-headers 2>/dev/null | wc -l | tr -d ' ')"
  if K8S_RAW="$(kubectl get pods,clusterrolebindings,ingress -A -o json 2>&1)"; then
    K8S_JSON_OUT="$(echo "$K8S_RAW" | python3 -c '
import sys, json
data = json.load(sys.stdin)
roots, unlim, admins, ings = [], [], [], []
for item in data.get("items", []):
    kind = item.get("kind", "")
    meta = item.get("metadata") or {{}}
    ns = meta.get("namespace", "")
    name = meta.get("name", "")
    if kind == "Pod":
        if ns in ("kube-system", "kube-public", "kube-node-lease"):
            continue
        psc = item["spec"].get("securityContext") or {{}}
        for c in item["spec"].get("containers", []):
            csc = c.get("securityContext") or {{}}
            if not (csc.get("runAsNonRoot") or psc.get("runAsNonRoot")):
                roots.append(f"{{ns}}/{{name}}:{{c.get(\\"name\\")}}")
            lim = (c.get("resources") or {{}}).get("limits") or {{}}
            if not lim.get("cpu") or not lim.get("memory"):
                unlim.append(f"{{ns}}/{{name}}:{{c.get(\\"name\\")}}")
    elif kind == "ClusterRoleBinding":
        if name.startswith("system:") or name == "cluster-admin":
            continue
        if (item.get("roleRef") or {{}}).get("name") == "cluster-admin":
            admins.append(name)
    elif kind == "Ingress":
        if not (item.get("spec") or {{}}).get("tls"):
            ings.append(f"{{ns}}/{{name}}")
print(json.dumps({{"roots": roots[:30], "unlim": unlim[:30], "admins": admins[:20], "ings": ings[:20]}}))
' 2>/dev/null || echo '{{"roots":[],"unlim":[],"admins":[],"ings":[]}}')"
    K8S_ROOT="$(python3 -c 'import sys,json; print(json.dumps(json.loads(sys.argv[1])["roots"]))' "$K8S_JSON_OUT")"
    K8S_UNLIM="$(python3 -c 'import sys,json; print(json.dumps(json.loads(sys.argv[1])["unlim"]))' "$K8S_JSON_OUT")"
    K8S_ADMIN="$(python3 -c 'import sys,json; print(json.dumps(json.loads(sys.argv[1])["admins"]))' "$K8S_JSON_OUT")"
    K8S_ING="$(python3 -c 'import sys,json; print(json.dumps(json.loads(sys.argv[1])["ings"]))' "$K8S_JSON_OUT")"
  else
    K8S_ERROR="$(echo "$K8S_RAW" | head -n 2 | tr '\\n' ' ')"
  fi
fi

DB_PG_DETECTED="false"
DB_PG_SSL="null"
DB_PG_TRUST="null"
if systemctl is-active postgresql >/dev/null 2>&1 || pgrep -x postgres >/dev/null 2>&1; then
  DB_PG_DETECTED="true"
  PG_HBA="$(find /etc/postgresql -name pg_hba.conf 2>/dev/null | head -n 1 || true)"
  if [[ -n "$PG_HBA" && -r "$PG_HBA" ]]; then
    if grep -qE '^[^#].*\\strust(\\s|$)' "$PG_HBA"; then DB_PG_TRUST="true"; else DB_PG_TRUST="false"; fi
  fi
  PG_CONF="$(find /etc/postgresql -name postgresql.conf 2>/dev/null | head -n 1 || true)"
  if [[ -n "$PG_CONF" && -r "$PG_CONF" ]]; then
    if grep -qE '^\\s*ssl\\s*=\\s*on' "$PG_CONF"; then DB_PG_SSL="true"; else DB_PG_SSL="false"; fi
  fi
fi

DB_REDIS_DETECTED="false"
DB_REDIS_PASS="null"
if systemctl is-active redis-server >/dev/null 2>&1 || pgrep -x redis-server >/dev/null 2>&1; then
  DB_REDIS_DETECTED="true"
  if [[ -r /etc/redis/redis.conf ]]; then
    if grep -qE '^\\s*requirepass\\s+\\S+' /etc/redis/redis.conf; then DB_REDIS_PASS="true"; else DB_REDIS_PASS="false"; fi
  fi
fi

PAYLOAD="$(python3 - "$TOKEN" "$LINUX_IS_ROOT" "$HOSTNAME_VAL" "$OS_REL" "$ASLR_VAL" "$SYN_VAL" "$SSHD_READABLE" "$SSHD_VAL" "$F2B_VAL" "$UFW_VAL" "$DOCKER_PRESENT" "$DOCKER_ACCESSIBLE" "$DOCKER_PS_JSON" "$DOCKER_PRIV_JSON" "$K8S_PRESENT" "$K8S_ERROR" "$K8S_NETPOL" "$K8S_ROOT" "$K8S_UNLIM" "$K8S_ADMIN" "$K8S_ING" "$DB_PG_DETECTED" "$DB_PG_SSL" "$DB_PG_TRUST" "$DB_REDIS_DETECTED" "$DB_REDIS_PASS" << 'PYEOF'
import json, sys
def _opt_bool(v): return True if v == "true" else (False if v == "false" else None)
print(json.dumps({{
    "token": sys.argv[1],
    "evidence": {{
        "os_type": "linux",
        "linux_is_root": sys.argv[2] == "true",
        "hostname": sys.argv[3],
        "os_release": sys.argv[4],
        "aslr": sys.argv[5],
        "tcp_syncookies": sys.argv[6],
        "sshd_readable": sys.argv[7] == "true",
        "sshd_config": sys.argv[8],
        "fail2ban_active": sys.argv[9],
        "ufw_status": sys.argv[10],
        "docker_present": sys.argv[11] == "true",
        "docker_accessible": sys.argv[12] == "true",
        "docker_ps": json.loads(sys.argv[13]),
        "docker_privileged": json.loads(sys.argv[14]),
        "k8s_present": sys.argv[15] == "true",
        "k8s_error": sys.argv[16],
        "k8s_netpol_count": int(sys.argv[17] or 0),
        "k8s_root_containers": json.loads(sys.argv[18]),
        "k8s_unlimited_containers": json.loads(sys.argv[19]),
        "k8s_cluster_admin_bindings": json.loads(sys.argv[20]),
        "k8s_insecure_ingresses": json.loads(sys.argv[21]),
        "db_postgres_detected": sys.argv[22] == "true",
        "db_postgres_ssl": _opt_bool(sys.argv[23]),
        "db_postgres_trust_auth": _opt_bool(sys.argv[24]),
        "db_redis_detected": sys.argv[25] == "true",
        "db_redis_requirepass": _opt_bool(sys.argv[26]),
    }},
}}))
PYEOF
)"

echo "[Vibe-Audit] Submitting raw host evidence to $API_URL..."
RESP="$(curl -fsSL -X POST -H "Content-Type: application/json" -d "$PAYLOAD" "$API_URL/api/v1/infra-audits")"
echo "[Vibe-Audit] Done: $RESP"
"""


def build_windows_audit_script(api_base_url: str) -> str:
    """Render the read-only Windows PowerShell collector script for Windows hosts & Docker/K8s."""
    base = api_base_url.rstrip("/")
    return f"""$ErrorActionPreference = "Stop"
$Token = $env:VIBE_AUDIT_TOKEN
$ApiUrl = if ($env:VIBE_API_URL) {{ $env:VIBE_API_URL.TrimEnd("/") }} else {{ "{base}" }}

if ([string]::IsNullOrWhiteSpace($Token)) {{
  Write-Error "Missing `$env:VIBE_AUDIT_TOKEN. Set it before running: `$env:VIBE_AUDIT_TOKEN='<TOKEN>'; irm $ApiUrl/scripts/infra-audit.ps1 | iex"
  exit 1
}}

$Hostname = $env:COMPUTERNAME
$OsCaption = try {{ (Get-CimInstance Win32_OperatingSystem).Caption }} catch {{ "Windows" }}
$IsAdmin = try {{ ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }} catch {{ $false }}
if (-not $IsAdmin) {{
  Write-Warning "[Vibe-Audit] Not running as Administrator; some CIS checks (SMBv1) may report incomplete."
}}

$FwProfiles = @{{}}
try {{
  Get-NetFirewallProfile | ForEach-Object {{ $FwProfiles[$_.Name] = [bool]$_.Enabled }}
}} catch {{}}

$DefenderEnabled = $null
try {{ $DefenderEnabled = [bool](Get-MpComputerStatus).RealTimeProtectionEnabled }} catch {{}}

$Smbv1Enabled = $null
try {{ $Smbv1Enabled = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol }} catch {{}}

$RdpEnabled = $null
$RdpNla = $null
try {{
  $ts = Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" -ErrorAction Stop
  $RdpEnabled = ($ts.fDenyTSConnections -eq 0)
  $nla = Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp" -ErrorAction Stop
  $RdpNla = ($nla.UserAuthentication -eq 1)
}} catch {{}}

$DockerPresent = $false
$DockerAccessible = $false
$DockerPs = @()
$DockerPriv = @()
if (Get-Command docker -ErrorAction SilentlyContinue) {{
  $DockerPresent = $true
  try {{
    $rawPs = docker ps --format "{{{{.Names}}}}|{{{{.Image}}}}|{{{{.Ports}}}}" 2>$null
    if ($LASTEXITCODE -eq 0) {{
      $DockerAccessible = $true
      $DockerPs = @($rawPs | Where-Object {{ $_ -ne "" }})
      $ids = @(docker ps -q 2>$null | Where-Object {{ $_ -ne "" }})
      foreach ($id in $ids) {{
        $info = docker inspect --format "{{{{.Name}}}} {{{{.HostConfig.Privileged}}}}" $id 2>$null
        if ($info -match "^/?(\\S+)\\s+true$") {{ $DockerPriv += $Matches[1] }}
      }}
    }}
  }} catch {{}}
}}

$K8sPresent = $false
$K8sError = ""
$K8sNetpol = 0
$K8sRoots = @()
$K8sUnlim = @()
$K8sAdmins = @()
$K8sIngs = @()
if (Get-Command kubectl -ErrorAction SilentlyContinue) {{
  try {{
    $null = kubectl cluster-info 2>$null
    if ($LASTEXITCODE -eq 0) {{
      $K8sPresent = $true
      $K8sNetpol = @(kubectl get networkpolicy -A --no-headers 2>$null | Where-Object {{ $_ -ne "" }}).Count
      $rawK8s = kubectl get pods,clusterrolebindings,ingress -A -o json 2>&1 | Out-String
      if ($LASTEXITCODE -eq 0) {{
        $k8sObj = $rawK8s | ConvertFrom-Json
        foreach ($item in $k8sObj.items) {{
          $ns = $item.metadata.namespace
          $name = $item.metadata.name
          if ($item.kind -eq "Pod" -and $ns -notin @("kube-system","kube-public","kube-node-lease")) {{
            $psc = $item.spec.securityContext
            foreach ($c in $item.spec.containers) {{
              if (-not ($c.securityContext.runAsNonRoot -or $psc.runAsNonRoot)) {{ $K8sRoots += "$ns/$name`:$($c.name)" }}
              if (-not $c.resources.limits.cpu -or -not $c.resources.limits.memory) {{ $K8sUnlim += "$ns/$name`:$($c.name)" }}
            }}
          }} elseif ($item.kind -eq "ClusterRoleBinding" -and -not $name.StartsWith("system:") -and $name -ne "cluster-admin") {{
            if ($item.roleRef.name -eq "cluster-admin") {{ $K8sAdmins += $name }}
          }} elseif ($item.kind -eq "Ingress" -and -not $item.spec.tls) {{
            $K8sIngs += "$ns/$name"
          }}
        }}
      }} else {{
        $K8sError = ($rawK8s -split "`n")[0]
      }}
    }}
  }} catch {{ $K8sError = $_.Exception.Message }}
}}

$Payload = @{{
  token = $Token
  evidence = @{{
    os_type = "windows"
    hostname = $Hostname
    os_release = $OsCaption
    win_is_admin = $IsAdmin
    win_firewall_profiles = $FwProfiles
    win_defender_enabled = $DefenderEnabled
    win_smbv1_enabled = $Smbv1Enabled
    win_rdp_enabled = $RdpEnabled
    win_rdp_nla = $RdpNla
    docker_present = $DockerPresent
    docker_accessible = $DockerAccessible
    docker_ps = $DockerPs
    docker_privileged = $DockerPriv
    k8s_present = $K8sPresent
    k8s_error = $K8sError
    k8s_netpol_count = $K8sNetpol
    k8s_root_containers = @($K8sRoots | Select-Object -First 30)
    k8s_unlimited_containers = @($K8sUnlim | Select-Object -First 30)
    k8s_cluster_admin_bindings = @($K8sAdmins | Select-Object -First 20)
    k8s_insecure_ingresses = @($K8sIngs | Select-Object -First 20)
  }}
}} | ConvertTo-Json -Depth 6

Write-Host "[Vibe-Audit] Submitting Windows host evidence to $ApiUrl..."
$Resp = Invoke-RestMethod -Uri "$ApiUrl/api/v1/infra-audits" -Method Post -ContentType "application/json" -Body $Payload
Write-Host "[Vibe-Audit] Done: $($Resp | ConvertTo-Json -Compress)"
"""
