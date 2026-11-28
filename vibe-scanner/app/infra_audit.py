from __future__ import annotations

from pydantic import BaseModel, Field
from app.models import AuditSummary, Finding, Severity, ToolStatus


class InfraEvidence(BaseModel):
    """Raw read-only evidence collected from a target Linux VPS or K8s cluster."""

    hostname: str = "unknown-host"
    os_release: str = ""
    aslr: str = ""
    tcp_syncookies: str = ""
    sshd_config: str = ""
    fail2ban_active: str = ""
    ufw_status: str = ""
    docker_ps: list[str] = Field(default_factory=list)
    docker_privileged: list[str] = Field(default_factory=list)
    k8s_present: bool = False
    k8s_netpol_count: int = 0
    k8s_root_containers: list[str] = Field(default_factory=list)
    k8s_unlimited_containers: list[str] = Field(default_factory=list)


class InfraAuditIntake(BaseModel):
    """Payload submitted by infra-audit.sh using a one-time token."""

    token: str
    evidence: InfraEvidence


def evaluate_infra_evidence(ev: InfraEvidence) -> tuple[list[Finding], list[ToolStatus], AuditSummary]:
    """Evaluate raw OS, Docker, and K8s evidence server-side against CIS/production rules."""
    findings: list[Finding] = []

    # 1. CIS OS & Kernel
    os_findings: list[Finding] = []
    if ev.aslr.strip() != "2":
        os_findings.append(
            Finding(
                layer="infra",
                severity=Severity.HIGH,
                title="CIS OS: Kernel ASLR is not fully enabled (randomize_va_space != 2)",
                file_path="/proc/sys/kernel/randomize_va_space",
                evidence=f"randomize_va_space={ev.aslr.strip() or 'missing'}",
                remediation="Set kernel.randomize_va_space = 2 in /etc/sysctl.d/99-cis-network.conf and run sysctl --system.",
            )
        )
    if ev.tcp_syncookies.strip() != "1":
        os_findings.append(
            Finding(
                layer="infra",
                severity=Severity.MEDIUM,
                title="CIS OS: TCP SYN cookies disabled",
                file_path="/proc/sys/net/ipv4/tcp_syncookies",
                evidence=f"tcp_syncookies={ev.tcp_syncookies.strip() or 'missing'}",
                remediation="Set net.ipv4.tcp_syncookies = 1 in /etc/sysctl.d/99-cis-network.conf.",
            )
        )
    sshd_low = ev.sshd_config.lower()
    if "permitrootlogin no" not in sshd_low:
        os_findings.append(
            Finding(
                layer="infra",
                severity=Severity.CRITICAL,
                title="CIS SSH: Root login is not disabled (PermitRootLogin != no)",
                file_path="/etc/ssh/sshd_config",
                evidence="PermitRootLogin != no",
                remediation="Set PermitRootLogin no in /etc/ssh/sshd_config.d/99-cis-hardening.conf and reload sshd.",
            )
        )
    if "passwordauthentication no" not in sshd_low:
        os_findings.append(
            Finding(
                layer="infra",
                severity=Severity.HIGH,
                title="CIS SSH: Password authentication is enabled",
                file_path="/etc/ssh/sshd_config",
                evidence="PasswordAuthentication != no",
                remediation="Set PasswordAuthentication no and enforce SSH key-only authentication.",
            )
        )
    if ev.fail2ban_active.strip().lower() != "active":
        os_findings.append(
            Finding(
                layer="infra",
                severity=Severity.MEDIUM,
                title="CIS OS: fail2ban intrusion prevention service is not active",
                file_path="systemd:fail2ban",
                evidence=f"status={ev.fail2ban_active.strip() or 'inactive'}",
                remediation="Install and enable fail2ban (apt install -y fail2ban && systemctl enable --now fail2ban).",
            )
        )
    findings.extend(os_findings)

    # 2. Docker Runtime Hardening
    docker_findings: list[Finding] = []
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
    findings.extend(docker_findings)

    # 3. Kubernetes Cluster Policy
    k8s_findings: list[Finding] = []
    if ev.k8s_present:
        if ev.k8s_netpol_count == 0:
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
        findings.extend(k8s_findings)

    tool_statuses = [
        ToolStatus(
            name="CIS OS & SSH Hardening",
            status="fail" if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in os_findings) else "pass",
            findings_count=len(os_findings),
            detail="Server-verified from raw sysctl, sshd -T & systemd output",
        ),
        ToolStatus(
            name="Docker Runtime Hardening",
            status="fail" if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in docker_findings) else "pass",
            findings_count=len(docker_findings),
            detail="Checked exposed DB/Docker ports & privileged containers",
        ),
        ToolStatus(
            name="Kubernetes Cluster Policy",
            status=(
                "skipped"
                if not ev.k8s_present
                else ("fail" if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in k8s_findings) else "pass")
            ),
            findings_count=len(k8s_findings),
            detail="kubectl not configured on host" if not ev.k8s_present else "Checked NetworkPolicy, runAsNonRoot & limits",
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
            f"Server-side CIS & infrastructure evaluation for {ev.hostname} completed: "
            f"{crit} critical, {high} high, and {med} medium issue(s) identified from raw host evidence."
        ),
        business_risks=[f.title for f in findings[:5]] or ["No critical or high infrastructure misconfigurations detected."],
        recommended_next_steps=[f.remediation for f in findings[:5]] or ["Maintain periodic CIS compliance checks."],
    )
    return findings, tool_statuses, summary


def build_infra_audit_script(api_base_url: str) -> str:
    """Render the read-only bash collector script that posts raw evidence to Vibe-Scanner."""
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

HOSTNAME_VAL="$(hostname -f 2>/dev/null || hostname)"
OS_REL="$(grep -E '^(ID|VERSION_ID)=' /etc/os-release 2>/dev/null | tr '\\n' ' ' || true)"
ASLR_VAL="$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null || echo '')"
SYN_VAL="$(cat /proc/sys/net/ipv4/tcp_syncookies 2>/dev/null || echo '')"
SSHD_VAL="$(sshd -T 2>/dev/null | grep -iE '^(permitrootlogin|passwordauthentication|maxauthtries|x11forwarding) ' || true)"
F2B_VAL="$(systemctl is-active fail2ban 2>/dev/null || echo 'inactive')"
UFW_VAL="$(ufw status 2>/dev/null | head -n 10 || true)"

DOCKER_PS_JSON="[]"
DOCKER_PRIV_JSON="[]"
if command -v docker >/dev/null 2>&1; then
  DOCKER_PS_JSON="$(docker ps --format '{{{{.Names}}}}|{{{{.Image}}}}|{{{{.Ports}}}}' 2>/dev/null | python3 -c 'import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))' 2>/dev/null || echo '[]')"
  DOCKER_PRIV_JSON="$(for c in $(docker ps -q 2>/dev/null); do docker inspect --format '{{{{.Name}}}} {{{{.HostConfig.Privileged}}}}' "$c" 2>/dev/null; done | awk '$2=="true"{{gsub(/^\\//,"",$1); print $1}}' | python3 -c 'import sys,json; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))' 2>/dev/null || echo '[]')"
fi

K8S_PRESENT="false"
K8S_NETPOL=0
K8S_ROOT="[]"
K8S_UNLIM="[]"
if command -v kubectl >/dev/null 2>&1 && kubectl cluster-info >/dev/null 2>&1; then
  K8S_PRESENT="true"
  K8S_NETPOL="$(kubectl get networkpolicy -A --no-headers 2>/dev/null | wc -l | tr -d ' ')"
  K8S_JSON_OUT="$(kubectl get pods -A -o json 2>/dev/null | python3 -c '
import sys, json
data = json.load(sys.stdin)
roots, unlim = [], []
for p in data.get("items", []):
    ns = p["metadata"].get("namespace", "")
    if ns in ("kube-system", "kube-public", "kube-node-lease"):
        continue
    name = f"{{ns}}/{{p[\\"metadata\\"].get(\\"name\\", \\"\\")}}"
    psc = p["spec"].get("securityContext") or {{}}
    for c in p["spec"].get("containers", []):
        csc = c.get("securityContext") or {{}}
        if not (csc.get("runAsNonRoot") or psc.get("runAsNonRoot")):
            roots.append(f"{{name}}:{{c.get(\\"name\\")}}")
        lim = (c.get("resources") or {{}}).get("limits") or {{}}
        if not lim.get("cpu") or not lim.get("memory"):
            unlim.append(f"{{name}}:{{c.get(\\"name\\")}}")
print(json.dumps({{"roots": roots[:30], "unlim": unlim[:30]}}))
' 2>/dev/null || echo '{{"roots":[],"unlim":[]}}')"
  K8S_ROOT="$(python3 -c 'import sys,json; print(json.dumps(json.loads(sys.argv[1])["roots"]))' "$K8S_JSON_OUT")"
  K8S_UNLIM="$(python3 -c 'import sys,json; print(json.dumps(json.loads(sys.argv[1])["unlim"]))' "$K8S_JSON_OUT")"
fi

PAYLOAD="$(python3 - "$TOKEN" "$HOSTNAME_VAL" "$OS_REL" "$ASLR_VAL" "$SYN_VAL" "$SSHD_VAL" "$F2B_VAL" "$UFW_VAL" "$DOCKER_PS_JSON" "$DOCKER_PRIV_JSON" "$K8S_PRESENT" "$K8S_NETPOL" "$K8S_ROOT" "$K8S_UNLIM" << 'PYEOF'
import json, sys
print(json.dumps({{
    "token": sys.argv[1],
    "evidence": {{
        "hostname": sys.argv[2],
        "os_release": sys.argv[3],
        "aslr": sys.argv[4],
        "tcp_syncookies": sys.argv[5],
        "sshd_config": sys.argv[6],
        "fail2ban_active": sys.argv[7],
        "ufw_status": sys.argv[8],
        "docker_ps": json.loads(sys.argv[9]),
        "docker_privileged": json.loads(sys.argv[10]),
        "k8s_present": sys.argv[11] == "true",
        "k8s_netpol_count": int(sys.argv[12] or 0),
        "k8s_root_containers": json.loads(sys.argv[13]),
        "k8s_unlimited_containers": json.loads(sys.argv[14]),
    }},
}}))
PYEOF
)"

echo "[Vibe-Audit] Submitting raw host evidence to $API_URL..."
RESP="$(curl -fsSL -X POST -H "Content-Type: application/json" -d "$PAYLOAD" "$API_URL/api/v1/infra-audits")"
echo "[Vibe-Audit] Done: $RESP"
"""
