from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re
import shutil
from app.models import Finding, Severity

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", ".next", "__pycache__"}

_TF_RULES: tuple[tuple[re.Pattern[str], Severity, str, str], ...] = (
    (
        re.compile(r'0\.0\.0\.0/0'),
        Severity.HIGH,
        "IaC (Terraform): Overly permissive CIDR 0.0.0.0/0 detected",
        "Restrict ingress/egress CIDR blocks to trusted VPC subnets or VPN IPs.",
    ),
    (
        re.compile(r'acl\s*=\s*"public-read(-write)?"', re.IGNORECASE),
        Severity.CRITICAL,
        "IaC (Terraform): Public S3 bucket ACL configured",
        "Set S3 bucket ACL to private and enable Public Access Block.",
    ),
    (
        re.compile(r'"Action"\s*:\s*"\*"|"Resource"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\]'),
        Severity.HIGH,
        "IaC (Terraform): Wildcard IAM policy (* Action or Resource)",
        "Scope IAM policies to least-privilege actions and specific resource ARNs.",
    ),
)

_K8S_RULES: tuple[tuple[re.Pattern[str], Severity, str, str], ...] = (
    (
        re.compile(r'^\s*privileged\s*:\s*true\b', re.MULTILINE),
        Severity.CRITICAL,
        "IaC (Kubernetes): Privileged container enabled in manifest",
        "Set securityContext.privileged: false and drop unnecessary Linux capabilities.",
    ),
    (
        re.compile(r'^\s*hostNetwork\s*:\s*true\b|^\s*hostPID\s*:\s*true\b', re.MULTILINE),
        Severity.HIGH,
        "IaC (Kubernetes): hostNetwork or hostPID namespace sharing enabled",
        "Disable hostNetwork and hostPID in Pod spec.",
    ),
    (
        re.compile(r'^\s*runAsUser\s*:\s*0\b', re.MULTILINE),
        Severity.HIGH,
        "IaC (Kubernetes): Container explicitly configured to run as root (UID 0)",
        "Set runAsNonRoot: true and a non-zero runAsUser.",
    ),
)


async def _run_checkov(repo_dir: Path, timeout: int) -> tuple[list[Finding], list[str]]:
    checkov_bin = shutil.which("checkov")
    if not checkov_bin:
        return [], []
    findings: list[Finding] = []
    warnings: list[str] = []
    try:
        proc = await asyncio.create_subprocess_exec(
            checkov_bin,
            "-d",
            str(repo_dir),
            "-o",
            "json",
            "--quiet",
            "--compact",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        raw = stdout.decode("utf-8", errors="replace").strip()
        if not raw:
            return [], []
        parsed = json.loads(raw)
        reports = parsed if isinstance(parsed, list) else [parsed]
        for rep in reports:
            for item in (rep.get("results") or {}).get("failed_checks", [])[:30]:
                sev_raw = str(item.get("severity") or "MEDIUM").upper()
                sev = Severity.CRITICAL if sev_raw == "CRITICAL" else (Severity.HIGH if sev_raw == "HIGH" else Severity.MEDIUM)
                findings.append(
                    Finding(
                        layer="iac",
                        severity=sev,
                        title=f"Checkov ({item.get('check_id', 'IAC')}): {item.get('check_name', 'Misconfiguration')}",
                        file_path=str(item.get("file_path") or "").lstrip("/"),
                        line=(item.get("file_line_range") or [None])[0],
                        evidence=str(item.get("resource") or ""),
                        remediation=str(item.get("guideline") or "Fix IaC misconfiguration per Checkov policy."),
                    )
                )
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"Checkov scan warning: {exc}")
    return findings, warnings


async def scan_iac(repo_dir: Path, timeout: int = 120) -> tuple[list[Finding], list[str], bool]:
    """Scan Terraform (.tf) and Kubernetes YAML manifests in repo_dir.

    Returns (findings, warnings, iac_files_present).
    """
    tf_files: list[Path] = []
    k8s_files: list[Path] = []

    for path in repo_dir.rglob("*"):
        if not path.is_file() or any(part in _SKIP_DIRS for part in path.parts):
            continue
        suf = path.suffix.lower()
        if suf == ".tf":
            tf_files.append(path)
        elif suf in {".yaml", ".yml"}:
            try:
                head = path.read_text(encoding="utf-8", errors="ignore")[:1500]
            except OSError:
                continue
            if "apiVersion:" in head and "kind:" in head and any(
                k in head for k in ("Deployment", "StatefulSet", "DaemonSet", "Pod", "Ingress", "Job", "CronJob")
            ):
                k8s_files.append(path)

    if not tf_files and not k8s_files:
        return [], [], False

    findings: list[Finding] = []
    for tf in tf_files[:80]:
        text = tf.read_text(encoding="utf-8", errors="ignore")
        rel = str(tf.relative_to(repo_dir))
        for pat, sev, title, rem in _TF_RULES:
            m = pat.search(text)
            if m:
                line_no = text[: m.start()].count("\n") + 1
                findings.append(
                    Finding(
                        layer="iac",
                        severity=sev,
                        title=title,
                        file_path=rel,
                        line=line_no,
                        evidence=m.group(0)[:120],
                        remediation=rem,
                    )
                )

    for kf in k8s_files[:80]:
        text = kf.read_text(encoding="utf-8", errors="ignore")
        rel = str(kf.relative_to(repo_dir))
        for pat, sev, title, rem in _K8S_RULES:
            m = pat.search(text)
            if m:
                line_no = text[: m.start()].count("\n") + 1
                findings.append(
                    Finding(
                        layer="iac",
                        severity=sev,
                        title=title,
                        file_path=rel,
                        line=line_no,
                        evidence=m.group(0).strip()[:120],
                        remediation=rem,
                    )
                )

    ck_findings, ck_warnings = await _run_checkov(repo_dir, timeout=timeout)
    findings.extend(ck_findings)
    return findings, ck_warnings, True
