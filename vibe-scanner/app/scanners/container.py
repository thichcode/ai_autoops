import json
import re
import shutil
from pathlib import Path
from app.models import Finding, Severity
from app.scanners.runner import ensure_trivy_db, run_command as _run_command

_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([^\s]+))?", re.IGNORECASE)
_SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "__pycache__", ".venv"}


def _docker_available() -> bool:
    return shutil.which("docker") is not None and Path("/var/run/docker.sock").exists()


def _map_severity(raw: str) -> Severity:
    upper = raw.upper()
    if upper == "CRITICAL":
        return Severity.CRITICAL
    if upper == "HIGH":
        return Severity.HIGH
    return Severity.MEDIUM


def extract_base_images(dockerfile: Path) -> list[str]:
    """Extract external base images from a Dockerfile, ignoring scratch and stage aliases."""
    aliases: set[str] = set()
    images: list[str] = []
    for line in dockerfile.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = _FROM_RE.match(line)
        if not m:
            continue
        img = m.group(1).strip()
        alias = m.group(2)
        if alias:
            aliases.add(alias.strip())
        if img.lower() == "scratch" or img in aliases or img.startswith("$"):
            continue
        if img not in images:
            images.append(img)
    return images


def _parse_trivy_config(stdout: str, warnings: list[str]) -> list[Finding]:
    if not stdout.strip():
        return []
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        warnings.append("trivy config produced invalid JSON output")
        return []

    findings: list[Finding] = []
    for result in data.get("Results", []):
        target = str(result.get("Target", ""))
        for mis in result.get("Misconfigurations") or []:
            findings.append(
                Finding(
                    layer="container",
                    severity=_map_severity(str(mis.get("Severity", "HIGH"))),
                    title=f"Dockerfile/IaC: {mis.get('ID', '')} {mis.get('Title', '')}".strip(),
                    file_path=target,
                    evidence=str(mis.get("Message", mis.get("Description", "")))[:250],
                    remediation=str(mis.get("Resolution", "Fix container configuration best practices.")),
                )
            )
    return findings


def _parse_trivy_image(stdout: str, target_label: str, warnings: list[str]) -> list[Finding]:
    if not stdout.strip():
        return []
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        warnings.append(f"trivy image ({target_label}) produced invalid JSON output")
        return []

    findings: list[Finding] = []
    for result in data.get("Results", []):
        target = str(result.get("Target", target_label))
        for vuln in result.get("Vulnerabilities") or []:
            cve = vuln.get("VulnerabilityID", "CVE")
            pkg = vuln.get("PkgName", "unknown")
            findings.append(
                Finding(
                    layer="container",
                    severity=_map_severity(str(vuln.get("Severity", "HIGH"))),
                    title=f"Image CVE: {cve} ({pkg})",
                    file_path=target,
                    evidence=str(vuln.get("Title", ""))[:250],
                    remediation=f"Update base image or upgrade {pkg} in container image.",
                )
            )
    return findings


async def scan_container(
    repo_path: Path,
    scan_id: str,
    enable_image_build: bool = False,
    timeout: int = 180,
) -> tuple[list[Finding], list[str]]:
    """Scan Dockerfiles/Compose via trivy config, plus built image or base images."""
    dockerfiles = [
        p
        for p in repo_path.rglob("Dockerfile*")
        if p.is_file() and not any(part in _SKIP_DIRS for part in p.parts)
    ]
    compose_files = [
        p
        for p in repo_path.rglob("*compose*.y*ml")
        if p.is_file() and not any(part in _SKIP_DIRS for part in p.parts)
    ]
    if not dockerfiles and not compose_files:
        return [], []

    warnings: list[str] = []
    findings: list[Finding] = []

    # 1. Static Dockerfile / Compose misconfiguration scan (Cách 1)
    cfg_rc, cfg_out, cfg_err = await _run_command(
        ["trivy", "config", "--format", "json", "--severity", "HIGH,CRITICAL", str(repo_path)],
        timeout,
    )
    if cfg_rc == 0:
        findings.extend(_parse_trivy_config(cfg_out, warnings))
    else:
        warnings.append(f"trivy config failed (exit {cfg_rc}): {cfg_err.strip()[:200]}")

    # 2. Build & scan image if enabled (Cách 2), else scan base images (Cách 1 fallback)
    built_any = False
    if enable_image_build and dockerfiles and _docker_available():
        primary_df = sorted(dockerfiles, key=lambda p: len(p.parts))[0]
        tag = f"vibe-scan-{scan_id[:12]}"
        try:
            b_rc, _, b_err = await _run_command(
                ["docker", "build", "--memory=2g", "--cpus=1", "-f", str(primary_df), "-t", tag, str(primary_df.parent)],
                timeout,
            )
            if b_rc == 0:
                built_any = True
                db_flags = await ensure_trivy_db()
                i_rc, i_out, i_err = await _run_command(
                    ["trivy", "image", *db_flags, "--format", "json", "--severity", "HIGH,CRITICAL", tag],
                    timeout,
                )
                if i_rc == 0:
                    findings.extend(_parse_trivy_image(i_out, tag, warnings))
                else:
                    warnings.append(f"trivy image ({tag}) failed (exit {i_rc}): {i_err.strip()[:200]}")
            else:
                warnings.append(f"docker build failed (exit {b_rc}); falling back to base image scan: {b_err.strip()[:160]}")
        finally:
            await _run_command(["docker", "rmi", "-f", tag], 30)

    if not built_any and dockerfiles:
        db_flags = await ensure_trivy_db()
        base_images: list[str] = []
        for df in dockerfiles:
            for img in extract_base_images(df):
                if img not in base_images:
                    base_images.append(img)
        for img in base_images[:3]:
            i_rc, i_out, i_err = await _run_command(
                ["trivy", "image", *db_flags, "--format", "json", "--severity", "HIGH,CRITICAL", img],
                timeout,
            )
            if i_rc == 0:
                findings.extend(_parse_trivy_image(i_out, img, warnings))
            else:
                warnings.append(f"trivy base image ({img}) failed (exit {i_rc}): {i_err.strip()[:200]}")

    return findings, warnings
