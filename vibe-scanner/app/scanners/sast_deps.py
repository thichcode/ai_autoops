import asyncio
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
import httpx
from app.models import Finding, Severity
from app.scanners.runner import ensure_trivy_db, run_command as _run_command

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)")
_NEW_PKG_THRESHOLD_DAYS = 30


def _map_severity(raw: str) -> Severity:
    upper = raw.upper()
    if upper in {"CRITICAL", "ERROR"}:
        return Severity.CRITICAL
    if upper in {"HIGH", "WARNING"}:
        return Severity.HIGH
    return Severity.MEDIUM


def _parse_semgrep(stdout: str, warnings: list[str]) -> list[Finding]:
    if not stdout.strip():
        return []
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        warnings.append("semgrep produced invalid JSON output")
        return []

    findings: list[Finding] = []
    for item in data.get("results", []):
        extra = item.get("extra", {})
        check_id = item.get("check_id", "semgrep-rule")
        findings.append(
            Finding(
                layer="sast",
                severity=_map_severity(str(extra.get("severity", "WARNING"))),
                title=f"SAST: {check_id}",
                file_path=str(item.get("path", "")),
                line=item.get("start", {}).get("line"),
                evidence=str(extra.get("message", ""))[:300],
                remediation="Review and patch the flagged code path according to OWASP guidelines.",
            )
        )
    return findings


def _parse_trivy(stdout: str, warnings: list[str]) -> list[Finding]:
    if not stdout.strip():
        return []
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        warnings.append("trivy produced invalid JSON output")
        return []

    findings: list[Finding] = []
    for result in data.get("Results", []):
        target = str(result.get("Target", ""))
        for vuln in result.get("Vulnerabilities") or []:
            cve = vuln.get("VulnerabilityID", "CVE")
            pkg = vuln.get("PkgName", "unknown")
            findings.append(
                Finding(
                    layer="deps",
                    severity=_map_severity(str(vuln.get("Severity", "HIGH"))),
                    title=f"Dependency CVE: {cve} ({pkg})",
                    file_path=target,
                    evidence=str(vuln.get("Title", ""))[:300],
                    remediation=f"Upgrade {pkg} to a patched version.",
                )
            )
    return findings


def _collect_npm_packages(repo_path: Path) -> list[tuple[str, str]]:
    pkgs: list[tuple[str, str]] = []
    pkg_json = repo_path / "package.json"
    if not pkg_json.is_file():
        return pkgs
    try:
        data = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return pkgs
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict):
            for name in deps:
                pkgs.append((name, "package.json"))
    return pkgs


def _collect_pypi_packages(repo_path: Path) -> list[tuple[str, str]]:
    pkgs: list[tuple[str, str]] = []
    req_file = repo_path / "requirements.txt"
    if not req_file.is_file():
        return pkgs
    for line in req_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-")):
            continue
        match = _REQ_LINE_RE.match(stripped)
        if match:
            pkgs.append((match.group(1), "requirements.txt"))
    return pkgs


def _is_recent_iso(iso_str: str | None) -> bool:
    if not iso_str:
        return False
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
    except ValueError:
        return False
    return datetime.now(timezone.utc) - dt < timedelta(days=_NEW_PKG_THRESHOLD_DAYS)


async def _check_hallucinations(
    repo_path: Path,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> list[Finding]:
    npm_pkgs = _collect_npm_packages(repo_path)
    pypi_pkgs = _collect_pypi_packages(repo_path)
    if not npm_pkgs and not pypi_pkgs:
        return []

    findings: list[Finding] = []
    async with httpx.AsyncClient(timeout=10.0, transport=http_transport) as client:
        for name, source_file in npm_pkgs:
            try:
                resp = await client.get(f"https://registry.npmjs.org/{name}")
            except httpx.HTTPError:
                continue
            if resp.status_code == 404:
                findings.append(
                    Finding(
                        layer="deps",
                        severity=Severity.CRITICAL,
                        title=f"Hallucinated NPM package: {name}",
                        file_path=source_file,
                        evidence=f"Package '{name}' returned HTTP 404 on registry.npmjs.org",
                        remediation="Remove or replace this non-existent package to prevent dependency-confusion attacks.",
                    )
                )
            elif resp.status_code == 200:
                created = resp.json().get("time", {}).get("created")
                if _is_recent_iso(created):
                    findings.append(
                        Finding(
                            layer="deps",
                            severity=Severity.HIGH,
                            title=f"Newly created NPM package (<30d): {name}",
                            file_path=source_file,
                            evidence=f"Created at {created}",
                            remediation="Audit package maintainer and source before deploying to production.",
                        )
                    )

        for name, source_file in pypi_pkgs:
            try:
                resp = await client.get(f"https://pypi.org/pypi/{name}/json")
            except httpx.HTTPError:
                continue
            if resp.status_code == 404:
                findings.append(
                    Finding(
                        layer="deps",
                        severity=Severity.CRITICAL,
                        title=f"Hallucinated PyPI package: {name}",
                        file_path=source_file,
                        evidence=f"Package '{name}' returned HTTP 404 on pypi.org",
                        remediation="Remove or replace this non-existent package to prevent slopsquatting attacks.",
                    )
                )
            elif resp.status_code == 200:
                releases = resp.json().get("releases", {})
                first_dates = [
                    files[0].get("upload_time_iso_8601")
                    for files in releases.values()
                    if isinstance(files, list) and files
                ]
                earliest = min((d for d in first_dates if d), default=None)
                if _is_recent_iso(earliest):
                    findings.append(
                        Finding(
                            layer="deps",
                            severity=Severity.HIGH,
                            title=f"Newly created PyPI package (<30d): {name}",
                            file_path=source_file,
                            evidence=f"Earliest upload at {earliest}",
                            remediation="Audit package maintainer and source before deploying to production.",
                        )
                    )
    return findings


async def scan_sast_and_deps(
    repo_path: Path,
    timeout: int = 180,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[list[Finding], list[str]]:
    """Run Semgrep, Trivy FS, and NPM/PyPI package hallucination checks."""
    warnings: list[str] = []
    semgrep_cmd = [
        "semgrep",
        "--config", "p/owasp-top-ten",
        "--config", "p/javascript",
        "--config", "p/python",
        "--json",
        str(repo_path),
    ]
    db_flags = await ensure_trivy_db()
    trivy_cmd = ["trivy", "fs", *db_flags, "--format", "json", "--severity", "HIGH,CRITICAL", str(repo_path)]

    (sg_rc, sg_out, sg_err), (tv_rc, tv_out, tv_err), hall_findings = await asyncio.gather(
        _run_command(semgrep_cmd, timeout),
        _run_command(trivy_cmd, timeout),
        _check_hallucinations(repo_path, http_transport=http_transport),
    )

    findings = list(hall_findings)
    if sg_rc in (0, 1):
        findings.extend(_parse_semgrep(sg_out, warnings))
    else:
        warnings.append(f"semgrep failed (exit {sg_rc}): {sg_err.strip()[:200]}")

    if tv_rc == 0:
        findings.extend(_parse_trivy(tv_out, warnings))
    else:
        warnings.append(f"trivy failed (exit {tv_rc}): {tv_err.strip()[:200]}")

    return findings, warnings
