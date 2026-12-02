from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import json
from pathlib import Path
import shutil
import tempfile
from urllib.parse import urlparse
from app.config import Settings
from app.git_utils import UnsafeRepoURLError, validate_repo_url
from app.models import Finding, Severity

_BASELINE_NUCLEI_TAGS = "misconfig,exposure,headers,ssl,tech"
_ACTIVE_NUCLEI_TAGS = "cve,misconfig,exposure,xss,sqli,lfi,ssrf"

DastRunner = Callable[[list[str], int], Awaitable[tuple[int, str, str]]]


async def _default_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise
    return (
        proc.returncode or 0,
        stdout_b.decode("utf-8", errors="replace"),
        stderr_b.decode("utf-8", errors="replace"),
    )


def _select_dast_tool(preference: str) -> tuple[str, str] | None:
    pref = preference.strip().lower()
    if pref == "nuclei":
        bin_path = shutil.which("nuclei")
        return ("nuclei", bin_path) if bin_path else None
    if pref == "zap":
        bin_path = shutil.which("zap-baseline.py")
        return ("zap", bin_path) if bin_path else None
    # auto: prefer nuclei, fallback to zap-baseline.py
    nuclei_bin = shutil.which("nuclei")
    if nuclei_bin:
        return ("nuclei", nuclei_bin)
    zap_bin = shutil.which("zap-baseline.py")
    if zap_bin:
        return ("zap", zap_bin)
    return None


def _map_severity(raw: str) -> Severity:
    low = raw.strip().lower()
    if low == "critical":
        return Severity.CRITICAL
    if low == "high":
        return Severity.HIGH
    return Severity.MEDIUM


def _parse_nuclei_jsonl(stdout: str, target_url: str) -> list[Finding]:
    findings: list[Finding] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info") or {}
        sev = _map_severity(str(info.get("severity", "medium")))
        name = str(info.get("name") or item.get("template-id") or "Nuclei Finding")
        matched_at = str(item.get("matched-at") or target_url)
        remediation = str(info.get("remediation") or "Review and remediate the DAST finding.")
        findings.append(
            Finding(
                layer="dast",
                severity=sev,
                title=f"DAST (Nuclei): {name}",
                file_path=matched_at,
                evidence=str(item.get("template-id") or ""),
                remediation=remediation,
            )
        )
    return findings


def _parse_zap_json(json_path: Path, target_url: str) -> list[Finding]:
    if not json_path.exists():
        return []
    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []

    findings: list[Finding] = []
    for site in data.get("site", []) or []:
        for alert in site.get("alerts", []) or []:
            risk = int(alert.get("riskcode", 1) or 1)
            if risk < 2:
                continue  # ignore informational/low noise in baseline
            sev = Severity.CRITICAL if risk >= 4 else (Severity.HIGH if risk == 3 else Severity.MEDIUM)
            name = str(alert.get("alert") or alert.get("name") or "ZAP Alert")
            instances = alert.get("instances") or []
            uri = str(instances[0].get("uri")) if instances and isinstance(instances[0], dict) else target_url
            solution = str(alert.get("solution") or "Remediate the reported OWASP ZAP alert.")
            findings.append(
                Finding(
                    layer="dast",
                    severity=sev,
                    title=f"DAST (ZAP): {name}",
                    file_path=uri,
                    evidence=f"riskcode={risk}",
                    remediation=solution,
                )
            )
    return findings


async def scan_dast(
    target_url: str | None,
    settings: Settings,
    runner: DastRunner | None = None,
    *,
    enable_dast: bool | None = None,
    dast_tool: str | None = None,
) -> tuple[list[Finding], list[str]]:
    """Run automated DAST (Nuclei or OWASP ZAP) in safe baseline mode by default."""
    dast_enabled = settings.ENABLE_DAST_SCAN if enable_dast is None else enable_dast
    if not dast_enabled or not target_url or not target_url.strip():
        return [], []

    try:
        clean_url = validate_repo_url(target_url)
    except UnsafeRepoURLError as exc:
        return [], [f"DAST skipped: {exc}"]

    selected = _select_dast_tool(dast_tool or settings.DAST_TOOL)
    if selected is None:
        return [], ["DAST skipped: no supported DAST binary (nuclei/zap) found in PATH"]

    tool_kind, tool_bin = selected
    warnings: list[str] = []
    hostname = (urlparse(clean_url).hostname or "").lower()
    allowlist = {h.strip().lower() for h in settings.DAST_ALLOWLIST_HOSTS.split(",") if h.strip()}

    active_mode = False
    if settings.ENABLE_ACTIVE_DAST:
        if hostname and hostname in allowlist:
            active_mode = True
        else:
            warnings.append("DAST active mode blocked: host not in DAST_ALLOWLIST_HOSTS; using baseline mode")

    exec_fn = runner or _default_runner
    timeout = settings.DAST_TIMEOUT_SECONDS

    try:
        if tool_kind == "nuclei":
            tags = _ACTIVE_NUCLEI_TAGS if active_mode else _BASELINE_NUCLEI_TAGS
            cmd = [
                tool_bin,
                "-u",
                clean_url,
                "-jsonl",
                "-silent",
                "-severity",
                "medium,high,critical",
                "-tags",
                tags,
                "-ni",
            ]
            rc, stdout, stderr = await exec_fn(cmd, timeout)
            if rc not in (0, 1) and not stdout.strip():
                warnings.append(f"DAST nuclei error (rc={rc}): {stderr.strip()[:200]}")
                return [], warnings
            return _parse_nuclei_jsonl(stdout, clean_url), warnings

        # ZAP baseline or full scan
        with tempfile.TemporaryDirectory(prefix="vibe-zap-") as tmp_dir:
            report_json = Path(tmp_dir) / "zap-report.json"
            zap_exec = tool_bin
            if active_mode:
                full_bin = shutil.which("zap-full-scan.py")
                if full_bin:
                    zap_exec = full_bin
                else:
                    warnings.append("DAST zap active mode unavailable: zap-full-scan.py not found; using zap-baseline.py")
            cmd = [zap_exec, "-t", clean_url, "-J", str(report_json), "-I"]
            rc, _, stderr = await exec_fn(cmd, timeout)
            if rc not in (0, 1, 2) and not report_json.exists():
                warnings.append(f"DAST zap error (rc={rc}): {stderr.strip()[:200]}")
                return [], warnings
            return _parse_zap_json(report_json, clean_url), warnings
    except asyncio.TimeoutError:
        warnings.append(f"DAST {tool_kind} timed out after {timeout}s")
        return [], warnings
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"DAST {tool_kind} error: {exc}")
        return [], warnings
