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
_ZAP_DOCKER_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
_FFUF_WORDLIST_PATH = Path(__file__).resolve().parents[2] / "wordlists" / "sensitive-paths.txt"
_FFUF_FALLBACK_WORDS = (
    ".env\n.env.local\n.env.production\n.git/HEAD\n.git/config\n.htpasswd\n"
    "backup.sql\ndump.sql\ndb.sql\nphpinfo.php\nserver-status\nactuator/env\n"
    "actuator/heapdump\nswagger.json\nopenapi.json\ngraphql\nadmin\nmetrics\n"
)
_FFUF_CRITICAL_PATHS = {
    ".env", ".env.local", ".env.production", ".env.development", ".env.backup",
    ".git/HEAD", ".git/config", ".htpasswd", "backup.sql", "dump.sql", "db.sql",
    "database.sql", "wp-config.php.bak",
}
_FFUF_HIGH_PATHS = {
    "actuator/env", "actuator/heapdump", "phpinfo.php", "server-status",
    "server-info", "swagger.json", "swagger-ui.html", "openapi.json",
    "v3/api-docs", "api-docs", "graphql", "graphiql", "metrics", "prometheus",
    "config.php", ".htaccess", ".DS_Store", ".vscode/settings.json",
}
_FFUF_IGNORE_PATHS = {"robots.txt", "sitemap.xml", ".well-known/security.txt"}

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
        if not isinstance(item, dict):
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
    if not isinstance(data, dict):
        return []

    findings: list[Finding] = []
    for site in data.get("site", []) or []:
        if not isinstance(site, dict):
            continue
        for alert in site.get("alerts", []) or []:
            if not isinstance(alert, dict):
                continue
            try:
                risk = int(alert.get("riskcode", 1) or 1)
            except (TypeError, ValueError):
                risk = 1
            if risk < 2:
                continue  # ignore informational/low noise in baseline
            sev = Severity.CRITICAL if risk >= 4 else (Severity.HIGH if risk == 3 else Severity.MEDIUM)
            name = str(alert.get("alert") or alert.get("name") or "ZAP Alert")
            instances = alert.get("instances") or []
            first_inst = instances[0] if instances and isinstance(instances[0], dict) else {}
            uri = str(first_inst.get("uri") or target_url)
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


async def _run_nuclei(
    nuclei_bin: str,
    clean_url: str,
    active_mode: bool,
    timeout: int,
    exec_fn: DastRunner,
) -> tuple[list[Finding], list[str]]:
    tags = _ACTIVE_NUCLEI_TAGS if active_mode else _BASELINE_NUCLEI_TAGS
    cmd = [
        nuclei_bin,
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
    try:
        rc, stdout, stderr = await exec_fn(cmd, timeout)
        if rc not in (0, 1) and not stdout.strip():
            return [], [f"DAST nuclei error (rc={rc}): {stderr.strip()[:200]}"]
        return _parse_nuclei_jsonl(stdout, clean_url), []
    except asyncio.TimeoutError:
        return [], [f"DAST nuclei timed out after {timeout}s"]
    except Exception as exc:  # noqa: BLE001
        return [], [f"DAST nuclei error: {exc}"]


async def _run_zap(
    zap_bin: str | None,
    docker_bin: str | None,
    clean_url: str,
    active_mode: bool,
    timeout: int,
    exec_fn: DastRunner,
) -> tuple[list[Finding], list[str]]:
    warnings: list[str] = []
    with tempfile.TemporaryDirectory(prefix="vibe-zap-") as tmp_dir:
        report_json = Path(tmp_dir) / "zap-report.json"
        if zap_bin:
            zap_exec = zap_bin
            if active_mode:
                full_bin = shutil.which("zap-full-scan.py")
                if full_bin:
                    zap_exec = full_bin
                else:
                    warnings.append("DAST zap active mode unavailable: zap-full-scan.py not found; using zap-baseline.py")
            cmd = [zap_exec, "-t", clean_url, "-J", str(report_json), "-I"]
        elif docker_bin:
            zap_script = "zap-full-scan.py" if active_mode else "zap-baseline.py"
            cmd = [
                docker_bin,
                "run",
                "--rm",
                "-v",
                f"{tmp_dir}:/zap/wrk",
                _ZAP_DOCKER_IMAGE,
                zap_script,
                "-t",
                clean_url,
                "-J",
                "zap-report.json",
                "-I",
            ]
        else:
            return [], ["DAST skipped: no supported DAST binary (nuclei/zap) found in PATH"]

        try:
            rc, _, stderr = await exec_fn(cmd, timeout)
            if rc not in (0, 1, 2) and not report_json.exists():
                warnings.append(f"DAST zap error (rc={rc}): {stderr.strip()[:200]}")
                return [], warnings
            return _parse_zap_json(report_json, clean_url), warnings
        except asyncio.TimeoutError:
            warnings.append(f"DAST zap timed out after {timeout}s")
            return [], warnings
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"DAST zap error: {exc}")
            return [], warnings


def _classify_ffuf_path(fuzz_path: str) -> Severity | None:
    norm = fuzz_path.strip().lstrip("/")
    if not norm or norm in _FFUF_IGNORE_PATHS:
        return None
    if norm in _FFUF_CRITICAL_PATHS:
        return Severity.CRITICAL
    if norm in _FFUF_HIGH_PATHS:
        return Severity.HIGH
    return Severity.MEDIUM


def _parse_ffuf_json(json_path: Path, target_url: str) -> list[Finding]:
    if not json_path.exists():
        return []
    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []

    results = [r for r in (data.get("results") or []) if isinstance(r, dict)]
    if not results:
        return []

    # Filter SPA catch-all soft-404s when 5+ distinct paths return the exact same content length
    length_counts: dict[int, int] = {}
    for r in results:
        ln = r.get("length")
        if isinstance(ln, int):
            length_counts[ln] = length_counts.get(ln, 0) + 1
    spam_lengths = {ln for ln, cnt in length_counts.items() if cnt >= 5}

    findings: list[Finding] = []
    for r in results:
        ln = r.get("length")
        if isinstance(ln, int) and ln in spam_lengths:
            continue
        inp = r.get("input") or {}
        fuzz_word = str(inp.get("FUZZ") or "").strip()
        sev = _classify_ffuf_path(fuzz_word)
        if sev is None:
            continue
        matched_url = str(r.get("url") or f"{target_url.rstrip('/')}/{fuzz_word.lstrip('/')}")
        status = r.get("status", 200)
        findings.append(
            Finding(
                layer="dast",
                severity=sev,
                title=f"DAST (ffuf): Exposed path /{fuzz_word.lstrip('/')}",
                file_path=matched_url,
                evidence=f"status={status}, length={ln}",
                remediation=f"Restrict public access or remove /{fuzz_word.lstrip('/')} from webroot.",
            )
        )
    return findings


async def _run_ffuf(
    ffuf_bin: str,
    clean_url: str,
    timeout: int,
    exec_fn: DastRunner,
) -> tuple[list[Finding], list[str]]:
    base_url = clean_url.rstrip("/")
    with tempfile.TemporaryDirectory(prefix="vibe-ffuf-") as tmp_dir:
        out_json = Path(tmp_dir) / "ffuf-report.json"
        if _FFUF_WORDLIST_PATH.exists():
            wordlist = _FFUF_WORDLIST_PATH
        else:
            wordlist = Path(tmp_dir) / "wordlist.txt"
            wordlist.write_text(_FFUF_FALLBACK_WORDS, encoding="utf-8")

        cmd = [
            ffuf_bin,
            "-u",
            f"{base_url}/FUZZ",
            "-w",
            str(wordlist),
            "-mc",
            "200,206",
            "-of",
            "json",
            "-o",
            str(out_json),
            "-s",
            "-t",
            "10",
            "-rate",
            "20",
            "-timeout",
            "5",
        ]
        try:
            rc, _, stderr = await exec_fn(cmd, timeout)
            if rc not in (0, 1) and not out_json.exists():
                return [], [f"DAST ffuf error (rc={rc}): {stderr.strip()[:200]}"]
            return _parse_ffuf_json(out_json, clean_url), []
        except asyncio.TimeoutError:
            return [], [f"DAST ffuf timed out after {timeout}s"]
        except Exception as exc:  # noqa: BLE001
            return [], [f"DAST ffuf error: {exc}"]


async def scan_dast(
    target_url: str | None,
    settings: Settings,
    runner: DastRunner | None = None,
    *,
    enable_dast: bool | None = None,
    dast_tool: str | None = None,
) -> tuple[list[Finding], list[str]]:
    """Run automated DAST (Nuclei, OWASP ZAP, ffuf, or combined) in safe baseline mode by default."""
    dast_enabled = settings.ENABLE_DAST_SCAN if enable_dast is None else enable_dast
    if not dast_enabled or not target_url or not target_url.strip():
        return [], []

    try:
        clean_url = validate_repo_url(target_url)
    except UnsafeRepoURLError as exc:
        return [], [f"DAST skipped: {exc}"]

    pref = (dast_tool or settings.DAST_TOOL).strip().lower()
    nuclei_bin = shutil.which("nuclei")
    zap_bin = shutil.which("zap-baseline.py")
    docker_bin = shutil.which("docker")
    ffuf_bin = shutil.which("ffuf")
    zap_available = bool(zap_bin or docker_bin)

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

    if pref == "ffuf":
        if not ffuf_bin:
            return [], ["DAST skipped: ffuf binary not found in PATH"]
        ff, fw = await _run_ffuf(ffuf_bin, clean_url, timeout, exec_fn)
        return ff, [*warnings, *fw]

    if pref in {"both", "all"}:
        if not nuclei_bin and not zap_available and (pref == "both" or not ffuf_bin):
            return [], ["DAST skipped: no supported DAST binary (nuclei/zap/ffuf) found in PATH"]
        all_findings: list[Finding] = []
        if nuclei_bin:
            nf, nw = await _run_nuclei(nuclei_bin, clean_url, active_mode, timeout, exec_fn)
            all_findings.extend(nf)
            warnings.extend(nw)
        else:
            warnings.append("DAST nuclei skipped: nuclei binary not found in PATH")
        if zap_available:
            zf, zw = await _run_zap(zap_bin, docker_bin, clean_url, active_mode, timeout, exec_fn)
            all_findings.extend(zf)
            warnings.extend(zw)
        else:
            warnings.append("DAST zap skipped: neither zap-baseline.py nor docker found in PATH")
        if pref == "all":
            if ffuf_bin:
                ff, fw = await _run_ffuf(ffuf_bin, clean_url, timeout, exec_fn)
                all_findings.extend(ff)
                warnings.extend(fw)
            else:
                warnings.append("DAST ffuf skipped: ffuf binary not found in PATH")
        return all_findings, warnings

    if pref == "nuclei":
        if not nuclei_bin:
            return [], ["DAST skipped: no supported DAST binary (nuclei/zap) found in PATH"]
        nf, nw = await _run_nuclei(nuclei_bin, clean_url, active_mode, timeout, exec_fn)
        return nf, [*warnings, *nw]

    if pref == "zap":
        if not zap_available:
            return [], ["DAST skipped: no supported DAST binary (nuclei/zap) found in PATH"]
        zf, zw = await _run_zap(zap_bin, docker_bin, clean_url, active_mode, timeout, exec_fn)
        return zf, [*warnings, *zw]

    # auto: prefer nuclei (or fallback zap), plus ffuf if available
    if not nuclei_bin and not zap_available and not ffuf_bin:
        return [], ["DAST skipped: no supported DAST binary (nuclei/zap) found in PATH"]
    auto_findings: list[Finding] = []
    if nuclei_bin:
        nf, nw = await _run_nuclei(nuclei_bin, clean_url, active_mode, timeout, exec_fn)
        auto_findings.extend(nf)
        warnings.extend(nw)
    elif zap_available:
        zf, zw = await _run_zap(zap_bin, docker_bin, clean_url, active_mode, timeout, exec_fn)
        auto_findings.extend(zf)
        warnings.extend(zw)
    if ffuf_bin:
        ff, fw = await _run_ffuf(ffuf_bin, clean_url, timeout, exec_fn)
        auto_findings.extend(ff)
        warnings.extend(fw)
    return auto_findings, warnings
