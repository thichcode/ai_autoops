import asyncio
import json
import os
import re
import tempfile
from pathlib import Path
from app.models import Finding, Severity
from app.scanners.runner import run_command as _run_command

_FRONTEND_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "REACT_APP_")
_SENSITIVE_KEYWORDS = ("SECRET", "OPENAI", "STRIPE", "SERVICE_ROLE", "PRIVATE", "API_KEY", "TOKEN", "AWS_")
_ENV_ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+)?((?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]+)\s*=\s*['\"]?([^\s'\"]+)['\"]?",
    re.MULTILINE,
)
_SRC_REF_RE = re.compile(r"\b((?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]+)\b")
_SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "__pycache__", ".venv"}
_TEST_DIR_PARTS = {"test", "tests", "__tests__", "e2e", "fixtures", "mocks", "testdata"}
_TEST_FILE_RE = re.compile(r"(?:^test_|_test\.[^.]+$|\.test\.[^.]+$|\.spec\.[^.]+$)", re.IGNORECASE)


def _is_test_path(file_path: str) -> bool:
    norm = file_path.replace("\\", "/")
    parts = [p.lower() for p in norm.split("/") if p]
    if any(p in _TEST_DIR_PARTS for p in parts[:-1]):
        return True
    filename = parts[-1] if parts else ""
    return bool(_TEST_FILE_RE.search(filename))


def mask_secret(value: str) -> str:
    """Mask a secret value so only first 4 and last 4 characters remain."""
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "***"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def _is_sensitive_var(name: str) -> bool:
    upper = name.upper()
    return any(kw in upper for kw in _SENSITIVE_KEYWORDS)


def _scan_frontend_exposures(repo_path: Path) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for path in repo_path.rglob("*"):
        if not path.is_file() or any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.stat().st_size > 1_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        rel_path = str(path.relative_to(repo_path))
        if _is_test_path(rel_path):
            continue
        if path.name.startswith(".env"):
            for match in _ENV_ASSIGN_RE.finditer(text):
                var_name, raw_val = match.group(1), match.group(2)
                if _is_sensitive_var(var_name) and (rel_path, var_name) not in seen:
                    seen.add((rel_path, var_name))
                    line_no = text[: match.start()].count("\n") + 1
                    findings.append(
                        Finding(
                            layer="secrets",
                            severity=Severity.CRITICAL,
                            title=f"Frontend env leak: {var_name}",
                            file_path=rel_path,
                            line=line_no,
                            evidence=f"{var_name}={mask_secret(raw_val)}",
                            remediation="Move this secret to server-side env vars without NEXT_PUBLIC_/VITE_/REACT_APP_ prefix and rotate the key.",
                        )
                    )
        elif path.suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte"}:
            for match in _SRC_REF_RE.finditer(text):
                var_name = match.group(1)
                if _is_sensitive_var(var_name) and (rel_path, var_name) not in seen:
                    seen.add((rel_path, var_name))
                    line_no = text[: match.start()].count("\n") + 1
                    findings.append(
                        Finding(
                            layer="secrets",
                            severity=Severity.HIGH,
                            title=f"Sensitive client-side env reference: {var_name}",
                            file_path=rel_path,
                            line=line_no,
                            evidence=var_name,
                            remediation="Verify this variable is never bundled into client JavaScript.",
                        )
                    )
    return findings


def _parse_gitleaks(stdout: str, warnings: list[str]) -> list[Finding]:
    if not stdout.strip():
        return []
    try:
        items = json.loads(stdout)
    except json.JSONDecodeError:
        warnings.append("gitleaks produced invalid JSON output")
        return []
    if not isinstance(items, list):
        return []

    findings: list[Finding] = []
    for item in items:
        file_path = str(item.get("File", ""))
        if _is_test_path(file_path):
            continue
        secret = str(item.get("Secret", ""))
        rule_id = item.get("RuleID", "secret")
        commit = str(item.get("Commit", ""))[:7]
        findings.append(
            Finding(
                layer="secrets",
                severity=Severity.CRITICAL,
                title=f"Git history secret ({rule_id})",
                file_path=file_path,
                line=item.get("StartLine"),
                evidence=f"{mask_secret(secret)} (commit {commit})" if commit else mask_secret(secret),
                remediation="Revoke and rotate the exposed credential, then purge it from git history.",
            )
        )
    return findings


def _parse_trufflehog(stdout: str, warnings: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            warnings.append("trufflehog emitted a malformed NDJSON line")
            continue
        raw = str(item.get("Raw", ""))
        detector = item.get("DetectorName", "Unknown")
        verified = bool(item.get("Verified", False))
        if detector == "URI" and (not verified or "@" not in raw):
            continue
        git_meta = item.get("SourceMetadata", {}).get("Data", {}).get("Git", {})
        file_path = str(git_meta.get("file", ""))
        if not verified and _is_test_path(file_path):
            continue
        findings.append(
            Finding(
                layer="secrets",
                severity=Severity.CRITICAL if verified else Severity.HIGH,
                title=f"TruffleHog secret ({detector})",
                file_path=file_path,
                line=git_meta.get("line"),
                evidence=mask_secret(raw),
                remediation="Revoke and rotate the exposed credential immediately.",
            )
        )
    return findings


async def scan_secrets(repo_path: Path, timeout: int = 180) -> tuple[list[Finding], list[str]]:
    """Run Gitleaks, TruffleHog, and frontend env exposure checks."""
    warnings: list[str] = []
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        gl_report_path = Path(tf.name)

    gitleaks_cmd = [
        "gitleaks",
        "detect",
        "--source",
        str(repo_path),
        "--report-format",
        "json",
        "--report-path",
        str(gl_report_path),
    ]
    trufflehog_cmd = ["trufflehog", "git", f"file://{repo_path}", "--json", "--no-update"]

    try:
        (gl_rc, gl_out, gl_err), (th_rc, th_out, th_err) = await asyncio.gather(
            _run_command(gitleaks_cmd, timeout),
            _run_command(trufflehog_cmd, timeout),
        )

        findings = _scan_frontend_exposures(repo_path)

        if gl_rc in (0, 1):
            report_text = gl_report_path.read_text(encoding="utf-8", errors="ignore") if gl_report_path.is_file() else ""
            findings.extend(_parse_gitleaks(report_text or gl_out, warnings))
        else:
            warnings.append(f"gitleaks failed (exit {gl_rc}): {gl_err.strip()[:200]}")

        if th_rc in (0, 183):
            findings.extend(_parse_trufflehog(th_out, warnings))
        else:
            warnings.append(f"trufflehog failed (exit {th_rc}): {th_err.strip()[:200]}")

        return findings, warnings
    finally:
        if gl_report_path.exists():
            os.unlink(gl_report_path)
