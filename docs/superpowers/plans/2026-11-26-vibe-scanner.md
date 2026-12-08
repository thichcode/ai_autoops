# Vibe-Scanner (Module 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the containerized `vibe-scanner` FastAPI service that scans a Git repository across 4 security/hygiene layers and outputs a client-ready HTML/PDF audit report.

**Architecture:** Single-container FastAPI app (`vibe-scanner/`) using `asyncio` background tasks (bounded by `MAX_CONCURRENT_SCANS=2`) and SQLite job persistence. Three independent scanner modules (`secrets`, `sast_deps`, `baas_probe`) run in parallel on an SSRF-validated clone, feed masked findings into an OpenAI-compatible LLM summarizer (with rule-based fallback), and render Jinja2 HTML + WeasyPrint PDF reports.

**Tech Stack:** Python 3.11, FastAPI, Pydantic v2, httpx, Jinja2, WeasyPrint, pytest, SQLite (`sqlite3`), Docker (`gitleaks`, `trufflehog`, `semgrep`, `trivy`, `git`).

**Spec:** [2026-11-26-vibe-scanner-design.md](file:///d:/pupeteer/ai_ops/docs/superpowers/specs/2026-11-26-vibe-scanner-design.md)

## Global Constraints

- Python 3.11+ with type hints on all public functions and Pydantic v2 models.
- Allowed Git URL schemes: `http://` and `https://` only; reject loopback, link-local, and RFC1918 private IPs (`127.0.0.0/8`, `169.254.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`).
- Subprocess tool timeout: `SCAN_TOOL_TIMEOUT_SECONDS=180` per scanner tool; one tool failing/timing out logs a warning and never aborts the whole scan.
- All detected secret values MUST be masked (`abcd...wxyz`) before persistence or LLM submission.
- Temporary cloned repo (`/tmp/vibe-scans/{scan_id}`) MUST be deleted in a `finally` block after report generation.
- `BaaS` probe MUST be strictly read-only (`GET` only, `?limit=1`).

## Review Focus

- **Git URL with embedded credentials or invalid/unresolvable DNS:** `validate_repo_url` must handle hostnames that fail DNS resolution or resolve to multiple IPs (reject if *any* resolved IP is private/reserved) without crashing with unhandled `socket.gaierror`.
- **Malformed/empty CLI tool JSON output:** `gitleaks`, `trufflehog`, `semgrep`, or `trivy` exiting non-zero or emitting empty/corrupted stdout must produce a warning rather than crashing the scanner.
- **TruffleHog NDJSON output:** `trufflehog --json` emits newline-delimited JSON objects (one per line), not a JSON array; parser must handle both empty output and multi-line NDJSON.
- **Registry rate limits or timeouts in Hallucination Checker:** NPM/PyPI HTTP timeouts or `429`/`5xx` must not falsely flag legitimate packages as hallucinated (`404`); only explicit `404` or `created < 30 days` triggers a finding.
- **WeasyPrint missing system libs in local Windows/test env:** `render_pdf` should cleanly raise/wrap or allow mocking in unit tests while working in the Linux Dockerfile.

---

### Task 1: Project Scaffolding, Config, Models, and SQLite Store

**Files:**
- Create: `vibe-scanner/requirements.txt`
- Create: `vibe-scanner/.env.example`
- Create: `vibe-scanner/app/__init__.py`
- Create: `vibe-scanner/app/config.py`
- Create: `vibe-scanner/app/models.py`
- Create: `vibe-scanner/app/store.py`
- Create: `vibe-scanner/tests/__init__.py`
- Create: `vibe-scanner/tests/test_store.py`

**Interfaces:**
- Produces:
  - `Settings` in `app/config.py` (`get_settings() -> Settings`)
  - `Severity` (`CRITICAL`, `HIGH`, `MEDIUM`), `Finding`, `ScanStatus`, `ScanRequest`, `ScanJob`, `AuditSummary` in `app/models.py`
  - `ScanStore(db_path: Path)` with `init_db()`, `create_job(job: ScanJob) -> None`, `get_job(scan_id: str) -> ScanJob | None`, `update_job(job: ScanJob) -> None`

- [ ] **Step 1: Write the failing test**

```python
# vibe-scanner/tests/test_store.py
from pathlib import Path
from app.models import Finding, ScanJob, ScanStatus, Severity
from app.store import ScanStore


def test_store_crud_and_findings_roundtrip(tmp_path: Path) -> None:
    store = ScanStore(tmp_path / "scans.db")
    store.init_db()
    job = ScanJob(
        scan_id="scan-123",
        repo_url="https://github.com/example/app",
        status=ScanStatus.QUEUED,
        findings=[
            Finding(
                layer="secrets",
                severity=Severity.CRITICAL,
                title="Exposed OpenAI Key",
                file_path=".env",
                line=1,
                evidence="sk-p...wxyz",
                remediation="Rotate key immediately.",
            )
        ],
    )
    store.create_job(job)
    loaded = store.get_job("scan-123")
    assert loaded is not None
    assert loaded.scan_id == "scan-123"
    assert loaded.status == ScanStatus.QUEUED
    assert len(loaded.findings) == 1
    assert loaded.findings[0].severity == Severity.CRITICAL

    loaded.status = ScanStatus.COMPLETED
    loaded.warnings.append("trivy timed out")
    store.update_job(loaded)
    updated = store.get_job("scan-123")
    assert updated is not None
    assert updated.status == ScanStatus.COMPLETED
    assert updated.warnings == ["trivy timed out"]
    assert store.get_job("missing") is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest vibe-scanner/tests/test_store.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app'`

- [ ] **Step 3: Create `requirements.txt`, `.env.example`, `app/config.py`, `app/models.py`, and `app/store.py`**

Implement `Settings` (`pydantic_settings.BaseSettings` with `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`, `SCAN_TOOL_TIMEOUT_SECONDS=180`, `MAX_CONCURRENT_SCANS=2`, `DATA_DIR=Path("data")`, `TEMP_SCAN_DIR=Path("/tmp/vibe-scans")`), Pydantic models (`Severity`, `ScanStatus`, `Finding`, `ScanRequest`, `AuditSummary`, `ScanJob`), and `ScanStore` using `sqlite3` JSON serialization.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest vibe-scanner/tests/test_store.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/
git commit -m "feat(vibe-scanner): add config, models, and SQLite scan store"
```

---

### Task 2: SSRF-Safe Git URL Validation & Clone Utility

**Files:**
- Create: `vibe-scanner/app/git_utils.py`
- Create: `vibe-scanner/tests/test_git_utils.py`

**Interfaces:**
- Consumes: `Settings`
- Produces:
  - `UnsafeRepoURLError(ValueError)`
  - `validate_repo_url(repo_url: str) -> str`
  - `clone_repo(repo_url: str, dest_dir: Path, git_token: str | None = None, timeout: int = 180) -> Path`

- [ ] **Step 1: Write the failing test**

```python
# vibe-scanner/tests/test_git_utils.py
import socket
import pytest
from app.git_utils import UnsafeRepoURLError, validate_repo_url


@pytest.mark.parametrize("bad_url", [
    "file:///etc/passwd",
    "ssh://git@github.com/org/repo.git",
    "http://127.0.0.1/repo.git",
    "https://169.254.169.254/latest/meta-data",
    "http://10.0.0.5/org/repo",
    "http://192.168.1.10/org/repo",
    "http://[::1]/repo",
])
def test_validate_repo_url_rejects_unsafe_urls(bad_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, *args, **kwargs):
        ip_map = {
            "127.0.0.1": "127.0.0.1",
            "169.254.169.254": "169.254.169.254",
            "10.0.0.5": "10.0.0.5",
            "192.168.1.10": "192.168.1.10",
            "::1": "::1",
        }
        ip = ip_map.get(host, "93.184.216.34")
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (ip, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(UnsafeRepoURLError):
        validate_repo_url(bad_url)


def test_validate_repo_url_handles_dns_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_dns(*args, **kwargs):
        raise socket.gaierror("DNS failed")

    monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
    with pytest.raises(UnsafeRepoURLError):
        validate_repo_url("https://nonexistent.invalid/org/repo.git")


def test_validate_repo_url_accepts_public_https(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("140.82.121.4", 0))],
    )
    assert validate_repo_url("https://github.com/org/repo.git") == "https://github.com/org/repo.git"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest vibe-scanner/tests/test_git_utils.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.git_utils'`

- [ ] **Step 3: Implement `validate_repo_url` and `clone_repo` in `vibe-scanner/app/git_utils.py`**

Validate scheme (`http`/`https`), resolve host via `socket.getaddrinfo`, reject if any IP is `is_private`, `is_loopback`, `is_link_local`, `is_reserved`, or `is_multicast`, or if DNS fails. `clone_repo` injects `oauth2:<token>@` safely for HTTPS clones without logging the token and runs `git clone` with `GIT_TERMINAL_PROMPT=0`.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest vibe-scanner/tests/test_git_utils.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/app/git_utils.py vibe-scanner/tests/test_git_utils.py
git commit -m "feat(vibe-scanner): add SSRF-safe git URL validation and clone helper"
```

---

### Task 3: Layer 1 Scanner — Secrets & Frontend Exposure (`secrets.py`)

**Files:**
- Create: `vibe-scanner/app/scanners/__init__.py`
- Create: `vibe-scanner/app/scanners/secrets.py`
- Create: `vibe-scanner/tests/test_secrets.py`

**Interfaces:**
- Consumes: `Finding`, `Severity`
- Produces:
  - `mask_secret(value: str) -> str`
  - `scan_secrets(repo_path: Path, timeout: int = 180) -> tuple[list[Finding], list[str]]` (returns `(findings, warnings)`)

- [ ] **Step 1: Write the failing test**

```python
# vibe-scanner/tests/test_secrets.py
import json
from pathlib import Path
import pytest
from app.models import Severity
from app.scanners.secrets import mask_secret, scan_secrets


def test_mask_secret() -> None:
    assert mask_secret("sk-proj-1234567890abcdef") == "sk-p...cdef"
    assert mask_secret("short") == "***"


def test_scan_secrets_detects_frontend_env_leak_and_parses_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env.local").write_text("NEXT_PUBLIC_OPENAI_API_KEY=sk-proj-secret1234567890\n")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "config.ts").write_text('export const k = process.env.VITE_STRIPE_SECRET_KEY;\n')

    gitleaks_out = json.dumps([
        {
            "RuleID": "generic-api-key",
            "Description": "Generic API Key",
            "File": "old.env",
            "StartLine": 3,
            "Secret": "ghp_1234567890abcdefghij",
            "Commit": "abc1234",
        }
    ])
    trufflehog_out = json.dumps({
        "DetectorName": "OpenAI",
        "Raw": "sk-live-9876543210fedcba",
        "SourceMetadata": {"Data": {"Git": {"file": "index.js", "line": 12}}},
    }) + "\n"

    async def fake_run_cmd(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        if cmd[0] == "gitleaks":
            return (1, gitleaks_out, "")
        if cmd[0] == "trufflehog":
            return (0, trufflehog_out, "")
        return (0, "", "")

    monkeypatch.setattr("app.scanners.secrets._run_command", fake_run_cmd)
    import asyncio
    findings, warnings = asyncio.run(scan_secrets(tmp_path, timeout=30))

    assert warnings == []
    assert any(f.severity == Severity.CRITICAL and "NEXT_PUBLIC_OPENAI_API_KEY" in f.title for f in findings)
    assert any("sk-p...7890" in f.evidence for f in findings)
    assert all("secret1234567890" not in f.evidence for f in findings)
    assert any(f.layer == "secrets" and "ghp_...ghij" in f.evidence for f in findings)
    assert any(f.layer == "secrets" and "sk-l...dcba" in f.evidence for f in findings)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest vibe-scanner/tests/test_secrets.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.scanners'`

- [ ] **Step 3: Implement `mask_secret` and `scan_secrets` in `vibe-scanner/app/scanners/secrets.py`**

Implement `mask_secret`, async `_run_command` with `asyncio.wait_for(..., timeout)`, `gitleaks` JSON parser, `trufflehog` NDJSON parser (handling empty/malformed lines gracefully with warnings), and static scanner for `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` with sensitive keywords/prefixes.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest vibe-scanner/tests/test_secrets.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/app/scanners/ vibe-scanner/tests/test_secrets.py
git commit -m "feat(vibe-scanner): add Layer 1 secrets and frontend env leak scanner"
```

---

### Task 4: Layer 2 Scanner — SAST, Trivy CVEs & Package Hallucination (`sast_deps.py`)

**Files:**
- Create: `vibe-scanner/app/scanners/sast_deps.py`
- Create: `vibe-scanner/tests/test_sast_deps.py`

**Interfaces:**
- Consumes: `Finding`, `Severity`
- Produces:
  - `scan_sast_and_deps(repo_path: Path, timeout: int = 180) -> tuple[list[Finding], list[str]]`

- [ ] **Step 1: Write the failing test**

```python
# vibe-scanner/tests/test_sast_deps.py
import asyncio
import json
from datetime import datetime, timezone, timedelta
from pathlib import Path
import httpx
import pytest
from app.models import Severity
from app.scanners.sast_deps import scan_sast_and_deps


def test_scan_sast_and_hallucinated_packages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"ghost-ai-pkg": "^1.0.0", "express": "^4.18.0"}}))
    (tmp_path / "requirements.txt").write_text("totally-fake-pypkg==0.1.0\nfastapi==0.110.0\n")

    semgrep_out = json.dumps({
        "results": [{
            "check_id": "javascript.express.security.audit.xss",
            "path": "app.js",
            "start": {"line": 10},
            "extra": {"severity": "ERROR", "message": "Reflected XSS"},
        }]
    })
    trivy_out = json.dumps({
        "Results": [{
            "Target": "package-lock.json",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2024-0001",
                "PkgName": "express",
                "Severity": "HIGH",
                "Title": "Prototype Pollution",
            }],
        }]
    })

    async def fake_run_cmd(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        if cmd[0] == "semgrep":
            return (0, semgrep_out, "")
        if cmd[0] == "trivy":
            return (0, trivy_out, "")
        return (0, "", "")

    old_date = (datetime.now(timezone.utc) - timedelta(days=365)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "ghost-ai-pkg" in url or "totally-fake-pypkg" in url:
            return httpx.Response(404)
        if "registry.npmjs.org/express" in url:
            return httpx.Response(200, json={"time": {"created": old_date}})
        if "pypi.org/pypi/fastapi/json" in url:
            return httpx.Response(200, json={"releases": {"0.110.0": [{"upload_time_iso_8601": old_date}]}})
        return httpx.Response(429)

    monkeypatch.setattr("app.scanners.sast_deps._run_command", fake_run_cmd)
    transport = httpx.MockTransport(handler)
    findings, warnings = asyncio.run(scan_sast_and_deps(tmp_path, timeout=30, http_transport=transport))

    assert warnings == []
    assert any(f.severity == Severity.CRITICAL and "ghost-ai-pkg" in f.title for f in findings)
    assert any(f.severity == Severity.CRITICAL and "totally-fake-pypkg" in f.title for f in findings)
    assert any("CVE-2024-0001" in f.title for f in findings)
    assert any("xss" in f.title for f in findings)
    assert not any("429" in f.title for f in findings)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest vibe-scanner/tests/test_sast_deps.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.scanners.sast_deps'`

- [ ] **Step 3: Implement `scan_sast_and_deps` in `vibe-scanner/app/scanners/sast_deps.py`**

Parse `semgrep` JSON, `trivy fs` JSON, and check `package.json`, `requirements.txt`, `pyproject.toml` dependencies against NPM/PyPI via `httpx.AsyncClient` (accepting optional `http_transport` for testing). Flag `404` as `CRITICAL` hallucination risk and `< 30 days` created as `HIGH` supply-chain risk; ignore `429`/`5xx`/timeouts with a warning.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest vibe-scanner/tests/test_sast_deps.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/app/scanners/sast_deps.py vibe-scanner/tests/test_sast_deps.py
git commit -m "feat(vibe-scanner): add Layer 2 SAST, Trivy, and package hallucination scanner"
```

---

### Task 5: Layer 3 Scanner — Read-Only BaaS Exposure Probe (`baas_probe.py`)

**Files:**
- Create: `vibe-scanner/app/scanners/baas_probe.py`
- Create: `vibe-scanner/tests/test_baas_probe.py`

**Interfaces:**
- Consumes: `Finding`, `Severity`
- Produces:
  - `probe_baas(repo_path: Path, http_transport: httpx.AsyncBaseTransport | None = None) -> tuple[list[Finding], list[str]]`

- [ ] **Step 1: Write the failing test**

```python
# vibe-scanner/tests/test_baas_probe.py
import asyncio
from pathlib import Path
import httpx
from app.models import Severity
from app.scanners.baas_probe import probe_baas


def test_probe_baas_detects_exposed_supabase_table(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(
        "NEXT_PUBLIC_SUPABASE_URL=https://demo123.supabase.co\n"
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake.sig\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        if request.url.path == "/rest/v1/":
            return httpx.Response(200, json={"paths": {"/users": {}, "/orders": {}}})
        if request.url.path == "/rest/v1/users":
            return httpx.Response(200, json=[{"id": 1, "email": "a@b.com"}])
        if request.url.path == "/rest/v1/orders":
            return httpx.Response(401, json={"message": "RLS enabled"})
        return httpx.Response(404)

    findings, warnings = asyncio.run(probe_baas(tmp_path, http_transport=httpx.MockTransport(handler)))
    assert warnings == []
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert "users" in findings[0].title
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest vibe-scanner/tests/test_baas_probe.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.scanners.baas_probe'`

- [ ] **Step 3: Implement `probe_baas` in `vibe-scanner/app/scanners/baas_probe.py`**

Extract `SUPABASE_URL` + `ANON_KEY` from `.env*` and source files, query `GET /rest/v1/` OpenAPI paths, and probe up to 15 tables with `GET /rest/v1/<table>?limit=1`. Flag HTTP 200 responses with non-empty JSON array as `CRITICAL` (RLS disabled / public read exposure).

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest vibe-scanner/tests/test_baas_probe.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/app/scanners/baas_probe.py vibe-scanner/tests/test_baas_probe.py
git commit -m "feat(vibe-scanner): add Layer 3 read-only BaaS exposure probe"
```

---

### Task 6: AI Red-Team Summarizer & HTML/PDF Report Renderer

**Files:**
- Create: `vibe-scanner/app/ai_summarizer.py`
- Create: `vibe-scanner/app/report.py`
- Create: `vibe-scanner/templates/report.html`
- Create: `vibe-scanner/tests/test_ai_summarizer.py`

**Interfaces:**
- Consumes: `Settings`, `Finding`, `AuditSummary`, `ScanJob`
- Produces:
  - `summarize_findings(findings: list[Finding], settings: Settings, http_transport: httpx.AsyncBaseTransport | None = None) -> tuple[AuditSummary, list[str]]`
  - `render_report_html(job: ScanJob) -> str`
  - `render_report_pdf(html: str, output_path: Path) -> Path`

- [ ] **Step 1: Write the failing test**

```python
# vibe-scanner/tests/test_ai_summarizer.py
import asyncio
import json
from pathlib import Path
import httpx
from app.ai_summarizer import summarize_findings
from app.config import Settings
from app.models import Finding, ScanJob, ScanStatus, Severity
from app.report import render_report_html


def test_summarizer_calls_llm_and_falls_back_on_error() -> None:
    findings = [
        Finding(
            layer="secrets",
            severity=Severity.CRITICAL,
            title="Exposed Key",
            file_path=".env",
            line=1,
            evidence="sk-p...wxyz",
            remediation="Rotate key",
        )
    ]
    settings = Settings(LLM_BASE_URL="https://llm.local/v1", LLM_API_KEY="test-key", LLM_MODEL="gpt-4o-mini")

    def ok_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert "sk-p...wxyz" in json.dumps(body)
        return httpx.Response(200, json={
            "choices": [{
                "message": {
                    "content": json.dumps({
                        "executive_summary": "Phát hiện 1 lỗ hổng nghiêm trọng.",
                        "business_risks": ["Kẻ tấn công có thể rút cạn hạn mức API."],
                        "recommended_next_steps": ["Thu hồi key và triển khai AI Cost-Guard."],
                    })
                }
            }]
        })

    summary, warnings = asyncio.run(summarize_findings(findings, settings, http_transport=httpx.MockTransport(ok_handler)))
    assert warnings == []
    assert "nghiêm trọng" in summary.executive_summary

    def fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    fb_summary, fb_warnings = asyncio.run(summarize_findings(findings, settings, http_transport=httpx.MockTransport(fail_handler)))
    assert len(fb_warnings) == 1
    assert fb_summary.critical_count == 1


def test_render_report_html() -> None:
    job = ScanJob(scan_id="s1", repo_url="https://github.com/org/app", status=ScanStatus.COMPLETED)
    html = render_report_html(job)
    assert "Vibe-Audit Kit" in html
    assert "https://github.com/org/app" in html
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest vibe-scanner/tests/test_ai_summarizer.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.ai_summarizer'`

- [ ] **Step 3: Implement `ai_summarizer.py`, `report.py`, and `templates/report.html`**

`summarize_findings` calls `{LLM_BASE_URL}/chat/completions` with JSON response instructions and falls back to deterministic Vietnamese summary counts/copy on any error or missing config. `report.py` renders `templates/report.html` with Jinja2 and exports PDF via `weasyprint.HTML(string=html).write_pdf(output_path)`.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest vibe-scanner/tests/test_ai_summarizer.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/app/ai_summarizer.py vibe-scanner/app/report.py vibe-scanner/templates/ vibe-scanner/tests/test_ai_summarizer.py
git commit -m "feat(vibe-scanner): add AI Red-Team summarizer and HTML/PDF report renderer"
```

---

### Task 7: Orchestrator, FastAPI Endpoints, Dockerfile & Compose

**Files:**
- Create: `vibe-scanner/app/orchestrator.py`
- Create: `vibe-scanner/app/main.py`
- Create: `vibe-scanner/Dockerfile`
- Create: `vibe-scanner/docker-compose.yml`
- Create: `vibe-scanner/tests/test_api.py`

**Interfaces:**
- Consumes: `Settings`, `ScanStore`, `validate_repo_url`, `clone_repo`, `scan_secrets`, `scan_sast_and_deps`, `probe_baas`, `summarize_findings`, `render_report_html`, `render_report_pdf`
- Produces:
  - `run_scan_job(scan_id: str, repo_url: str, git_token: str | None, store: ScanStore, settings: Settings) -> None`
  - FastAPI `app` in `app/main.py`

- [ ] **Step 1: Write the failing test**

```python
# vibe-scanner/tests/test_api.py
from pathlib import Path
from fastapi.testclient import TestClient
import pytest
from app.main import create_app
from app.config import Settings


def test_api_scan_lifecycle_and_health(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = Settings(DATA_DIR=tmp_path / "data", TEMP_SCAN_DIR=tmp_path / "tmp")
    monkeypatch.setattr("app.main.validate_repo_url", lambda url: url)

    async def fake_run_scan(scan_id, repo_url, git_token, store, settings):
        job = store.get_job(scan_id)
        assert job is not None
        report_dir = settings.DATA_DIR / "reports" / scan_id
        report_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / "report.html").write_text("<html><body>OK</body></html>")
        (report_dir / "report.pdf").write_bytes(b"%PDF-1.4 fake")
        job.status = "completed"
        store.update_job(job)

    monkeypatch.setattr("app.main.run_scan_job", fake_run_scan)
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        resp = client.post("/api/v1/scans", json={"repo_url": "https://github.com/org/repo"})
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]
        assert client.get(f"/api/v1/scans/{scan_id}").json()["status"] == "completed"
        assert client.get(f"/api/v1/scans/{scan_id}/report.html").status_code == 200
        assert client.get(f"/api/v1/scans/{scan_id}/report.pdf").status_code == 200
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest vibe-scanner/tests/test_api.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.main'`

- [ ] **Step 3: Implement `orchestrator.py`, `main.py`, `Dockerfile`, and `docker-compose.yml`**

`run_scan_job` clones the repo, runs `scan_secrets`, `scan_sast_and_deps`, and `probe_baas` concurrently via `asyncio.gather`, runs `summarize_findings`, renders HTML + PDF, updates `ScanStore`, and removes `/tmp/vibe-scans/{scan_id}` in `finally`. `Dockerfile` installs `git`, `gitleaks`, `trufflehog`, `semgrep`, `trivy`, and WeasyPrint system deps.

- [ ] **Step 4: Run full test suite**

Run: `pytest vibe-scanner/tests -v`
Expected: All tests PASS

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/
git commit -m "feat(vibe-scanner): add orchestrator, FastAPI endpoints, and Docker packaging"
```
