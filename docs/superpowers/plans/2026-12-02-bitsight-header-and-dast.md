# BitSight-Standard HTTP Header Audit & Automated DAST Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add BitSight-standard HTTP security header & web posture auditing (with A–F grading) and safe-by-default automated DAST (`nuclei` / `zap`) to `vibe-scanner`.

**Architecture:** Extend `web_probe.py` to evaluate 8 BitSight HTTP security headers, cookie flags, CORS, version disclosure, HTTP→HTTPS redirect, and safe read-only exposed paths while returning a `WebPostureSummary`. Add a separate `dast_scanner.py` module for baseline/passive DAST (and allowlisted opt-in active DAST), then wire both into `config.py`, `models.py`, `gate.py`, `orchestrator.py`, and `templates/report.html`.

**Tech Stack:** Python 3.11, FastAPI, Pydantic v2, httpx (`MockTransport` for tests), Jinja2, pytest, pytest-asyncio.

**Spec:** `docs/superpowers/specs/2026-12-02-bitsight-header-and-dast-design.md`

## Global Constraints

- Safe by default: `ENABLE_DAST_SCAN=False` and `ENABLE_ACTIVE_DAST=False` by default.
- Active DAST requires BOTH `ENABLE_ACTIVE_DAST=True` AND `hostname` in `DAST_ALLOWLIST_HOSTS`.
- SSRF guard: all URLs must pass `validate_repo_url(target_url)` before network or DAST calls.
- BitSight header findings use `layer="web-headers"` and `WEB-HDR-001` (`blocking=False` in `STANDARD`/`FAST`).
- Critical/High web posture (`layer="web"`) and DAST (`layer="dast"`, `WEB-DAST-001`) findings block the release gate.
- All pure-Python exposed path probes must be read-only `GET` with `follow_redirects=False` and content-signature verification (no SPA 200 HTML false positives).

## Review Focus

- **SPA 200 HTML fallback on `/.env` or `/.git/HEAD`**: returning `200 OK` with `<!doctype html>` must NOT trigger a `CRITICAL` exposed-secret finding.
- **CSP `frame-ancestors` satisfying `X-Frame-Options`**: a response with `Content-Security-Policy: frame-ancestors 'none'` and no `X-Frame-Options` must pass frame-protection without deducting `X-Frame-Options` points.
- **Active DAST without allowlisted host**: setting `ENABLE_ACTIVE_DAST=True` with an empty or non-matching `DAST_ALLOWLIST_HOSTS` must block active mode, emit a warning, and fall back to baseline/passive mode.
- **Missing DAST binaries (`nuclei`/`zap`)**: when `ENABLE_DAST_SCAN=True` and neither binary is in `PATH`, `scan_dast` must return `([], ["DAST skipped: ..."])` and `orchestrator.py` must mark `ToolStatus` as `skipped` (not `error`).
- **`Set-Cookie` case-insensitivity and multiple cookies**: multiple `Set-Cookie` headers with mixed-case attributes (`HttpOnly`, `httponly`, `SameSite=Lax`) must be parsed individually without crashing or false positives.

---

### Task 1: Models & Settings (`models.py`, `config.py`)

**Files:**
- Modify: `vibe-scanner/app/models.py`
- Modify: `vibe-scanner/app/config.py`
- Test: `vibe-scanner/tests/test_gate_and_web.py`

**Interfaces:**
- Produces:
  - `HeaderCheckResult(header: str, status: str, observed: str = "", recommendation: str = "", weight: int = 0, deduction: int = 0)`
  - `WebPostureSummary(target_url: str, score: int = 100, grade: str = "A", https_enforced: bool = False, headers_passed: int = 0, headers_total: int = 0, header_checks: list[HeaderCheckResult] = ...)`
  - `ScanJob.web_posture: WebPostureSummary | None = None`
  - `Settings` fields: `ENABLE_DAST_SCAN: bool = False`, `ENABLE_ACTIVE_DAST: bool = False`, `DAST_ALLOWLIST_HOSTS: str = ""`, `DAST_TOOL: str = "auto"`, `DAST_TIMEOUT_SECONDS: int = 300`

- [ ] **Step 1: Write the failing test**

Add to `vibe-scanner/tests/test_gate_and_web.py`:
```python
def test_web_posture_models_and_dast_settings_defaults() -> None:
    from app.models import HeaderCheckResult, ScanJob, WebPostureSummary

    hc = HeaderCheckResult(header="Strict-Transport-Security", status="pass", weight=20, deduction=0)
    wp = WebPostureSummary(
        target_url="https://example.com",
        score=95,
        grade="A",
        https_enforced=True,
        headers_passed=7,
        headers_total=8,
        header_checks=[hc],
    )
    job = ScanJob(scan_id="s1", repo_url="https://github.com/org/repo", web_posture=wp)
    assert job.web_posture is not None
    assert job.web_posture.grade == "A"

    s = Settings()
    assert s.ENABLE_DAST_SCAN is False
    assert s.ENABLE_ACTIVE_DAST is False
    assert s.DAST_ALLOWLIST_HOSTS == ""
    assert s.DAST_TOOL == "auto"
    assert s.DAST_TIMEOUT_SECONDS == 300
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd vibe-scanner && pytest tests/test_gate_and_web.py::test_web_posture_models_and_dast_settings_defaults -v`
Expected: FAIL with `ImportError: cannot import name 'HeaderCheckResult'`

- [ ] **Step 3: Implement models in `vibe-scanner/app/models.py` and settings in `vibe-scanner/app/config.py`**

Add `HeaderCheckResult`, `WebPostureSummary`, and `ScanJob.web_posture: WebPostureSummary | None = None` to `vibe-scanner/app/models.py`. Add the 5 DAST fields and env var parsing to `Settings` and `get_settings()` in `vibe-scanner/app/config.py`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd vibe-scanner && pytest tests/test_gate_and_web.py::test_web_posture_models_and_dast_settings_defaults -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/app/models.py vibe-scanner/app/config.py vibe-scanner/tests/test_gate_and_web.py
git commit -m "feat(vibe-scanner): add WebPostureSummary models and DAST config settings"
```

---

### Task 2: BitSight Header Audit & Pure-Python Web Posture (`web_probe.py`)

**Files:**
- Modify: `vibe-scanner/app/scanners/web_probe.py`
- Modify: `vibe-scanner/tests/test_gate_and_web.py:44-54`

**Interfaces:**
- Consumes: `HeaderCheckResult`, `WebPostureSummary` from `app.models`
- Produces:
  - `async def probe_web_target(target_url: str | None, timeout: float = 8.0, http_transport: httpx.AsyncBaseTransport | None = None) -> tuple[list[Finding], list[str], WebPostureSummary | None]`

- [ ] **Step 1: Update existing test & write failing BitSight/posture tests**

In `vibe-scanner/tests/test_gate_and_web.py`:
1. Update `test_probe_web_target_detects_missing_headers` to unpack 3 values: `findings, warnings, posture = await probe_web_target(...)`.
2. Add tests:
   - `test_bitsight_headers_grade_a_with_csp_frame_ancestors`: returns all 8 BitSight headers (omitting `X-Frame-Options` when CSP has `frame-ancestors 'none'`) → `posture.grade == "A"`, `posture.score == 100`, `0` `web-headers` findings.
   - `test_bitsight_headers_weak_hsts_csp_cookies_cors_and_server_leak`: weak `max-age=60`, CSP with `'unsafe-inline'`, `Server: nginx/1.22.1`, `Set-Cookie: session=abc; Path=/`, `Access-Control-Allow-Origin: *` + `Access-Control-Allow-Credentials: true` → verifies `web-headers` findings, `HIGH` cookie/CORS findings in `layer="web"`, and grade `< "B"`.
   - `test_safe_exposed_paths_distinguishes_real_leak_from_spa_html`: `/.env` returning `DB_PASSWORD=secret` emits `CRITICAL`; `/.env` returning `<!doctype html><html></html>` emits `0` `CRITICAL` findings.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd vibe-scanner && pytest tests/test_gate_and_web.py -k "bitsight or safe_exposed_paths or missing_headers" -v`
Expected: FAIL (unpacking 2 vs 3 values / missing BitSight logic)

- [ ] **Step 3: Implement BitSight header evaluator, posture checks, and grading in `vibe-scanner/app/scanners/web_probe.py`**

Implement:
- `_evaluate_bitsight_headers(headers_low: dict[str, str], is_https: bool, target_url: str) -> tuple[list[Finding], list[HeaderCheckResult], int]` checking all 8 headers per Spec §5.1 (including `CSP frame-ancestors` satisfying `X-Frame-Options`, HSTS `max-age >= 31536000`, CSP `'unsafe-inline'`/`'unsafe-eval'`/wildcard checks, `Server`/`X-Powered-By` version disclosure).
- `_check_cookies(raw_cookies: list[str], is_https: bool, target_url: str) -> tuple[list[Finding], int]` handling multiple `Set-Cookie` headers case-insensitively.
- `_check_cors_and_redirect_and_paths(client: httpx.AsyncClient, clean_url: str, parsed: ParseResult) -> list[Finding]` checking CORS (`Origin: https://evil.example`), HTTP→HTTPS redirect (when `https://` on default port), and safe `GET` probes (`/.env`, `/.git/HEAD`, `/actuator/env`, `/swagger-ui.html`, `/phpinfo.php`) with strict content-signature matching.
- Score calculation `max(0, 100 - total_deduction)` and grade mapping (`A`/`B`/`C`/`D`/`F`), returning `(findings, warnings, posture)`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd vibe-scanner && pytest tests/test_gate_and_web.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/app/scanners/web_probe.py vibe-scanner/tests/test_gate_and_web.py
git commit -m "feat(vibe-scanner): add BitSight header audit, web posture checks, and A-F grading"
```

---

### Task 3: Automated DAST Scanner (`dast_scanner.py`)

**Files:**
- Create: `vibe-scanner/app/scanners/dast_scanner.py`
- Create: `vibe-scanner/tests/test_dast_scanner.py`

**Interfaces:**
- Consumes: `Settings` from `app.config`, `Finding`, `Severity` from `app.models`, `validate_repo_url`, `UnsafeRepoURLError` from `app.git_utils`
- Produces:
  - `async def scan_dast(target_url: str | None, settings: Settings, runner: Callable[..., Awaitable[tuple[int, str, str]]] | None = None) -> tuple[list[Finding], list[str]]`

- [ ] **Step 1: Write the failing tests in `vibe-scanner/tests/test_dast_scanner.py`**

Write tests covering:
1. `test_dast_disabled_by_default`: `ENABLE_DAST_SCAN=False` → `([], [])`.
2. `test_dast_ssrf_guard_skips_private_ip`: `http://127.0.0.1:8080` → `([], ["DAST skipped: ..."])`.
3. `test_dast_missing_binaries_skips_gracefully`: `shutil.which` returns `None` → `([], ["DAST skipped: no supported DAST binary..."])`.
4. `test_dast_nuclei_baseline_parses_jsonl`: mocked `nuclei` JSONL output → normalized `Finding(layer="dast", ...)`.
5. `test_dast_zap_baseline_parses_json`: mocked `zap-baseline.py` JSON output → normalized `Finding(layer="dast", ...)`.
6. `test_dast_active_requires_allowlist`: `ENABLE_ACTIVE_DAST=True` without matching host in `DAST_ALLOWLIST_HOSTS` emits warning `"DAST active mode blocked: host not in DAST_ALLOWLIST_HOSTS"` and uses baseline args; with matching host uses active args.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd vibe-scanner && pytest tests/test_dast_scanner.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.scanners.dast_scanner'`

- [ ] **Step 3: Implement `vibe-scanner/app/scanners/dast_scanner.py`**

Implement `scan_dast` per Spec §6 with `shutil.which` tool discovery (`nuclei`, `zap-baseline.py`/`zaproxy`), SSRF validation, allowlist guard for `ENABLE_ACTIVE_DAST`, asyncio subprocess runner with timeout (`settings.DAST_TIMEOUT_SECONDS`), and Nuclei JSONL / ZAP JSON parsers emitting `Finding(layer="dast", ...)`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd vibe-scanner && pytest tests/test_dast_scanner.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/app/scanners/dast_scanner.py vibe-scanner/tests/test_dast_scanner.py
git commit -m "feat(vibe-scanner): add safe-by-default automated DAST scanner (Nuclei/ZAP)"
```

---

### Task 4: Gate, Orchestrator & Report Integration

**Files:**
- Modify: `vibe-scanner/app/gate.py`
- Modify: `vibe-scanner/app/orchestrator.py`
- Modify: `vibe-scanner/templates/report.html`
- Modify: `vibe-scanner/tests/test_gate_and_web.py`
- Modify: `vibe-scanner/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `probe_web_target` (Task 2), `scan_dast` (Task 3), `WebPostureSummary` (Task 1)
- Produces:
  - `_CHECK_CATALOG["BitSight Web Headers"] = ("WEB-HDR-001", Severity.MEDIUM, False)`
  - `_CHECK_CATALOG["Automated DAST (ZAP / Nuclei)"] = ("WEB-DAST-001", Severity.HIGH, True)`
  - `ToolStatus` entries for both in `orchestrator._build_tool_statuses`

- [ ] **Step 1: Write failing integration tests**

Add tests in `vibe-scanner/tests/test_gate_and_web.py` and `vibe-scanner/tests/test_orchestrator.py`:
- `test_gate_bitsight_header_fail_does_not_block_standard_profile`: `BitSight Web Headers` status `"fail"` + `evaluate_gate(..., profile=WorkloadProfile.STANDARD)` → `decision == "PASS"`.
- `test_gate_dast_fail_blocks_standard_profile`: `Automated DAST (ZAP / Nuclei)` status `"fail"` → `decision == "BLOCKED"` with `"WEB-DAST-001:FAIL"`.
- `test_report_renders_web_posture_grade_and_dast`: `render_report_html(job)` includes `"BitSight"` / grade badge and `header_checks` table when `job.web_posture` is set.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd vibe-scanner && pytest tests/test_gate_and_web.py tests/test_orchestrator.py -k "bitsight or dast or report_renders_web_posture" -v`
Expected: FAIL

- [ ] **Step 3: Update `gate.py`, `orchestrator.py`, and `templates/report.html`**

1. `vibe-scanner/app/gate.py`: Add `"BitSight Web Headers"` (`WEB-HDR-001`, `MEDIUM`, `blocking=False`) and `"Automated DAST (ZAP / Nuclei)"` (`WEB-DAST-001`, `HIGH`, `blocking=True`) to `_CHECK_CATALOG`.
2. `vibe-scanner/app/orchestrator.py`:
   - Unpack `(web_f, web_w, web_posture)` from `probe_web_target(job.target_url)` and `(dast_f, dast_w)` from `scan_dast(job.target_url, settings)` in `asyncio.gather(...)`.
   - Assign `job.web_posture = web_posture`.
   - Update `_build_tool_statuses` to include `"BitSight Web Headers"` (`layer="web-headers"`) and `"Automated DAST (ZAP / Nuclei)"` (`layer="dast"`, skipped when `not settings.ENABLE_DAST_SCAN`, no `target_url`, or `"dast skipped"` in warnings).
3. `vibe-scanner/templates/report.html`: Render the **BitSight Web Header Grade** card (`job.web_posture.grade`, `job.web_posture.score`, and `header_checks` table) when `job.web_posture` is not None.

- [ ] **Step 4: Run full `vibe-scanner` test suite**

Run: `cd vibe-scanner && pytest -v`
Expected: All tests PASS.

- [ ] **Step 5: Commit**

```bash
git add vibe-scanner/app/gate.py vibe-scanner/app/orchestrator.py vibe-scanner/templates/report.html vibe-scanner/tests/test_gate_and_web.py vibe-scanner/tests/test_orchestrator.py
git commit -m "feat(vibe-scanner): wire BitSight header audit and DAST into gate, orchestrator, and report"
```
