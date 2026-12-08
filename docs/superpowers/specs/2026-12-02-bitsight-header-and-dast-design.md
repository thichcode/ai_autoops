# Design Spec: BitSight-Standard HTTP Header Audit & Automated DAST in `vibe-scanner`

**Date:** 2026-12-02  
**Status:** Draft for Review  
**Target Service:** `vibe-scanner` (`d:\pupeteer\ai_ops\vibe-scanner`)

---

## 1. Overview & Goals

Extend `vibe-scanner`'s external web assurance capabilities when `target_url` is provided:
1. **BitSight-Standard HTTP Security Header & Web Posture Audit** (pure Python, always runs when `target_url` is set): evaluates header presence and directive strength, cookie flags, CORS policy, server/framework version disclosure, HTTP→HTTPS redirect enforcement, and safe read-only exposed path checks, producing a BitSight-style score (`0–100`) and letter grade (`A–F`).
2. **Automated DAST / Pentest Integration** (`dast_scanner.py`): runs **Nuclei** and/or **OWASP ZAP** in **safe passive/baseline mode by default** when enabled, with **active scanning strictly gated** behind explicit opt-in (`ENABLE_ACTIVE_DAST=true` + `DAST_ALLOWLIST_HOSTS`).
3. **Safe-by-Default Release Gate Policy**: `CRITICAL` and `HIGH` findings block the release gate; `MEDIUM` BitSight header findings warn and reduce the BitSight grade without blocking `STANDARD` or `FAST` profiles.

---

## 2. Architecture & Component Boundaries

```
orchestrator.py (run_scan_job)
  ├── probe_web_target(job.target_url)          [app/scanners/web_probe.py]
  │     ├── TLS / Cert / Sensitive Ports        (existing)
  │     ├── BitSight Header Evaluator           (new)
  │     ├── Web Posture Checks (Cookie/CORS/    (new)
  │     │   Info Leak / Redirect / Safe Paths)
  │     └── Returns (findings, warnings, WebPostureSummary)
  │
  └── scan_dast(job.target_url, settings)       [app/scanners/dast_scanner.py]
        ├── SSRF / URL validation + Allowlist guard
        ├── Baseline/Passive: Nuclei or ZAP Baseline
        ├── Active (opt-in only): Nuclei active / ZAP Full
        └── Returns (findings, warnings)
```

---

## 3. Data Models (`vibe-scanner/app/models.py`)

Add `HeaderCheckResult` and `WebPostureSummary`, and attach an optional field on `ScanJob`:

```python
class HeaderCheckResult(BaseModel):
    header: str
    status: str  # "pass" | "warn" | "fail"
    observed: str = ""
    recommendation: str = ""
    weight: int = 0
    deduction: int = 0


class WebPostureSummary(BaseModel):
    target_url: str
    score: int = 100
    grade: str = "A"  # "A" (>=90), "B" (>=80), "C" (>=70), "D" (>=60), "F" (<60)
    https_enforced: bool = False
    headers_passed: int = 0
    headers_total: int = 0
    header_checks: list[HeaderCheckResult] = Field(default_factory=list)
```

On `ScanJob`:
```python
web_posture: WebPostureSummary | None = None
```

---

## 4. Configuration (`vibe-scanner/app/config.py`)

Add environment-backed fields to `Settings`:

| Env Var | Type | Default | Description |
|---|---|---|---|
| `ENABLE_DAST_SCAN` | `bool` | `False` | Master toggle to run `scan_dast` when `target_url` is set |
| `ENABLE_ACTIVE_DAST` | `bool` | `False` | Allow active/intrusive DAST templates/scans (requires allowlist) |
| `DAST_ALLOWLIST_HOSTS` | `str` | `""` | Comma-separated hostnames permitted for active DAST |
| `DAST_TOOL` | `str` | `"auto"` | `"auto"` (prefer `nuclei`, fallback `zap`), `"nuclei"`, or `"zap"` |
| `DAST_TIMEOUT_SECONDS` | `int` | `300` | Subprocess timeout for DAST execution |

---

## 5. Layer 1: BitSight Header & Web Posture Audit (`vibe-scanner/app/scanners/web_probe.py`)

### 5.1 BitSight HTTP Security Header Rules
All findings emitted for header issues use `layer="web-headers"` (so `orchestrator.py` and `gate.py` can separate them cleanly from TLS/port/critical exposure findings in `layer="web"`).

| Header | Expected / Validated Rule | Severity on Failure | Max Deduction |
|---|---|---|---|
| `Strict-Transport-Security` | Present on HTTPS with `max-age >= 31536000`; warn if missing `includeSubDomains` | `MEDIUM` | 20 |
| `Content-Security-Policy` | Present; warn/deduct if `'unsafe-inline'`, `'unsafe-eval'`, wildcard `*` in `default-src`/`script-src`, or missing `frame-ancestors` | `MEDIUM` | 20 |
| `X-Content-Type-Options` | Exact value `nosniff` (case-insensitive) | `MEDIUM` | 10 |
| `X-Frame-Options` | `DENY` or `SAMEORIGIN` (satisfied if CSP defines `frame-ancestors`) | `MEDIUM` | 10 |
| `Referrer-Policy` | Present and not `unsafe-url` or `no-referrer-when-downgrade` | `MEDIUM` | 10 |
| `Permissions-Policy` | Present and non-empty | `MEDIUM` | 10 |
| `Cross-Origin-Opener-Policy` | Present (`same-origin` or `same-origin-allow-popups`) | `MEDIUM` | 5 |
| `Cross-Origin-Resource-Policy` | Present (`same-origin` or `same-site`) | `MEDIUM` | 5 |

### 5.2 Pure-Python Web Posture Checks (Read-Only)
1. **Cookie Security (`Set-Cookie`)**:
   - Parse all `Set-Cookie` response headers (`resp.headers.get_list("set-cookie")`).
   - Flag missing `Secure` on HTTPS (`HIGH` for session/token/auth cookie names, `MEDIUM` otherwise).
   - Flag missing `HttpOnly` on session/auth-like cookies (`session`, `sid`, `token`, `jwt`, `auth`, `jsessionid`, `phpsessid`) as `HIGH`.
   - Flag missing `SameSite` (or `SameSite=None` without `Secure`) as `MEDIUM`.
2. **CORS Misconfiguration**:
   - Send a lightweight `GET` with `Origin: https://evil.example` (or inspect response headers): if `Access-Control-Allow-Origin` is `*` with `Access-Control-Allow-Credentials: true`, or reflects `https://evil.example` with `Access-Control-Allow-Credentials: true`, emit `HIGH` finding (`layer="web"`).
3. **Information Disclosure**:
   - Check `Server` (if containing version digits like `nginx/1.24.0` or `Apache/2.4`), `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`. Emit `MEDIUM` finding (`layer="web-headers"`), deduct 5 points (capped at 10 total).
4. **HTTP → HTTPS Redirect Check**:
   - When `target_url` uses `https://`, send a non-redirecting `GET` (`follow_redirects=False`) to `http://<host>[:port]` (only when using default port 443/80). If HTTP responds `200` without redirecting to `https://`, emit `HIGH` finding (`layer="web"`).
5. **Safe Exposed Path Probe**:
   - Perform read-only `GET` requests (`follow_redirects=False`, short 3s timeout) for:
     - `/.env` → check status `200` and body matching `^[A-Z0-9_]+=` (e.g., `DB_`, `SECRET`, `API_KEY`, `APP_KEY`) → `CRITICAL` (`layer="web"`).
     - `/.git/HEAD` → check status `200` and body starting with `ref: refs/` → `CRITICAL` (`layer="web"`).
     - `/actuator/env`, `/actuator/heapdump` → check status `200` and JSON/binary signature (not HTML SPA fallback) → `HIGH` (`layer="web"`).
     - `/swagger-ui.html`, `/openapi.json` → check status `200` with OpenAPI/Swagger markers → `MEDIUM` (`layer="web"`).
     - `/phpinfo.php` → check status `200` and `phpinfo()` in body → `HIGH` (`layer="web"`).

### 5.3 Scoring & Return Signature
- Start at `100`, subtract deductions (floored at `0`).
- Grade mapping: `A` (`>= 90`), `B` (`>= 80`), `C` (`>= 70`), `D` (`>= 60`), `F` (`< 60`).
- `probe_web_target` returns `tuple[list[Finding], list[str], WebPostureSummary | None]` (existing callers/tests that unpack 2 values will be updated in `orchestrator.py` and `tests/test_gate_and_web.py`).

---

## 6. Layer 2: Automated DAST (`vibe-scanner/app/scanners/dast_scanner.py`)

### 6.1 Function Signature
```python
async def scan_dast(
    target_url: str | None,
    settings: Settings,
    runner: Callable[..., Awaitable[tuple[int, str, str]]] | None = None,
) -> tuple[list[Finding], list[str]]:
```
`runner` injection allows deterministic unit testing without spawning real `nuclei` or `zap` processes.

### 6.2 Execution & Safety Rules
1. If `not settings.ENABLE_DAST_SCAN` or `not target_url`: return `[], []` (orchestrator marks `ToolStatus` as `skipped`).
2. Validate `target_url` via `validate_repo_url(target_url)` (SSRF guard). On `UnsafeRepoURLError`, return `[], [f"DAST skipped: {exc}"]`.
3. Determine tool (`nuclei` vs `zap-baseline.py` / `zaproxy`) using `shutil.which` according to `settings.DAST_TOOL`. If no requested binary is installed, return `[], ["DAST skipped: no supported DAST binary (nuclei/zap) found in PATH"]`.
4. **Mode Selection**:
   - **Baseline/Passive (Default)**:
     - `nuclei`: `nuclei -u <clean_url> -jsonl -silent -severity medium,high,critical -tags misconfig,exposure,headers,ssl,tech -ni`
     - `zap`: `zap-baseline.py -t <clean_url> -J <tmp_json> -I` (passive spider + passive scan only).
   - **Active (Opt-in only)**:
     - Requires `settings.ENABLE_ACTIVE_DAST is True` **AND** `parsed.hostname` (lowercased) in `DAST_ALLOWLIST_HOSTS` (parsed comma-separated).
     - If `ENABLE_ACTIVE_DAST` is `True` but host is not in `DAST_ALLOWLIST_HOSTS`, do **not** run active scan; append a warning `"DAST active mode blocked: host not in DAST_ALLOWLIST_HOSTS"` and fall back to baseline/passive mode.
     - When allowed: `nuclei` runs with `-tags cve,misconfig,exposure,xss,sqli,lfi,ssrf`; `zap` runs `zap-full-scan.py -t <clean_url> -J <tmp_json> -I`.
5. **Output Normalization**:
   - Parse Nuclei JSONL (`info.severity` mapped to `CRITICAL`/`HIGH`/`MEDIUM`, `info.name`, `matched-at`, `info.remediation`).
   - Parse ZAP JSON (`site[].alerts[]`, `riskcode` `3->HIGH`, `2->MEDIUM`, `>=4->CRITICAL`, `alert`, `url`, `solution`).
   - All emitted findings use `layer="dast"`.

---

## 7. Gate, Orchestrator, and Report Integration

### 7.1 `vibe-scanner/app/gate.py`
Add entries to `_CHECK_CATALOG`:
- `"BitSight Web Headers": ("WEB-HDR-001", Severity.MEDIUM, False)` — non-blocking in `STANDARD`/`FAST` (`blocking=False`), informational/warning; only `WEB-TLS-001` and `WEB-DAST-001` block on `CRITICAL`/`HIGH`.
- `"Automated DAST (ZAP / Nuclei)": ("WEB-DAST-001", Severity.HIGH, True)` — blocks when `CRITICAL` or `HIGH` DAST findings exist.

### 7.2 `vibe-scanner/app/orchestrator.py`
- Run `probe_web_target(job.target_url)` and `scan_dast(job.target_url, settings)` concurrently in `asyncio.gather(...)`.
- Store `job.web_posture = web_posture`.
- In `_build_tool_statuses`:
  - `Web / TLS & Public Ports`: `layer == "web"`, fails on `CRITICAL`/`HIGH`.
  - `BitSight Web Headers`: `layer == "web-headers"`, `fail_if=len(hdr_f) > 0` (since `WEB-HDR-001` has `blocking=False`, `evaluate_gate` records `FAIL` without adding to `blockers` in `STANDARD`/`FAST`).
  - `Automated DAST (ZAP / Nuclei)`: `layer == "dast"`, `skipped_reason` when `not settings.ENABLE_DAST_SCAN`, `not target_url`, or binary missing (`"dast skipped"` in warnings), `fail_if=any(f.severity in (CRITICAL, HIGH) for f in dast_f)`.

### 7.3 `vibe-scanner/templates/report.html`
- Add a **BitSight Web Header Grade** summary card (Grade `A–F`, Score `XX/100`, Passed/Total headers, and per-header status table) when `job.web_posture` is present.
- Ensure `dast` and `web-headers` findings render cleanly in the findings table.

---

## 8. Testing Strategy

1. **`tests/test_gate_and_web.py` (expanded)**:
   - Mock `httpx.MockTransport` with:
     - Full BitSight-compliant headers → Grade `A`, `0` header findings.
     - Missing HSTS/CSP/Referrer-Policy/Permissions-Policy + `Server: nginx/1.22.1` + weak cookie → Grade `D`/`F`, expected `web-headers` and `web` findings.
     - Exposed `/.env` and `/.git/HEAD` → `CRITICAL` findings; SPA HTML `200` fallback on `/.env` → no false positive.
     - CORS wildcard + credentials → `HIGH` finding.
   - Verify `evaluate_gate` does **not** block `STANDARD` profile when only `WEB-HDR-001` fails, and **does** block when `WEB-TLS-001` or `WEB-DAST-001` has `CRITICAL`/`HIGH`.
2. **`tests/test_dast_scanner.py` (new)**:
   - Disabled by default (`ENABLE_DAST_SCAN=False`) → skipped.
   - SSRF private IP `target_url` → skipped with warning.
   - Mocked `nuclei` JSONL output & mocked `zap` JSON output → normalized `Finding(layer="dast", ...)`.
   - `ENABLE_ACTIVE_DAST=True` without host in `DAST_ALLOWLIST_HOSTS` → active blocked with warning, falls back to baseline.
   - `ENABLE_ACTIVE_DAST=True` with host in `DAST_ALLOWLIST_HOSTS` → active command args used.
