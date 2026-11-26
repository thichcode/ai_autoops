# Vibe-Audit Kit — Module 1: Automated Vibe-Scanner Design Spec

**Date:** 2026-11-26
**Status:** Approved for Spec Review
**Target Directory:** `vibe-scanner/`

## 1. Overview & Purpose

`vibe-scanner` is a containerized FastAPI web service that accepts a Git repository URL (with optional access token), runs an automated security and AI-code hygiene audit across 4 layers, summarizes technical findings into business-impact language via an OpenAI-compatible LLM, and outputs a client-ready HTML/PDF audit report.

## 2. Architecture

### 2.1 Deployment Model
Single-container Dockerized FastAPI service (`vibe-scanner/`) with `gitleaks`, `trufflehog`, `semgrep`, `trivy`, `git`, and `weasyprint` pre-installed. Scan jobs run asynchronously via `asyncio` background tasks with bounded concurrency (`MAX_CONCURRENT_SCANS=2`) and persistent job state stored in SQLite (`data/scans.db`).

### 2.2 Directory Structure

```text
vibe-scanner/
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── requirements.txt
├── app/
│   ├── __init__.py
│   ├── main.py              # FastAPI app & HTTP endpoints
│   ├── config.py            # Pydantic settings (LLM_BASE_URL, timeouts, limits)
│   ├── models.py            # ScanJob, Finding, ScanReport schemas
│   ├── store.py             # SQLite job/report persistence
│   ├── git_utils.py         # SSRF-safe URL validation & shallow/full clone
│   ├── orchestrator.py      # Runs scan layers in parallel & aggregates results
│   ├── scanners/
│   │   ├── __init__.py
│   │   ├── secrets.py       # Gitleaks + TruffleHog + frontend env var leak check
│   │   ├── sast_deps.py     # Semgrep + Trivy + NPM/PyPI hallucination check
│   │   └── baas_probe.py    # Read-only Supabase/Firebase public exposure probe
│   ├── ai_summarizer.py     # Secret-masked LLM business summary + rule-based fallback
│   └── report.py            # Jinja2 HTML renderer + WeasyPrint PDF exporter
├── templates/
│   └── report.html          # Print-ready executive audit report template
└── tests/
    ├── test_git_utils.py
    ├── test_secrets.py
    ├── test_sast_deps.py
    ├── test_baas_probe.py
    ├── test_ai_summarizer.py
    └── test_api.py
```

## 3. API Endpoints

- `POST /api/v1/scans`
  - Request: `{"repo_url": "https://github.com/org/repo", "git_token": "optional-pat", "client_name": "optional"}`
  - Response (`202 Accepted`): `{"scan_id": "<uuid>", "status": "queued"}`
- `GET /api/v1/scans/{scan_id}`
  - Response (`200 OK`): Job status (`queued | running | completed | failed`), progress stage, warnings, summary counts, and report URLs.
- `GET /api/v1/scans/{scan_id}/report.html`
  - Returns rendered HTML report (`text/html`).
- `GET /api/v1/scans/{scan_id}/report.pdf`
  - Returns rendered PDF report (`application/pdf`).
- `GET /health`
  - Returns `{"status": "ok", "tools": {...}}` verifying required CLI binaries are available.

## 4. Data Flow & Scan Layers

1. **URL Validation & Clone (`git_utils.py`):**
   - Allow only `http://` and `https://` schemes.
   - Resolve hostname and reject loopback, link-local, and RFC1918 private IP ranges (`127.0.0.0/8`, `169.254.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`) to prevent SSRF.
   - Clone into `/tmp/vibe-scans/{scan_id}` (full history so `gitleaks`/`trufflehog` catch deleted `.env` commits).

2. **Parallel Scan Execution (`orchestrator.py`):**
   - Each scanner runs in a subprocess/async task with `SCAN_TOOL_TIMEOUT_SECONDS=180`.
   - Failures or timeouts in one scanner are recorded in `warnings` without aborting the remaining scanners.

   - **Layer 1 — Secrets & Frontend Exposure (`secrets.py`):**
     - Run `gitleaks detect --source <repo> --report-format json` and `trufflehog git file://<repo> --json`.
     - Scan `.env*`, `src/`, and `app/` files for client-exposed prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`) paired with sensitive key names or token patterns (`sk-`, `sk_live_`, `service_role`, `AKIA`, `ghp_`).
     - Mask all matched secret values immediately (`abcd...wxyz`) before storing or sending to LLM.

   - **Layer 2 — SAST, CVEs & Package Hallucination (`sast_deps.py`):**
     - Run `semgrep --config p/owasp-top-ten --config p/javascript --config p/python --json <repo>`.
     - Run `trivy fs --format json --severity HIGH,CRITICAL <repo>`.
     - Parse `package.json`, `requirements.txt`, and `pyproject.toml`. Query NPM (`https://registry.npmjs.org/<pkg>`) and PyPI (`https://pypi.org/pypi/<pkg>/json`) to flag:
       - `404` non-existent packages (hallucinated / typosquatting risk),
       - Newly created packages (< 30 days old).

   - **Layer 3 — BaaS Read-Only Exposure Probe (`baas_probe.py`):**
     - Extract `SUPABASE_URL` + `ANON_KEY` (or Firebase `databaseURL`) from repo config/env examples if present.
     - Perform read-only `GET <SUPABASE_URL>/rest/v1/` with `apikey: <anon_key>` to inspect exposed OpenAPI table definitions and check whether unauthenticated `SELECT` (`?limit=1`) succeeds on user/business tables (indicating disabled Row Level Security). Never writes or mutates data.

3. **AI Red-Team Summarizer (`ai_summarizer.py`):**
   - Receives deduplicated, secret-masked `Finding` items.
   - Calls `LLM_BASE_URL/chat/completions` (compatible with OpenAI, Gemini OpenAI-compat, LiteLLM, and local Ollama) using `LLM_API_KEY` and `LLM_MODEL`.
   - Classifies findings into **Critical (Nghiêm trọng)**, **High (Cao)**, and **Medium (Trung bình)** with business-impact explanations in Vietnamese.
   - If `LLM_BASE_URL`/`LLM_API_KEY` is unset or the LLM call fails, falls back to a deterministic rule-based Vietnamese summary template.

4. **Report Generation & Cleanup (`report.py`):**
   - Renders `templates/report.html` via Jinja2 and converts to PDF via `weasyprint`.
   - Stores HTML/PDF under `data/reports/{scan_id}/`.
   - Deletes `/tmp/vibe-scans/{scan_id}` in a `finally` block.

## 5. Testing Strategy

- **Unit tests (`pytest`):**
  - `test_git_utils.py`: SSRF IP blocking (`127.0.0.1`, `169.254.169.254`, `10.0.0.1`), scheme validation.
  - `test_secrets.py`: Secret masking, `NEXT_PUBLIC_` sensitive key detection, mocked `gitleaks`/`trufflehog` JSON parsing.
  - `test_sast_deps.py`: Mocked `semgrep`/`trivy` JSON parsing, mocked NPM/PyPI `404` and <30-day package detection.
  - `test_baas_probe.py`: Mocked Supabase OpenAPI + `?limit=1` RLS-disabled detection.
  - `test_ai_summarizer.py`: Prompt payload secret-masking verification + fallback template when LLM is unavailable.
  - `test_api.py`: FastAPI `TestClient` end-to-end flow from `POST /api/v1/scans` to HTML/PDF download.
