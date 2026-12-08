from datetime import datetime, timedelta, timezone
from pathlib import Path
import httpx
import pytest
from fastapi.testclient import TestClient
from app.config import Settings
from app.gate import build_control_results, evaluate_gate
from app.main import create_app
from app.models import ControlStatus, ExceptionRecord, ToolStatus, WorkloadProfile
from app.scanners.web_probe import probe_web_target


def test_gate_6_states_strict_profile_and_exceptions() -> None:
    statuses = [
        ToolStatus(name="Gitleaks (Git Secrets)", status="pass", findings_count=0),
        ToolStatus(name="Semgrep (SAST)", status="fail", findings_count=2),
        ToolStatus(name="CIS Windows Host Hardening", status="error", findings_count=1, detail="run PowerShell as Administrator"),
        ToolStatus(name="Web / TLS & Public Ports", status="skipped", detail="No target_url provided"),
    ]
    ctrls = build_control_results(statuses, [], profile=WorkloadProfile.STRICT)
    by_id = {c.check_id: c for c in ctrls}
    assert by_id["SRC-SECRET-001"].status == ControlStatus.PASS
    assert by_id["SRC-SAST-001"].status == ControlStatus.FAIL
    assert by_id["INFRA-WIN-001"].status == ControlStatus.UNKNOWN
    assert by_id["WEB-TLS-001"].status == ControlStatus.NOT_RUN

    gate = evaluate_gate(ctrls, profile=WorkloadProfile.STRICT)
    assert gate.decision == "BLOCKED"
    assert "SRC-SAST-001:FAIL" in gate.blockers
    assert "INFRA-WIN-001:UNKNOWN" in gate.blockers
    assert "WEB-TLS-001:NOT_RUN" in gate.blockers

    # Exception can waive HIGH controls, never CRITICAL
    future = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    excs = [
        ExceptionRecord(exception_id="1", check_id="SRC-SAST-001", reason="Accepted for sprint", expires_at=future),
        ExceptionRecord(exception_id="2", check_id="INFRA-WIN-001", reason="Accepted", expires_at=future),
        ExceptionRecord(exception_id="3", check_id="WEB-TLS-001", reason="Internal only", expires_at=future),
    ]
    gate2 = evaluate_gate(ctrls, profile=WorkloadProfile.STRICT, exceptions=excs)
    assert gate2.decision == "PASS"


@pytest.mark.asyncio
async def test_probe_web_target_detects_missing_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.web_probe.validate_repo_url", lambda url: url)
    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok", headers={}))
    findings, warnings, posture = await probe_web_target("http://example.com", http_transport=transport)
    assert warnings == []
    assert posture is not None
    assert posture.grade == "F"
    titles = [f.title for f in findings]
    assert any("does not enforce HTTPS" in t for t in titles)
    assert any("HSTS" in t for t in titles)
    assert any("Content-Security-Policy" in t for t in titles)


@pytest.mark.asyncio
async def test_bitsight_headers_grade_a_with_csp_frame_ancestors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.web_probe.validate_repo_url", lambda url: url)
    monkeypatch.setattr("app.scanners.web_probe._check_tls_sync", lambda h, p, t: ("TLSv1.3", 120))

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": "https://example.com/"})
        if req.url.path != "/":
            return httpx.Response(404, text="not found")
        return httpx.Response(
            200,
            text="ok",
            headers={
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Cross-Origin-Resource-Policy": "same-origin",
            },
        )

    transport = httpx.MockTransport(_handler)
    findings, warnings, posture = await probe_web_target("https://example.com", http_transport=transport)
    assert warnings == []
    assert posture is not None
    assert posture.grade == "A"
    assert posture.score == 100
    assert [f for f in findings if f.layer == "web-headers"] == []


@pytest.mark.asyncio
async def test_bitsight_headers_weak_hsts_csp_cookies_cors_and_server_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.web_probe.validate_repo_url", lambda url: url)
    monkeypatch.setattr("app.scanners.web_probe._check_tls_sync", lambda h, p, t: ("TLSv1.3", 120))

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            return httpx.Response(200, text="insecure http")
        if req.url.path != "/":
            return httpx.Response(404, text="not found")
        return httpx.Response(
            200,
            text="ok",
            headers=[
                ("Strict-Transport-Security", "max-age=60"),
                ("Content-Security-Policy", "default-src * 'unsafe-inline' 'unsafe-eval'"),
                ("Server", "nginx/1.22.1"),
                ("Set-Cookie", "session=abc; Path=/"),
                ("Set-Cookie", "prefs=1; Path=/; HttpOnly; SameSite=Lax"),
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Credentials", "true"),
            ],
        )

    transport = httpx.MockTransport(_handler)
    findings, _, posture = await probe_web_target("https://example.com", http_transport=transport)
    assert posture is not None
    assert posture.grade in {"D", "F"}
    hdr_titles = [f.title for f in findings if f.layer == "web-headers"]
    web_titles = [f.title for f in findings if f.layer == "web"]
    assert any("HSTS" in t for t in hdr_titles)
    assert any("Content-Security-Policy" in t for t in hdr_titles)
    assert any("Server" in t or "disclosure" in t.lower() for t in hdr_titles)
    assert any("Cookie" in t for t in web_titles)
    assert any("CORS" in t for t in web_titles)
    assert any("redirect" in t.lower() for t in web_titles)


@pytest.mark.asyncio
async def test_safe_exposed_paths_distinguishes_real_leak_from_spa_html(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.web_probe.validate_repo_url", lambda url: url)
    monkeypatch.setattr("app.scanners.web_probe._check_tls_sync", lambda h, p, t: ("TLSv1.3", 120))

    def _spa_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<!doctype html><html><body>SPA</body></html>")

    f_spa, _, _ = await probe_web_target("https://spa.example.com", http_transport=httpx.MockTransport(_spa_handler))
    assert not any(f.severity.value == "critical" and "Exposed" in f.title for f in f_spa)

    def _leak_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.env":
            return httpx.Response(200, text="DB_PASSWORD=supersecret\nAPP_KEY=12345\n")
        if req.url.path == "/.git/HEAD":
            return httpx.Response(200, text="ref: refs/heads/main\n")
        return httpx.Response(404, text="not found")

    f_leak, _, _ = await probe_web_target("https://leak.example.com", http_transport=httpx.MockTransport(_leak_handler))
    crit_titles = [f.title for f in f_leak if f.severity.value == "critical"]
    assert any(".env" in t for t in crit_titles)
    assert any(".git/HEAD" in t for t in crit_titles)


def test_bearer_api_key_cors_evidence_and_exceptions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.main.validate_repo_url", lambda url: url)
    settings = Settings(
        DATA_DIR=tmp_path / "data",
        TEMP_SCAN_DIR=tmp_path / "tmp",
        TELEGRAM_BOT_TOKEN="123:ABC",
        TELEGRAM_CHAT_ID="999999",
        SESSION_SECRET="test-secret",
        API_KEYS="ext-portal-key-123",
        CORS_ORIGINS="https://portal.example.com",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        # Unauthenticated API call fails
        assert client.get("/api/v1/scans").status_code == 401
        # Wrong bearer fails
        assert client.get("/api/v1/scans", headers={"Authorization": "Bearer wrong"}).status_code == 401
        # Valid bearer succeeds even when Telegram OTP is enabled
        headers = {"Authorization": "Bearer ext-portal-key-123", "Origin": "https://portal.example.com"}
        r = client.get("/api/v1/scans", headers=headers)
        assert r.status_code == 200
        assert r.headers.get("access-control-allow-origin") == "https://portal.example.com"

        # Create infra audit via one-time token then inspect evidence.json & add exception
        tok = client.post("/api/v1/infra-audits/tokens", headers=headers).json()["token"]
        intake = client.post(
            "/api/v1/infra-audits",
            json={
                "token": tok,
                "evidence": {
                    "os_type": "windows",
                    "hostname": "WIN-API-TEST",
                    "win_is_admin": False,
                    "win_firewall_profiles": {"Domain": True, "Public": True, "Private": True},
                    "win_defender_enabled": True,
                    "win_smbv1_enabled": None,
                    "win_rdp_enabled": False,
                },
            },
        )
        assert intake.status_code == 201
        scan_id = intake.json()["scan_id"]
        assert intake.json()["gate_decision"] == "BLOCKED"

        ev_resp = client.get(f"/api/v1/scans/{scan_id}/evidence.json", headers=headers)
        assert ev_resp.status_code == 200
        assert ev_resp.json()["gate_decision"]["decision"] == "BLOCKED"

        exc_resp = client.post(
            f"/api/v1/scans/{scan_id}/exceptions",
            headers=headers,
            json={"check_id": "INFRA-WIN-001", "reason": "Non-admin dev laptop", "expires_days": 7},
        )
        assert exc_resp.status_code == 201
        assert exc_resp.json()["gate_decision"]["decision"] == "PASS"

        # Audit events trail recorded token, intake, and exception
        events = client.get("/api/v1/audit-events", headers=headers).json()
        actions = {e["action"] for e in events}
        assert {"infra_token.issued", "infra_audit.submitted", "exception.created"}.issubset(actions)
        assert client.get(f"/api/v1/scans/{scan_id}/sbom.json", headers=headers).status_code == 404

        # Hardening kit & CIS script downloads are public
        for fname in ("auto-harden.sh", "cis-os.sh", "cis-docker.sh", "cis-windows.ps1", "cis-k8s-policy.yaml", "cis-check.sh", "cis-rules.json"):
            r_cis = client.get(f"/scripts/cis/{fname}")
            assert r_cis.status_code == 200
        man = client.get("/api/v1/cis/manifest.json")
        assert man.status_code == 200
        assert "cis-os.sh" in man.json()["files"]
        assert len(man.json()["files"]["cis-os.sh"]["sha256"]) == 64
        assert client.get("/scripts/cis/unknown.sh").status_code == 404
        assert client.get("/scripts/cis/../../etc/passwd").status_code in (401, 404)
        r_tar = client.get("/downloads/hardening-kit.tar.gz")
        assert r_tar.status_code == 200
        assert r_tar.headers["content-type"] == "application/gzip"


@pytest.mark.asyncio
async def test_webhook_callback_signs_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.models import ScanJob, ScanStatus
    from app.orchestrator import send_webhook_callback

    monkeypatch.setattr("app.orchestrator.validate_repo_url", lambda url: url)
    captured: list[tuple[str, bytes]] = []

    def fake_hook(request: httpx.Request) -> httpx.Response:
        captured.append((request.headers.get("x-vibe-signature", ""), request.content))
        return httpx.Response(200, json={"ok": True})

    job = ScanJob(
        scan_id="11111111-1111-1111-1111-111111111111",
        repo_url="https://github.com/org/repo",
        webhook_url="https://hooks.example.com/vibe",
        status=ScanStatus.COMPLETED,
    )
    await send_webhook_callback(job, signing_secret="hook-secret", http_transport=httpx.MockTransport(fake_hook))
    assert len(captured) == 1
    assert captured[0][0].startswith("sha256=")


def test_cis_catalog_rules_override_enabled_and_severity(tmp_path: Path) -> None:
    import json
    from app.infra_audit import InfraEvidence, evaluate_infra_evidence

    cis_dir = tmp_path / "hardening-kit" / "blueprints" / "shared" / "cis-hardening"
    cis_dir.mkdir(parents=True)
    (cis_dir / "cis-rules.json").write_text(
        json.dumps(
            {
                "catalog_version": "2.0.test",
                "rules": {
                    "LINUX-F2B-001": {"enabled": False},
                    "LINUX-ASLR-001": {"enabled": True, "severity": "critical", "title": "Custom ASLR"},
                },
            }
        ),
        encoding="utf-8",
    )
    ev = InfraEvidence(
        os_type="linux",
        hostname="test-vm",
        aslr="0",
        tcp_syncookies="1",
        sshd_readable=True,
        sshd_config="permitrootlogin no\npasswordauthentication no",
        fail2ban_active="inactive",
        docker_present=False,
    )
    findings, _, summary = evaluate_infra_evidence(ev, data_dir=tmp_path)
    assert len(findings) == 1
    assert findings[0].title == "Custom ASLR"
    assert findings[0].severity.value == "critical"
    assert "catalog 2.0.test" in summary.executive_summary


@pytest.mark.asyncio
async def test_scan_iac_detects_terraform_and_k8s_misconfigs(tmp_path: Path) -> None:
    from app.scanners.iac_audit import scan_iac

    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" { acl = "public-read" }\n', encoding="utf-8")
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - name: app\n        securityContext:\n          privileged: true\n",
        encoding="utf-8",
    )
    findings, warnings, present = await scan_iac(tmp_path)
    assert present is True
    assert warnings == []
    titles = [f.title for f in findings]
    assert any("Public S3 bucket ACL" in t for t in titles)
    assert any("Privileged container" in t for t in titles)


def test_evaluate_live_database_security_checks() -> None:
    from app.infra_audit import InfraEvidence, evaluate_infra_evidence

    ev = InfraEvidence(
        os_type="linux",
        hostname="db-vm",
        aslr="2",
        tcp_syncookies="1",
        sshd_readable=True,
        sshd_config="permitrootlogin no\npasswordauthentication no",
        fail2ban_active="active",
        docker_present=False,
        db_postgres_detected=True,
        db_postgres_ssl=False,
        db_postgres_trust_auth=True,
        db_redis_detected=True,
        db_redis_requirepass=False,
    )
    findings, statuses, summary = evaluate_infra_evidence(ev)
    assert summary.critical_count == 2  # pg trust + redis no requirepass
    assert summary.high_count == 1  # pg ssl off
    db_status = next(s for s in statuses if s.name == "Database Security Hardening")
    assert db_status.status == "fail"
    assert db_status.findings_count == 3


@pytest.mark.asyncio
async def test_web_probe_detects_exposed_unauth_openapi(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.web_probe.validate_repo_url", lambda url: url)

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/openapi.json":
            return httpx.Response(
                200,
                json={"openapi": "3.0.0", "paths": {"/admin/users": {"get": {"summary": "list"}}}},
            )
        return httpx.Response(200, text="ok", headers={})

    findings, _, _ = await probe_web_target("https://app.example.com", http_transport=httpx.MockTransport(handler))
    titles = [f.title for f in findings]
    assert any("OpenAPI specification" in t for t in titles)
    assert any("Sensitive OpenAPI endpoint" in t for t in titles)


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


def test_gate_bitsight_header_fail_does_not_block_standard_profile() -> None:
    statuses = [
        ToolStatus(name="BitSight Web Headers", status="fail", findings_count=3),
        ToolStatus(name="Web / TLS & Public Ports", status="pass", findings_count=0),
    ]
    ctrls = build_control_results(statuses, [], profile=WorkloadProfile.STANDARD)
    by_id = {c.check_id: c for c in ctrls}
    assert by_id["WEB-HDR-001"].status == ControlStatus.FAIL
    assert by_id["WEB-HDR-001"].blocking is False
    gate = evaluate_gate(ctrls, profile=WorkloadProfile.STANDARD)
    assert gate.decision == "PASS"


def test_gate_dast_fail_blocks_standard_profile() -> None:
    statuses = [
        ToolStatus(name="Automated DAST (ZAP / Nuclei)", status="fail", findings_count=1),
    ]
    ctrls = build_control_results(statuses, [], profile=WorkloadProfile.STANDARD)
    by_id = {c.check_id: c for c in ctrls}
    assert by_id["WEB-DAST-001"].status == ControlStatus.FAIL
    assert by_id["WEB-DAST-001"].blocking is True
    gate = evaluate_gate(ctrls, profile=WorkloadProfile.STANDARD)
    assert gate.decision == "BLOCKED"
    assert "WEB-DAST-001:FAIL" in gate.blockers


def test_report_renders_web_posture_grade_and_dast() -> None:
    from app.models import HeaderCheckResult, ScanJob, WebPostureSummary
    from app.report import render_report_html

    job = ScanJob(
        scan_id="s-web-1",
        repo_url="https://github.com/org/repo",
        target_url="https://example.com",
        web_posture=WebPostureSummary(
            target_url="https://example.com",
            score=85,
            grade="B",
            https_enforced=True,
            headers_passed=6,
            headers_total=8,
            header_checks=[
                HeaderCheckResult(header="Strict-Transport-Security", status="pass", observed="max-age=31536000", weight=20),
                HeaderCheckResult(header="Permissions-Policy", status="fail", observed="(missing)", recommendation="Set Permissions-Policy", weight=10, deduction=10),
            ],
        ),
    )
    html = render_report_html(job)
    assert "BitSight" in html
    assert "85/100" in html
    assert "Permissions-Policy" in html
    assert ".status-warn" in html


@pytest.mark.asyncio
async def test_web_audits_endpoint_returns_web_posture_and_statuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.models import HeaderCheckResult, WebPostureSummary

    monkeypatch.setattr("app.main.validate_repo_url", lambda url: url)

    async def _fake_probe(url: str):
        return (
            [],
            [],
            WebPostureSummary(
                target_url=url,
                score=100,
                grade="A",
                https_enforced=True,
                headers_passed=1,
                headers_total=1,
                header_checks=[HeaderCheckResult(header="Strict-Transport-Security", status="pass")],
            ),
        )

    monkeypatch.setattr("app.main.probe_web_target", _fake_probe)
    settings = Settings(DATA_DIR=tmp_path / "data", TEMP_SCAN_DIR=tmp_path / "tmp", API_KEYS="k1")
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/web-audits",
            headers={"Authorization": "Bearer k1"},
            json={"target_url": "https://example.com", "profile": "STANDARD"},
        )
        assert resp.status_code == 201
        scan_id = resp.json()["scan_id"]
        job_resp = client.get(f"/api/v1/scans/{scan_id}", headers={"Authorization": "Bearer k1"})
        assert job_resp.status_code == 200
        assert job_resp.json()["web_posture"]["grade"] == "A"


@pytest.mark.asyncio
async def test_probe_web_target_blocks_ssrf_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.git_utils import UnsafeRepoURLError

    def _mock_validate(url: str) -> str:
        if "169.254.169.254" in url:
            raise UnsafeRepoURLError("private IP blocked")
        return url

    monkeypatch.setattr("app.scanners.web_probe.validate_repo_url", _mock_validate)
    monkeypatch.setattr("app.scanners.web_probe._check_tls_sync", lambda h, p, t: ("TLSv1.3", 120))
    requested_urls: list[str] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        requested_urls.append(str(req.url))
        if req.url.host == "example.com" and req.url.path == "/":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(404, text="not found")

    _, warnings, _ = await probe_web_target("https://example.com", http_transport=httpx.MockTransport(_handler))
    assert not any("169.254.169.254" in u for u in requested_urls)
    assert any("redirect" in w.lower() or "private ip" in w.lower() for w in warnings)


@pytest.mark.asyncio
async def test_bitsight_samesite_none_wildcard_frame_ancestors_and_openapi(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.web_probe.validate_repo_url", lambda url: url)
    monkeypatch.setattr("app.scanners.web_probe._check_tls_sync", lambda h, p, t: ("TLSv1.3", 120))

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/openapi.json":
            return httpx.Response(200, text='{"openapi": "3.0.0", "paths": {}}')
        if req.url.path == "/actuator/heapdump" and req.method == "HEAD":
            return httpx.Response(200, headers={"content-type": "application/octet-stream"})
        if req.url.path != "/":
            return httpx.Response(404, text="not found")
        return httpx.Response(
            200,
            text="ok",
            headers=[
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors *"),
                ("Set-Cookie", "sid=abc; Path=/; httponly; SameSite=None"),
            ],
        )

    findings, _, _ = await probe_web_target("https://example.com", http_transport=httpx.MockTransport(_handler))
    titles = [f.title for f in findings]
    assert any("X-Frame-Options" in t for t in titles)
    assert any("SameSite=None" in t for t in titles)
    assert not any("missing HttpOnly" in t for t in titles)
    assert any("OpenAPI" in t for t in titles)
    assert any("heapdump" in t for t in titles)


@pytest.mark.asyncio
async def test_web_audits_endpoint_accepts_enable_dast_override_and_ui_has_toggle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.models import Finding, Severity, WebPostureSummary

    monkeypatch.setattr("app.main.validate_repo_url", lambda url: url)

    async def _fake_probe(url: str):
        return [], [], WebPostureSummary(target_url=url, score=100, grade="A", https_enforced=True)

    called_dast: list[tuple[bool | None, str | None]] = []

    async def _fake_dast(url: str, cfg: Settings, *, enable_dast: bool | None = None, dast_tool: str | None = None):
        called_dast.append((enable_dast, dast_tool))
        return [Finding(layer="dast", severity=Severity.HIGH, title="DAST (Nuclei): Test")], []

    monkeypatch.setattr("app.main.probe_web_target", _fake_probe)
    monkeypatch.setattr("app.main.scan_dast", _fake_dast)
    settings = Settings(DATA_DIR=tmp_path / "data", TEMP_SCAN_DIR=tmp_path / "tmp", API_KEYS="k1", ENABLE_DAST_SCAN=False)
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/web-audits",
            headers={"Authorization": "Bearer k1"},
            json={"target_url": "https://example.com", "profile": "STANDARD", "enable_dast": True, "dast_tool": "nuclei"},
        )
        assert resp.status_code == 201
        assert resp.json()["gate_decision"] == "BLOCKED"
        assert called_dast == [(True, "nuclei")]

    index_html = (Path(__file__).resolve().parent.parent / "templates" / "index.html").read_text(encoding="utf-8")
    assert 'id="web_enable_dast"' in index_html
    assert 'id="web_dast_tool"' in index_html
    assert 'id="enable_dast"' in index_html
    assert 'value="both"' in index_html
    assert "async_mode: true" in index_html
    assert "dast_nuclei" in index_html


@pytest.mark.asyncio
async def test_web_audits_async_mode_returns_running_and_completes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.models import Finding, Severity, WebPostureSummary

    monkeypatch.setattr("app.main.validate_repo_url", lambda url: url)

    async def _fake_probe(url: str):
        return [], [], WebPostureSummary(target_url=url, score=100, grade="A", https_enforced=True)

    async def _fake_dast(url: str, cfg: Settings, *, enable_dast: bool | None = None, dast_tool: str | None = None):
        return [Finding(layer="dast", severity=Severity.HIGH, title="DAST (Nuclei): Async Test")], []

    monkeypatch.setattr("app.main.probe_web_target", _fake_probe)
    monkeypatch.setattr("app.main.scan_dast", _fake_dast)
    settings = Settings(DATA_DIR=tmp_path / "data", TEMP_SCAN_DIR=tmp_path / "tmp", API_KEYS="k1")
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/web-audits",
            headers={"Authorization": "Bearer k1"},
            json={"target_url": "https://example.com", "enable_dast": True, "async_mode": True},
        )
        assert resp.status_code == 201
        body = resp.json()
        assert body["status"] == "running"
        scan_id = body["scan_id"]
        job_resp = client.get(f"/api/v1/scans/{scan_id}", headers={"Authorization": "Bearer k1"})
        assert job_resp.status_code == 200
        assert job_resp.json()["status"] == "completed"
        assert job_resp.json()["gate_decision"]["decision"] == "BLOCKED"


@pytest.mark.asyncio
async def test_probe_web_target_detects_cloudflare_challenge(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx
    from app.orchestrator import _build_tool_statuses
    from app.scanners.web_probe import probe_web_target

    monkeypatch.setattr("app.scanners.web_probe.validate_repo_url", lambda u: u)
    monkeypatch.setattr("app.scanners.web_probe._check_tls_sync", lambda h, p, t: ("TLSv1.3", 90))

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            headers={
                "cf-ray": "abc123",
                "cf-mitigated": "challenge",
                "content-security-policy": "default-src 'none'; script-src https://challenges.cloudflare.com",
            },
            text="<html><title>Just a moment...</title></html>",
        )

    transport = httpx.MockTransport(_handler)
    findings, warnings, posture = await probe_web_target("https://cf-protected.example.com", http_transport=transport)
    assert posture is not None
    assert any("WAF/Bot Challenge detected" in w for w in warnings)
    assert any("Web WAF Challenge" in f.title for f in findings)

    statuses = _build_tool_statuses(
        findings,
        warnings,
        Settings(ENABLE_DAST_SCAN=True),
        target_url="https://cf-protected.example.com",
        enable_dast=True,
    )
    dast_st = next(s for s in statuses if s.name == "Automated DAST (ZAP / Nuclei)")
    assert dast_st.status == "error"
    assert "WAF/Bot Challenge detected" in dast_st.detail

