import json
from pathlib import Path
import pytest
from app.config import Settings
from app.scanners.dast_scanner import scan_dast


@pytest.mark.asyncio
async def test_dast_disabled_by_default() -> None:
    findings, warnings = await scan_dast("https://example.com", Settings(ENABLE_DAST_SCAN=False))
    assert findings == []
    assert warnings == []


@pytest.mark.asyncio
async def test_dast_ssrf_guard_skips_private_ip() -> None:
    findings, warnings = await scan_dast("http://127.0.0.1:8080", Settings(ENABLE_DAST_SCAN=True))
    assert findings == []
    assert any("DAST skipped:" in w for w in warnings)


@pytest.mark.asyncio
async def test_dast_missing_binaries_skips_gracefully(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr("app.scanners.dast_scanner.shutil.which", lambda _: None)
    findings, warnings = await scan_dast("https://example.com", Settings(ENABLE_DAST_SCAN=True))
    assert findings == []
    assert any("DAST skipped:" in w for w in warnings)


@pytest.mark.asyncio
async def test_dast_nuclei_baseline_parses_jsonl(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: "/usr/bin/nuclei" if name == "nuclei" else None,
    )
    recorded_cmds: list[list[str]] = []

    async def _fake_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        recorded_cmds.append(cmd)
        line1 = json.dumps(
            {
                "template-id": "exposed-env",
                "matched-at": "https://example.com/.env",
                "info": {
                    "name": "Exposed .env File",
                    "severity": "critical",
                    "remediation": "Remove .env from webroot.",
                },
            }
        )
        line2 = json.dumps(
            {
                "template-id": "weak-tls",
                "matched-at": "https://example.com",
                "info": {"name": "Weak Cipher", "severity": "medium"},
            }
        )
        return 0, f"{line1}\n{line2}\n", ""

    findings, warnings = await scan_dast(
        "https://example.com",
        Settings(ENABLE_DAST_SCAN=True, DAST_TOOL="auto"),
        runner=_fake_runner,
    )
    assert warnings == []
    assert len(findings) == 2
    assert findings[0].layer == "dast"
    assert findings[0].severity.value == "critical"
    assert "Exposed .env File" in findings[0].title
    assert "-tags" in recorded_cmds[0]
    assert "misconfig,exposure,headers,ssl,tech" in recorded_cmds[0]


@pytest.mark.asyncio
async def test_dast_zap_baseline_parses_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: "/usr/bin/zap-baseline.py" if name == "zap-baseline.py" else None,
    )

    async def _fake_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        j_idx = cmd.index("-J")
        out_path = Path(cmd[j_idx + 1])
        out_path.write_text(
            json.dumps(
                {
                    "site": [
                        {
                            "@name": "https://example.com",
                            "alerts": [
                                {
                                    "alert": "SQL Injection",
                                    "riskcode": "3",
                                    "solution": "Use parameterized queries.",
                                    "instances": [{"uri": "https://example.com/search?q=1"}],
                                }
                            ],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        return 2, "", ""

    findings, warnings = await scan_dast(
        "https://example.com",
        Settings(ENABLE_DAST_SCAN=True, DAST_TOOL="zap"),
        runner=_fake_runner,
    )
    assert warnings == []
    assert len(findings) == 1
    assert findings[0].layer == "dast"
    assert findings[0].severity.value == "high"
    assert "SQL Injection" in findings[0].title


@pytest.mark.asyncio
async def test_dast_active_requires_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: "/usr/bin/nuclei" if name == "nuclei" else None,
    )
    recorded_cmds: list[list[str]] = []

    async def _fake_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        recorded_cmds.append(cmd)
        return 0, "", ""

    # Without allowlist -> blocked + falls back to baseline tags
    _, warnings1 = await scan_dast(
        "https://staging.example.com",
        Settings(ENABLE_DAST_SCAN=True, ENABLE_ACTIVE_DAST=True, DAST_ALLOWLIST_HOSTS="other.example.com"),
        runner=_fake_runner,
    )
    assert any("DAST active mode blocked" in w for w in warnings1)
    assert "misconfig,exposure,headers,ssl,tech" in recorded_cmds[0]

    # With allowlist -> active tags used
    _, warnings2 = await scan_dast(
        "https://staging.example.com",
        Settings(ENABLE_DAST_SCAN=True, ENABLE_ACTIVE_DAST=True, DAST_ALLOWLIST_HOSTS="staging.example.com"),
        runner=_fake_runner,
    )
    assert warnings2 == []
    assert "cve,misconfig,exposure,xss,sqli,lfi,ssrf" in recorded_cmds[1]


@pytest.mark.asyncio
async def test_dast_zap_skips_bare_zaproxy_and_warns_missing_full_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    # Only bare 'zaproxy' exists -> should skip cleanly
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: "/usr/bin/zaproxy" if name == "zaproxy" else None,
    )
    findings, warnings = await scan_dast("https://example.com", Settings(ENABLE_DAST_SCAN=True, DAST_TOOL="zap"))
    assert findings == []
    assert any("DAST skipped:" in w for w in warnings)

    # zap-baseline.py exists, active mode requested without zap-full-scan.py -> warn and run baseline
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: "/usr/bin/zap-baseline.py" if name == "zap-baseline.py" else None,
    )

    async def _fake_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        return 0, "", ""

    _, warnings2 = await scan_dast(
        "https://example.com",
        Settings(
            ENABLE_DAST_SCAN=True,
            ENABLE_ACTIVE_DAST=True,
            DAST_ALLOWLIST_HOSTS="example.com",
            DAST_TOOL="zap",
        ),
        runner=_fake_runner,
    )
    assert any("zap-full-scan.py" in w for w in warnings2)


@pytest.mark.asyncio
async def test_dast_timeout_and_nonzero_exit_emit_warnings(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: "/usr/bin/nuclei" if name == "nuclei" else None,
    )

    async def _timeout_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        raise asyncio.TimeoutError

    f1, w1 = await scan_dast("https://example.com", Settings(ENABLE_DAST_SCAN=True), runner=_timeout_runner)
    assert f1 == []
    assert any("timed out" in w for w in w1)

    async def _err_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        return 2, "", "fatal nuclei error"

    f2, w2 = await scan_dast("https://example.com", Settings(ENABLE_DAST_SCAN=True), runner=_err_runner)
    assert f2 == []
    assert any("nuclei error" in w for w in w2)


@pytest.mark.asyncio
async def test_dast_request_override_runs_when_server_default_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: "/usr/bin/nuclei" if name == "nuclei" else None,
    )

    async def _fake_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        return 0, "", ""

    findings, warnings = await scan_dast(
        "https://example.com",
        Settings(ENABLE_DAST_SCAN=False),
        runner=_fake_runner,
        enable_dast=True,
        dast_tool="nuclei",
    )
    assert findings == []
    assert warnings == []


@pytest.mark.asyncio
async def test_dast_both_runs_nuclei_then_zap_sequentially(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: f"/usr/bin/{name}" if name in {"nuclei", "zap-baseline.py"} else None,
    )
    order: list[str] = []

    async def _fake_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        if "nuclei" in cmd[0]:
            order.append("nuclei")
            line = json.dumps({"template-id": "t1", "matched-at": "https://example.com", "info": {"name": "N1", "severity": "high"}})
            return 0, f"{line}\n", ""
        order.append("zap")
        j_idx = cmd.index("-J")
        Path(cmd[j_idx + 1]).write_text(
            json.dumps({"site": [{"alerts": [{"alert": "Z1", "riskcode": "2", "instances": [{"uri": "https://example.com"}]}]}]}),
            encoding="utf-8",
        )
        return 2, "", ""

    findings, warnings = await scan_dast(
        "https://example.com",
        Settings(ENABLE_DAST_SCAN=True, DAST_TOOL="both"),
        runner=_fake_runner,
    )
    assert order == ["nuclei", "zap"]
    assert warnings == []
    assert len(findings) == 2
    assert any("Nuclei" in f.title for f in findings)
    assert any("ZAP" in f.title for f in findings)


@pytest.mark.asyncio
async def test_dast_zap_uses_docker_fallback_when_cli_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: "/usr/bin/docker" if name == "docker" else None,
    )
    recorded: list[list[str]] = []

    async def _fake_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        recorded.append(cmd)
        v_idx = cmd.index("-v")
        host_dir = Path(cmd[v_idx + 1].rsplit(":", 1)[0])
        (host_dir / "zap-report.json").write_text(
            json.dumps({"site": [{"alerts": [{"alert": "ZAP Docker", "riskcode": "3", "instances": [{"uri": "https://example.com"}]}]}]}),
            encoding="utf-8",
        )
        return 2, "", ""

    findings, warnings = await scan_dast(
        "https://example.com",
        Settings(ENABLE_DAST_SCAN=True, DAST_TOOL="zap"),
        runner=_fake_runner,
    )
    assert warnings == []
    assert len(findings) == 1
    assert "ZAP Docker" in findings[0].title
    assert recorded[0][0] == "/usr/bin/docker"
    assert "ghcr.io/zaproxy/zaproxy:stable" in recorded[0]


@pytest.mark.asyncio
async def test_dast_ffuf_parses_json_and_maps_severity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: "/usr/bin/ffuf" if name == "ffuf" else None,
    )
    recorded: list[list[str]] = []

    async def _fake_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        recorded.append(cmd)
        o_idx = cmd.index("-o")
        out_path = Path(cmd[o_idx + 1])
        out_path.write_text(
            json.dumps(
                {
                    "results": [
                        {"input": {"FUZZ": ".env"}, "status": 200, "length": 128, "url": "https://example.com/.env"},
                        {"input": {"FUZZ": "swagger.json"}, "status": 200, "length": 4096, "url": "https://example.com/swagger.json"},
                        {"input": {"FUZZ": "admin"}, "status": 200, "length": 2048, "url": "https://example.com/admin"},
                        {"input": {"FUZZ": "robots.txt"}, "status": 200, "length": 42, "url": "https://example.com/robots.txt"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        return 0, "", ""

    findings, warnings = await scan_dast(
        "https://example.com",
        Settings(ENABLE_DAST_SCAN=True, DAST_TOOL="ffuf"),
        runner=_fake_runner,
    )
    assert warnings == []
    assert len(findings) == 3
    assert findings[0].severity.value == "critical"
    assert ".env" in findings[0].title
    assert findings[1].severity.value == "high"
    assert "swagger.json" in findings[1].title
    assert findings[2].severity.value == "medium"
    assert "-rate" in recorded[0]


@pytest.mark.asyncio
async def test_dast_ffuf_filters_spa_soft_404(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: "/usr/bin/ffuf" if name == "ffuf" else None,
    )

    async def _fake_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        out_path = Path(cmd[cmd.index("-o") + 1])
        spa_results = [
            {"input": {"FUZZ": p}, "status": 200, "length": 1520, "url": f"https://example.com/{p}"}
            for p in [".env", ".git/HEAD", "admin", "metrics", "graphql"]
        ]
        spa_results.append({"input": {"FUZZ": "backup.sql"}, "status": 200, "length": 99999, "url": "https://example.com/backup.sql"})
        out_path.write_text(json.dumps({"results": spa_results}), encoding="utf-8")
        return 0, "", ""

    findings, warnings = await scan_dast(
        "https://example.com",
        Settings(ENABLE_DAST_SCAN=True, DAST_TOOL="ffuf"),
        runner=_fake_runner,
    )
    assert warnings == []
    assert len(findings) == 1
    assert "backup.sql" in findings[0].title


@pytest.mark.asyncio
async def test_dast_all_runs_nuclei_zap_and_ffuf(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    monkeypatch.setattr(
        "app.scanners.dast_scanner.shutil.which",
        lambda name: f"/usr/bin/{name}" if name in {"nuclei", "zap-baseline.py", "ffuf"} else None,
    )
    order: list[str] = []

    async def _fake_runner(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        if "nuclei" in cmd[0]:
            order.append("nuclei")
            return 0, json.dumps({"template-id": "n1", "matched-at": "https://example.com", "info": {"name": "N1", "severity": "medium"}}), ""
        if "ffuf" in cmd[0]:
            order.append("ffuf")
            Path(cmd[cmd.index("-o") + 1]).write_text(
                json.dumps({"results": [{"input": {"FUZZ": ".env"}, "status": 200, "length": 88}]}),
                encoding="utf-8",
            )
            return 0, "", ""
        order.append("zap")
        Path(cmd[cmd.index("-J") + 1]).write_text(
            json.dumps({"site": [{"alerts": [{"alert": "Z1", "riskcode": "2", "instances": [{"uri": "https://example.com"}]}]}]}),
            encoding="utf-8",
        )
        return 2, "", ""

    findings, warnings = await scan_dast(
        "https://example.com",
        Settings(ENABLE_DAST_SCAN=True, DAST_TOOL="all"),
        runner=_fake_runner,
    )
    assert order == ["nuclei", "zap", "ffuf"]
    assert warnings == []
    assert len(findings) == 3


@pytest.mark.asyncio
async def test_dast_zap_playwright_crawls_and_parses_alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    import types

    monkeypatch.setattr("app.scanners.dast_scanner.validate_repo_url", lambda u: u)
    visited: list[str] = []

    class _FakePage:
        async def goto(self, url: str, **kwargs) -> None:
            visited.append(url)

        async def eval_on_selector_all(self, selector: str, expr: str) -> list[str]:
            return ["https://example.com/dashboard", "https://example.com/logout", "https://other.com/ext"]

    class _FakeContext:
        async def new_page(self) -> _FakePage:
            return _FakePage()

        async def close(self) -> None:
            return None

    class _FakeBrowser:
        async def new_context(self, **kwargs) -> _FakeContext:
            return _FakeContext()

        async def close(self) -> None:
            return None

    class _FakeChromium:
        async def launch(self, **kwargs) -> _FakeBrowser:
            return _FakeBrowser()

    class _FakePlaywrightCM:
        async def __aenter__(self):
            return types.SimpleNamespace(chromium=_FakeChromium())

        async def __aexit__(self, *args) -> None:
            return None

    class _FakeZAPv2:
        def __init__(self, **kwargs) -> None:
            self.core = types.SimpleNamespace(
                new_session=lambda name, overwrite: None,
                alerts=lambda baseurl: [
                    {"alert": "Missing CSP", "risk": "Medium", "url": "https://example.com/dashboard", "solution": "Add CSP"},
                    {"alert": "SQL Injection", "risk": "High", "url": "https://example.com/api", "solution": "Use params"},
                    {"alert": "Info Noise", "risk": "Informational", "url": "https://example.com"},
                ],
            )
            self.pscan = types.SimpleNamespace(records_to_scan="0")

    monkeypatch.setitem(sys.modules, "playwright.async_api", types.SimpleNamespace(async_playwright=lambda: _FakePlaywrightCM()))
    monkeypatch.setitem(sys.modules, "playwright", types.SimpleNamespace())
    monkeypatch.setitem(sys.modules, "zapv2", types.SimpleNamespace(ZAPv2=_FakeZAPv2))

    findings, warnings = await scan_dast(
        "https://example.com",
        Settings(ENABLE_DAST_SCAN=True, DAST_TOOL="zap_playwright", ZAP_DAEMON_URL="http://zap:8080"),
    )
    assert warnings == []
    assert visited == ["https://example.com", "https://example.com/dashboard"]
    assert len(findings) == 2
    assert findings[0].severity.value == "medium"
    assert findings[1].severity.value == "high"
    assert "ZAP+Playwright" in findings[0].title


