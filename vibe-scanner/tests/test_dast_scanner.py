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
