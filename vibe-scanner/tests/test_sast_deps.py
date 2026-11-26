import asyncio
import json
from datetime import datetime, timedelta, timezone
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
