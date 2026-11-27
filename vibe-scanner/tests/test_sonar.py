import asyncio
from pathlib import Path
import httpx
import pytest
from app.models import Severity
from app.scanners.sonar import scan_sonar


def test_scan_sonar_skips_when_unconfigured(tmp_path: Path) -> None:
    findings, warnings = asyncio.run(scan_sonar(tmp_path, scan_id="s1", sonar_host_url="", sonar_token=""))
    assert findings == []
    assert warnings == []


def test_scan_sonar_runs_cli_and_parses_issues_and_duplication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report_dir = tmp_path / ".scannerwork"
    report_dir.mkdir(parents=True)
    (report_dir / "report-task.txt").write_text("ceTaskId=task-99\n")

    called_paths: list[str] = []

    async def fake_run_cmd(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        assert cmd[0] == "sonar-scanner"
        assert "/api/projects/create" in called_paths
        return (0, "EXECUTION SUCCESS", "")

    def handler(request: httpx.Request) -> httpx.Response:
        called_paths.append(request.url.path)
        assert request.headers.get("authorization", "").startswith("Basic ")
        if request.url.path == "/api/projects/create":
            assert request.method == "POST"
            return httpx.Response(200, json={"project": {"key": "vibe-s1"}})
        if request.url.path == "/api/ce/task":
            return httpx.Response(200, json={"task": {"status": "SUCCESS"}})
        if request.url.path == "/api/issues/search":
            return httpx.Response(200, json={
                "issues": [{
                    "severity": "BLOCKER",
                    "type": "VULNERABILITY",
                    "message": "Hardcoded SQL query",
                    "component": "vibe-s1:app/db.py",
                    "line": 22,
                }]
            })
        if request.url.path == "/api/hotspots/search":
            return httpx.Response(200, json={
                "hotspots": [{
                    "vulnerabilityProbability": "HIGH",
                    "message": "Make sure using weak hash is safe here",
                    "component": "vibe-s1:app/auth.py",
                    "line": 10,
                }]
            })
        if request.url.path == "/api/measures/component":
            return httpx.Response(200, json={
                "component": {
                    "measures": [
                        {"metric": "duplicated_lines_density", "value": "38.5"},
                        {"metric": "sqale_index", "value": "1440"},
                    ]
                }
            })
        return httpx.Response(404)

    monkeypatch.setattr("app.scanners.sonar._run_command", fake_run_cmd)
    findings, warnings = asyncio.run(
        scan_sonar(
            tmp_path,
            scan_id="s1",
            sonar_host_url="http://sonarqube:9000",
            sonar_token="sqp_test",
            http_transport=httpx.MockTransport(handler),
        )
    )
    assert warnings == []
    assert any(f.layer == "sonar" and f.severity == Severity.CRITICAL and "Hardcoded SQL" in f.title for f in findings)
    assert any(f.layer == "sonar" and "Hotspot" in f.title for f in findings)
    assert any(f.layer == "sonar" and "38.5%" in f.title for f in findings)
