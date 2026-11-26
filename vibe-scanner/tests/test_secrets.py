import asyncio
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
    (tmp_path / "src" / "config.ts").write_text("export const k = process.env.VITE_STRIPE_SECRET_KEY;\n")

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
    trufflehog_out = (
        json.dumps({
            "DetectorName": "OpenAI",
            "Verified": True,
            "Raw": "sk-live-9876543210fedcba",
            "SourceMetadata": {"Data": {"Git": {"file": "index.js", "line": 12}}},
        })
        + "\n"
        + json.dumps({
            "DetectorName": "URI",
            "Verified": False,
            "Raw": "http://proxy.internal:443",
            "SourceMetadata": {"Data": {"Git": {"file": "app.py", "line": 53}}},
        })
        + "\n"
        + json.dumps({
            "DetectorName": "Postgres",
            "Verified": False,
            "Raw": "postgres://user:dummy@localhost:5432/testdb",
            "SourceMetadata": {"Data": {"Git": {"file": "backend/e2e/secret_redactor_test.go", "line": 47}}},
        })
        + "\n"
    )

    async def fake_run_cmd(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        if cmd[0] == "gitleaks":
            return (1, gitleaks_out, "")
        if cmd[0] == "trufflehog":
            return (0, trufflehog_out, "")
        return (0, "", "")

    monkeypatch.setattr("app.scanners.secrets._run_command", fake_run_cmd)
    findings, warnings = asyncio.run(scan_secrets(tmp_path, timeout=30))

    assert warnings == []
    assert any(f.severity == Severity.CRITICAL and "NEXT_PUBLIC_OPENAI_API_KEY" in f.title for f in findings)
    assert any("sk-p...7890" in f.evidence for f in findings)
    assert all("secret1234567890" not in f.evidence for f in findings)
    assert any(f.layer == "secrets" and "ghp_...ghij" in f.evidence for f in findings)
    assert any(f.layer == "secrets" and "sk-l...dcba" in f.evidence for f in findings)
    assert not any("URI" in f.title for f in findings)
    assert not any("secret_redactor_test.go" in f.file_path for f in findings)
