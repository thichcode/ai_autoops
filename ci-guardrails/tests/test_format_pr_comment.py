import json
from pathlib import Path
from format_pr_comment import build_pr_comment


def test_build_pr_comment_formats_secrets_and_sast(tmp_path: Path) -> None:
    gl_file = tmp_path / "gitleaks.json"
    sg_file = tmp_path / "semgrep.json"
    gl_file.write_text(json.dumps([{"RuleID": "openai-key", "File": ".env", "StartLine": 2}]))
    sg_file.write_text(json.dumps({
        "results": [{
            "check_id": "python.lang.security.audit.sql-injection",
            "path": "app/db.py",
            "start": {"line": 14},
            "extra": {"severity": "ERROR", "message": "Possible SQL injection"},
        }]
    }))

    md = build_pr_comment(gl_file, sg_file)
    assert "Vibe-Audit Guardrail" in md
    assert "openai-key" in md
    assert "sql-injection" in md
    assert "Prompt sửa lỗi cho AI" in md
