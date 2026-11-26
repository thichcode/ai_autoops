import json
import sys
from pathlib import Path


def build_pr_comment(gitleaks_path: Path, semgrep_path: Path) -> str:
    """Build a markdown PR comment with AI-ready fix prompts from scanner JSON."""
    secrets: list[dict] = []
    if gitleaks_path.is_file() and gitleaks_path.read_text(encoding="utf-8", errors="ignore").strip():
        try:
            data = json.loads(gitleaks_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                secrets = data
        except json.JSONDecodeError:
            pass

    sast_issues: list[dict] = []
    if semgrep_path.is_file() and semgrep_path.read_text(encoding="utf-8", errors="ignore").strip():
        try:
            data = json.loads(semgrep_path.read_text(encoding="utf-8"))
            sast_issues = data.get("results", [])
        except json.JSONDecodeError:
            pass

    lines = ["## Vibe-Audit Guardrail — Phát hiện rủi ro chặn Deploy", ""]
    if secrets:
        lines.append(f"### 1. Rò rỉ Secret ({len(secrets)})")
        for s in secrets[:10]:
            lines.append(f"- `{s.get('RuleID', 'secret')}` tại `{s.get('File', '')}:{s.get('StartLine', '')}`")
        lines.append("")

    if sast_issues:
        lines.append(f"### 2. Lỗi Bảo mật Mã nguồn ({len(sast_issues)})")
        for item in sast_issues[:10]:
            msg = item.get("extra", {}).get("message", "")
            lines.append(
                f"- `{item.get('check_id', 'rule')}` tại `{item.get('path', '')}:{item.get('start', {}).get('line', '')}` — {msg}"
            )
        lines.append("")

    lines.extend([
        "### Prompt sửa lỗi cho AI (Copy & dán vào Cursor/Claude/Antigravity)",
        "```text",
        "Hãy sửa các lỗi bảo mật sau trước khi merge PR:",
    ])
    for s in secrets[:5]:
        lines.append(f"- Xóa secret cứng ({s.get('RuleID')}) khỏi {s.get('File')}:{s.get('StartLine')} và chuyển sang biến môi trường server-side.")
    for item in sast_issues[:5]:
        lines.append(f"- Vá lỗi {item.get('check_id')} tại {item.get('path')}:{item.get('start', {}).get('line')}: {item.get('extra', {}).get('message', '')}")
    lines.append("```")
    return "\n".join(lines)


if __name__ == "__main__":
    gl = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("gitleaks.json")
    sg = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("semgrep.json")
    print(build_pr_comment(gl, sg))
