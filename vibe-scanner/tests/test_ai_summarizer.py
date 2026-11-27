import asyncio
import json
from pathlib import Path
import httpx
from app.ai_summarizer import summarize_findings
from app.config import Settings
from app.models import Finding, ScanJob, ScanStatus, Severity, ToolStatus
from app.report import render_report_html


def test_summarizer_calls_llm_and_falls_back_on_error() -> None:
    findings = [
        Finding(
            layer="secrets",
            severity=Severity.CRITICAL,
            title="Exposed Key",
            file_path=".env",
            line=1,
            evidence="sk-p...wxyz",
            remediation="Rotate key",
        )
    ]
    settings = Settings(LLM_BASE_URL="https://llm.local/v1", LLM_API_KEY="test-key", LLM_MODEL="gpt-4o-mini")

    def ok_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert "sk-p...wxyz" in json.dumps(body)
        return httpx.Response(200, json={
            "choices": [{
                "message": {
                    "content": json.dumps({
                        "executive_summary": "Detected 1 critical vulnerability.",
                        "business_risks": ["Attackers can drain your API quota."],
                        "recommended_next_steps": ["Revoke key and deploy AI Cost-Guard."],
                    })
                }
            }]
        })

    summary, warnings = asyncio.run(summarize_findings(findings, settings, http_transport=httpx.MockTransport(ok_handler)))
    assert warnings == []
    assert "critical" in summary.executive_summary.lower()

    def fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    fb_summary, fb_warnings = asyncio.run(summarize_findings(findings, settings, http_transport=httpx.MockTransport(fail_handler)))
    assert len(fb_warnings) == 1
    assert fb_summary.critical_count == 1


def test_summarizer_normalizes_url_and_strips_markdown_fences() -> None:
    findings = [Finding(layer="sast", severity=Severity.HIGH, title="XSS")]
    settings = Settings(
        LLM_BASE_URL="api.example.com/v1/chat/completions",
        LLM_API_KEY="k",
        LLM_MODEL="m",
    )

    def fenced_handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://api.example.com/v1/chat/completions"
        return httpx.Response(200, json={
            "choices": [{
                "message": {
                    "content": '```json\n{"executive_summary": "Fenced OK", "business_risks": ["R1"], "recommended_next_steps": ["S1"]}\n```'
                }
            }]
        })

    summary, warnings = asyncio.run(summarize_findings(findings, settings, http_transport=httpx.MockTransport(fenced_handler)))
    assert warnings == []
    assert summary.executive_summary == "Fenced OK"


def test_render_report_html() -> None:
    job = ScanJob(
        scan_id="s1",
        repo_url="https://github.com/org/app",
        status=ScanStatus.COMPLETED,
        tool_statuses=[
            ToolStatus(name="Gitleaks", status="pass", findings_count=1),
            ToolStatus(name="Semgrep", status="failed", findings_count=0, detail="timed out"),
        ],
    )
    html = render_report_html(job)
    assert "Vibe-Audit Kit" in html
    assert "https://github.com/org/app" in html
    assert "Gitleaks" in html and "PASS" in html.upper()
    assert "Semgrep" in html and "FAILED" in html.upper()
