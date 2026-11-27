import json
import re
import httpx
from app.config import Settings
from app.models import AuditSummary, Finding, Severity

_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def _build_completions_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"
    if cleaned.endswith("/chat/completions"):
        return cleaned
    return f"{cleaned}/chat/completions"


def _parse_llm_json(content: str) -> dict:
    stripped = _FENCE_RE.sub("", content.strip()).strip()
    return json.loads(stripped)

_SYSTEM_PROMPT = (
    "You are a Principal Security Auditor for Vibe-Audit Kit. "
    "Analyze the provided secret-masked findings and return valid JSON with exactly 3 fields: "
    "`executive_summary` (string), `business_risks` (list[str] in clear business English for founders), "
    "and `recommended_next_steps` (list[str]). Do not wrap in markdown code blocks."
)


def _fallback_summary(findings: list[Finding]) -> AuditSummary:
    crit = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in findings if f.severity == Severity.HIGH)
    med = sum(1 for f in findings if f.severity == Severity.MEDIUM)

    risks: list[str] = []
    if any(f.layer == "secrets" for f in findings):
        risks.append("Exposed API keys or credentials could allow attackers to drain AI/cloud quotas or hijack third-party services.")
    if any(f.layer == "baas" for f in findings):
        risks.append("Permissive BaaS/RLS configuration exposes customer records to unauthorized public API reads.")
    if any(f.layer in {"sast", "deps", "container"} for f in findings):
        risks.append("Source code, dependencies, or container images contain exploitable vulnerabilities or supply-chain risks.")
    if not risks:
        risks.append("No critical automated findings detected in this scan; manual business-logic review is still advised.")

    return AuditSummary(
        critical_count=crit,
        high_count=high,
        medium_count=med,
        executive_summary=f"Automated audit detected {crit} Critical, {high} High, and {med} Medium findings.",
        business_risks=risks,
        recommended_next_steps=[
            "Revoke and rotate all exposed API keys and credentials immediately.",
            "Deploy behind a hardened Production Blueprint with WAF, AI Cost-Guard Gateway, and automated backups.",
            "Enable CI/CD security guardrails to block future PRs containing secrets or critical vulnerabilities.",
        ],
    )


async def summarize_findings(
    findings: list[Finding],
    settings: Settings,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[AuditSummary, list[str]]:
    """Generate a business-impact summary via LLM with rule-based fallback."""
    warnings: list[str] = []
    base = _fallback_summary(findings)

    if not settings.LLM_BASE_URL:
        return base, warnings

    compact_findings = [
        {
            "layer": f.layer,
            "severity": f.severity.value,
            "title": f.title,
            "file": f.file_path,
            "evidence": f.evidence,
        }
        for f in findings[:40]
    ]
    payload = {
        "model": settings.LLM_MODEL,
        "messages": [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(compact_findings, ensure_ascii=False)},
        ],
        "temperature": 0.2,
    }
    headers = {"Content-Type": "application/json"}
    if settings.LLM_API_KEY:
        headers["Authorization"] = f"Bearer {settings.LLM_API_KEY}"

    url = _build_completions_url(settings.LLM_BASE_URL)
    try:
        async with httpx.AsyncClient(timeout=30.0, transport=http_transport) as client:
            resp = await client.post(url, json=payload, headers=headers)
        if resp.status_code != 200:
            warnings.append(f"LLM summarizer returned HTTP {resp.status_code}; used fallback template.")
            return base, warnings
        content = resp.json()["choices"][0]["message"]["content"]
        parsed = _parse_llm_json(content)
        return AuditSummary(
            critical_count=base.critical_count,
            high_count=base.high_count,
            medium_count=base.medium_count,
            executive_summary=str(parsed.get("executive_summary", base.executive_summary)),
            business_risks=[str(x) for x in parsed.get("business_risks", base.business_risks)],
            recommended_next_steps=[str(x) for x in parsed.get("recommended_next_steps", base.recommended_next_steps)],
        ), warnings
    except (httpx.HTTPError, KeyError, IndexError, ValueError, TypeError) as exc:
        warnings.append(f"LLM summarizer failed ({exc}); used fallback template.")
        return base, warnings
