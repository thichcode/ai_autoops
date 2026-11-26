import json
import httpx
from app.config import Settings
from app.models import AuditSummary, Finding, Severity

_SYSTEM_PROMPT = (
    "Bạn là Chuyên gia kiểm toán bảo mật (Security Auditor) cho hệ thống Vibe-Audit Kit. "
    "Hãy phân tích danh sách lỗ hổng đã được che secret và trả về JSON hợp lệ gồm đúng 3 trường: "
    "`executive_summary` (string), `business_risks` (list[str] bằng tiếng Việt dễ hiểu cho founder), "
    "và `recommended_next_steps` (list[str]). Không trả về markdown code block."
)


def _fallback_summary(findings: list[Finding]) -> AuditSummary:
    crit = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in findings if f.severity == Severity.HIGH)
    med = sum(1 for f in findings if f.severity == Severity.MEDIUM)

    risks: list[str] = []
    if any(f.layer == "secrets" for f in findings):
        risks.append("Rò rỉ API key/secret có thể bị kẻ xấu lợi dụng rút cạn hạn mức AI hoặc chiếm quyền dịch vụ bên thứ ba.")
    if any(f.layer == "baas" for f in findings):
        risks.append("Cấu hình BaaS/RLS lỏng lẻo cho phép truy cập trái phép dữ liệu khách hàng qua API công khai.")
    if any(f.layer in {"sast", "deps"} for f in findings):
        risks.append("Mã nguồn hoặc thư viện phụ thuộc chứa lỗ hổng bảo mật / package ảo có nguy cơ chèn mã độc.")
    if not risks:
        risks.append("Không phát hiện rủi ro nghiêm trọng trong lần quét tự động này; vẫn cần kiểm tra logic nghiệp vụ.")

    return AuditSummary(
        critical_count=crit,
        high_count=high,
        medium_count=med,
        executive_summary=f"Hệ thống ghi nhận {crit} lỗi Nghiêm trọng, {high} lỗi Cao và {med} lỗi Trung bình.",
        business_risks=risks,
        recommended_next_steps=[
            "Thu hồi và xoay vòng ngay toàn bộ API key/secret bị lộ.",
            "Triển khai Production Blueprint kèm AI Cost-Guard Gateway và Cloudflare WAF.",
            "Cài đặt CI/CD Guardrail để chặn commit chứa secret hoặc lỗ hổng mới.",
        ],
    )


async def summarize_findings(
    findings: list[Finding],
    settings: Settings,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[AuditSummary, list[str]]:
    """Generate a Vietnamese business-impact summary via LLM with rule-based fallback."""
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

    url = f"{settings.LLM_BASE_URL.rstrip('/')}/chat/completions"
    try:
        async with httpx.AsyncClient(timeout=30.0, transport=http_transport) as client:
            resp = await client.post(url, json=payload, headers=headers)
        if resp.status_code != 200:
            warnings.append(f"LLM summarizer returned HTTP {resp.status_code}; used fallback template.")
            return base, warnings
        content = resp.json()["choices"][0]["message"]["content"]
        parsed = json.loads(content)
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
