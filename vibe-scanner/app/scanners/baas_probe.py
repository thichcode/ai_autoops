import re
from pathlib import Path
import httpx
from app.models import Finding, Severity

_SUPABASE_URL_RE = re.compile(r"(https://[a-zA-Z0-9-]+\.supabase\.co)")
_SUPABASE_ANON_RE = re.compile(
    r"(?:SUPABASE_ANON_KEY|NEXT_PUBLIC_SUPABASE_ANON_KEY|VITE_SUPABASE_ANON_KEY)\s*[:=]\s*['\"]?([A-Za-z0-9._-]{20,})['\"]?"
)
_SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "__pycache__", ".venv"}


def _extract_supabase_creds(repo_path: Path) -> tuple[str | None, str | None]:
    url: str | None = None
    anon_key: str | None = None
    for path in repo_path.rglob("*"):
        if not path.is_file() or any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.stat().st_size > 500_000:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if url is None:
            m_url = _SUPABASE_URL_RE.search(text)
            if m_url:
                url = m_url.group(1).rstrip("/")
        if anon_key is None:
            m_key = _SUPABASE_ANON_RE.search(text)
            if m_key:
                anon_key = m_key.group(1)
        if url and anon_key:
            break
    return url, anon_key


async def probe_baas(
    repo_path: Path,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[list[Finding], list[str]]:
    """Perform read-only BaaS exposure checks (e.g., Supabase RLS disabled)."""
    warnings: list[str] = []
    supabase_url, anon_key = _extract_supabase_creds(repo_path)
    if not supabase_url or not anon_key:
        return [], warnings

    findings: list[Finding] = []
    headers = {"apikey": anon_key, "Authorization": f"Bearer {anon_key}"}
    async with httpx.AsyncClient(timeout=10.0, transport=http_transport) as client:
        try:
            spec_resp = await client.get(f"{supabase_url}/rest/v1/", headers=headers)
        except httpx.HTTPError as exc:
            warnings.append(f"Supabase probe failed: {exc}")
            return findings, warnings

        if spec_resp.status_code != 200:
            return findings, warnings

        paths = spec_resp.json().get("paths", {})
        tables = [p.lstrip("/") for p in paths if p != "/" and not p.startswith("/rpc/")]
        for table in tables[:15]:
            try:
                resp = await client.get(
                    f"{supabase_url}/rest/v1/{table}",
                    params={"limit": "1"},
                    headers=headers,
                )
            except httpx.HTTPError:
                continue
            if resp.status_code == 200:
                try:
                    rows = resp.json()
                except ValueError:
                    continue
                if isinstance(rows, list) and len(rows) > 0:
                    findings.append(
                        Finding(
                            layer="baas",
                            severity=Severity.CRITICAL,
                            title=f"Supabase table '{table}' publicly readable (RLS disabled or misconfigured)",
                            file_path=supabase_url,
                            evidence=f"GET /rest/v1/{table}?limit=1 returned HTTP 200 with {len(rows)} row(s)",
                            remediation=f"Enable Row Level Security (RLS) on '{table}' and add restrictive auth.uid() policies.",
                        )
                    )
    return findings, warnings
