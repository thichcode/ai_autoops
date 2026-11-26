import asyncio
from pathlib import Path
import httpx
from app.models import Severity
from app.scanners.baas_probe import probe_baas


def test_probe_baas_detects_exposed_supabase_table(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(
        "NEXT_PUBLIC_SUPABASE_URL=https://demo123.supabase.co\n"
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake.sig\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        if request.url.path == "/rest/v1/":
            return httpx.Response(200, json={"paths": {"/users": {}, "/orders": {}}})
        if request.url.path == "/rest/v1/users":
            return httpx.Response(200, json=[{"id": 1, "email": "a@b.com"}])
        if request.url.path == "/rest/v1/orders":
            return httpx.Response(401, json={"message": "RLS enabled"})
        return httpx.Response(404)

    findings, warnings = asyncio.run(probe_baas(tmp_path, http_transport=httpx.MockTransport(handler)))
    assert warnings == []
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert "users" in findings[0].title
