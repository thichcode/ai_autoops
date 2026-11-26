from pathlib import Path
import httpx
from fastapi.testclient import TestClient
import pytest
from app.config import Settings
from app.main import create_app


def test_api_scan_lifecycle_and_health(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = Settings(DATA_DIR=tmp_path / "data", TEMP_SCAN_DIR=tmp_path / "tmp")
    monkeypatch.setattr("app.main.validate_repo_url", lambda url: url)

    async def fake_run_scan(scan_id, repo_url, git_token, store, settings):
        job = store.get_job(scan_id)
        assert job is not None
        report_dir = settings.DATA_DIR / "reports" / scan_id
        report_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / "report.html").write_text("<html><body>OK</body></html>")
        (report_dir / "report.pdf").write_bytes(b"%PDF-1.4 fake")
        job.status = "completed"
        store.update_job(job)

    monkeypatch.setattr("app.main.run_scan_job", fake_run_scan)
    app = create_app(settings)
    with TestClient(app) as client:
        home = client.get("/")
        assert home.status_code == 200
        assert "Vibe-Audit Kit" in home.text
        assert "rescanRepo(" in home.text
        assert client.get("/health").status_code == 200
        resp = client.post("/api/v1/scans", json={"repo_url": "https://github.com/org/repo"})
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]
        assert client.get(f"/api/v1/scans/{scan_id}").json()["status"] == "completed"
        listing = client.get("/api/v1/scans").json()
        assert any(item["scan_id"] == scan_id for item in listing)
        assert client.get(f"/api/v1/scans/{scan_id}/report.html").status_code == 200
        assert client.get(f"/api/v1/scans/{scan_id}/report.pdf").status_code == 200


def test_api_basic_auth_protects_dashboard_and_api(tmp_path: Path) -> None:
    settings = Settings(
        DATA_DIR=tmp_path / "data",
        TEMP_SCAN_DIR=tmp_path / "tmp",
        BASIC_AUTH_USER="admin",
        BASIC_AUTH_PASS="s3cret",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/").status_code == 401
        assert client.get("/api/v1/scans").status_code == 401
        assert client.get("/", auth=("admin", "wrong")).status_code == 401
        assert client.get("/", auth=("admin", "s3cret")).status_code == 200


def test_api_turnstile_and_rate_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_turnstile(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        ok = "response=good-token" in body
        return httpx.Response(200, json={"success": ok})

    settings = Settings(
        DATA_DIR=tmp_path / "data",
        TEMP_SCAN_DIR=tmp_path / "tmp",
        TURNSTILE_SITE_KEY="1x00000000000000000000AA",
        TURNSTILE_SECRET_KEY="1x0000000000000000000000000000000AA",
        RATE_LIMIT_SCANS_PER_MINUTE=2,
    )
    monkeypatch.setattr("app.main.validate_repo_url", lambda url: url)

    async def noop_scan(*args, **kwargs):
        return None

    monkeypatch.setattr("app.main.run_scan_job", noop_scan)
    app = create_app(settings, turnstile_transport=httpx.MockTransport(fake_turnstile))
    with TestClient(app) as client:
        assert client.post("/api/v1/scans", json={"repo_url": "https://github.com/org/repo"}).status_code == 403
        assert client.post(
            "/api/v1/scans",
            json={"repo_url": "https://github.com/org/repo", "turnstile_token": "bad-token"},
        ).status_code == 403
        assert client.post(
            "/api/v1/scans",
            json={"repo_url": "https://github.com/org/repo", "turnstile_token": "good-token"},
        ).status_code == 202
        assert client.post(
            "/api/v1/scans",
            json={"repo_url": "https://github.com/org/repo", "turnstile_token": "good-token"},
        ).status_code == 202
        assert client.post(
            "/api/v1/scans",
            json={"repo_url": "https://github.com/org/repo", "turnstile_token": "good-token"},
        ).status_code == 429
