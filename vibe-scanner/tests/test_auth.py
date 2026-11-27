import json
from pathlib import Path
import httpx
from fastapi.testclient import TestClient
from app.auth import OTPManager, sign_session, verify_session
from app.config import Settings
from app.main import create_app


def test_otp_manager_single_use_and_lockout() -> None:
    mgr = OTPManager()
    code = mgr.issue_otp("1.2.3.4")
    assert len(code) == 6 and code.isdigit()

    for _ in range(5):
        assert mgr.verify_otp("000000") is False
    # Locked out after 5 wrong attempts even with real code
    assert mgr.verify_otp(code) is False

    code2 = mgr.issue_otp("1.2.3.4")
    assert mgr.verify_otp(code2) is True
    # Single-use
    assert mgr.verify_otp(code2) is False

    # Different IPs do not overwrite each other's active OTP
    code_a = mgr.issue_otp("10.0.0.1")
    code_b = mgr.issue_otp("10.0.0.2")
    assert mgr.verify_otp(code_a) is True
    assert mgr.verify_otp(code_b) is True


def test_session_signing_roundtrip() -> None:
    token = sign_session("my-secret", "admin", ttl_seconds=60)
    assert verify_session("my-secret", token) == "admin"
    assert verify_session("wrong-secret", token) is None
    expired = sign_session("my-secret", "admin", ttl_seconds=-10)
    assert verify_session("my-secret", expired) is None


def test_telegram_otp_login_flow(tmp_path: Path) -> None:
    sent_codes: list[str] = []

    def fake_tg(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        sent_codes.append(body["text"])
        return httpx.Response(200, json={"ok": True})

    settings = Settings(
        DATA_DIR=tmp_path / "data",
        TEMP_SCAN_DIR=tmp_path / "tmp",
        TELEGRAM_BOT_TOKEN="123:ABC",
        TELEGRAM_CHAT_ID="999999",
        SESSION_SECRET="test-session-secret",
    )
    app = create_app(settings, telegram_transport=httpx.MockTransport(fake_tg))
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/login").status_code == 200
        r_home = client.get("/", follow_redirects=False)
        assert r_home.status_code == 302
        assert r_home.headers["location"] == "/login"
        assert client.get("/api/v1/scans").status_code == 401

        assert client.post("/api/v1/auth/request-otp").status_code == 200
        assert len(sent_codes) == 1
        code = "".join(ch for ch in sent_codes[0].split("OTP:")[1] if ch.isdigit())[:6]

        assert client.post("/api/v1/auth/verify-otp", json={"code": "999999"}).status_code == 401
        v_resp = client.post("/api/v1/auth/verify-otp", json={"code": code})
        assert v_resp.status_code == 200
        assert "vibe_session" in client.cookies

        assert client.get("/").status_code == 200
        assert client.get("/api/v1/scans").status_code == 200

        assert client.post("/api/v1/auth/logout").status_code == 200
        assert client.get("/api/v1/scans").status_code == 401


def test_login_page_and_request_otp_enforce_turnstile(tmp_path: Path) -> None:
    def fake_tg(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    def fake_ts(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        assert "remoteip=unknown" not in body
        ok = "response=good-ts" in body
        return httpx.Response(200, json={"success": ok, "error-codes": [] if ok else ["invalid-input-response"]})

    settings = Settings(
        DATA_DIR=tmp_path / "data",
        TEMP_SCAN_DIR=tmp_path / "tmp",
        TELEGRAM_BOT_TOKEN="123:ABC",
        TELEGRAM_CHAT_ID="999999",
        SESSION_SECRET="test-session-secret",
        TURNSTILE_SITE_KEY="1x00000000000000000000AA",
        TURNSTILE_SECRET_KEY="1x0000000000000000000000000000000AA",
    )
    app = create_app(
        settings,
        turnstile_transport=httpx.MockTransport(fake_ts),
        telegram_transport=httpx.MockTransport(fake_tg),
    )
    with TestClient(app) as client:
        login_html = client.get("/login").text
        assert "cf-turnstile" in login_html
        assert client.post("/api/v1/auth/request-otp").status_code == 403
        assert client.post("/api/v1/auth/request-otp", json={"turnstile_token": "bad"}).status_code == 403
        assert client.post("/api/v1/auth/request-otp", json={"turnstile_token": "good-ts"}).status_code == 200
