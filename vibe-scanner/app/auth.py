import base64
from collections import defaultdict, deque
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import time
import httpx


def load_or_create_secret(data_dir: Path, configured_secret: str) -> str:
    """Return configured session secret or persist a generated secret in data_dir."""
    if configured_secret.strip():
        return configured_secret.strip()
    secret_file = data_dir / ".session_secret"
    if secret_file.is_file():
        return secret_file.read_text(encoding="utf-8").strip()
    data_dir.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_urlsafe(32)
    secret_file.write_text(generated, encoding="utf-8")
    return generated


def sign_session(secret: str, subject: str, ttl_seconds: int = 604800) -> str:
    """Create an HMAC-SHA256 signed session token."""
    payload = json.dumps({"sub": subject, "exp": int(time.time()) + ttl_seconds}, separators=(",", ":")).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(secret.encode("utf-8"), b64_payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64_payload}.{sig}"


def verify_session(secret: str, token: str) -> str | None:
    """Verify a signed session token and return its subject if valid and unexpired."""
    if "." not in token:
        return None
    b64_payload, sig = token.rsplit(".", 1)
    expected = hmac.new(secret.encode("utf-8"), b64_payload.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        padded = b64_payload + "=" * (-len(b64_payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        return str(data.get("sub", ""))
    except Exception:  # noqa: BLE001
        return None


class OTPManager:
    """In-memory single-use 6-digit OTP manager with rate-limit and lockout."""

    def __init__(self, ttl_seconds: int = 300, max_attempts: int = 5) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_attempts = max_attempts
        self._active_hash: str | None = None
        self._expires_at: float = 0.0
        self._attempts: int = 0
        self._req_buckets: dict[str, deque[float]] = defaultdict(deque)

    def can_request(self, client_ip: str, max_per_5m: int = 3) -> bool:
        now = time.monotonic()
        bucket = self._req_buckets[client_ip]
        while bucket and now - bucket[0] > 300.0:
            bucket.popleft()
        if len(bucket) >= max_per_5m:
            return False
        bucket.append(now)
        return True

    def issue_otp(self, client_ip: str) -> str:
        code = f"{secrets.randbelow(1_000_000):06d}"
        self._active_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
        self._expires_at = time.time() + self.ttl_seconds
        self._attempts = 0
        return code

    def verify_otp(self, code: str) -> bool:
        if not self._active_hash or time.time() > self._expires_at:
            self._active_hash = None
            return False
        candidate = hashlib.sha256(code.strip().encode("utf-8")).hexdigest()
        if hmac.compare_digest(candidate, self._active_hash):
            self._active_hash = None
            self._attempts = 0
            return True
        self._attempts += 1
        if self._attempts >= self.max_attempts:
            self._active_hash = None
        return False


async def send_telegram_otp(
    bot_token: str,
    chat_ids: str,
    code: str,
    client_ip: str,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> None:
    """Send 6-digit OTP code to configured Telegram chat ID(s)."""
    targets = [c.strip() for c in chat_ids.split(",") if c.strip()]
    if not targets:
        raise RuntimeError("No TELEGRAM_CHAT_ID configured")
    text = f"🔐 Vibe-Audit Kit OTP: {code}\nHiệu lực: 5 phút | IP: {client_ip}"
    async with httpx.AsyncClient(timeout=10.0, transport=http_transport) as client:
        for chat_id in targets:
            resp = await client.post(
                f"https://api.telegram.org/bot{bot_token}/sendMessage",
                json={"chat_id": chat_id, "text": text},
            )
            if resp.status_code != 200:
                raise RuntimeError(f"Telegram API error HTTP {resp.status_code}")
