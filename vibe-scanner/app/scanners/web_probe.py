from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import ssl
from urllib.parse import urlparse
import httpx
from app.git_utils import UnsafeRepoURLError, validate_repo_url
from app.models import Finding, Severity

_SENSITIVE_PORTS: tuple[tuple[int, str], ...] = (
    (22, "SSH"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
)


def _check_tls_sync(hostname: str, port: int, timeout: float) -> tuple[str, int | None]:
    ctx = ssl.create_default_context()
    with ctx.wrap_socket(
        __import__("socket").create_connection((hostname, port), timeout=timeout),
        server_hostname=hostname,
    ) as ssock:
        proto = ssock.version() or ""
        cert = ssock.getpeercert() or {}
        not_after = cert.get("notAfter")
        days_left: int | None = None
        if isinstance(not_after, str) and not_after:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp - datetime.now(timezone.utc)).days
        return proto, days_left


async def _is_port_open(hostname: str, port: int, timeout: float = 1.5) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(hostname, port), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:  # noqa: BLE001
        return False


async def probe_web_target(
    target_url: str | None,
    timeout: float = 8.0,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[list[Finding], list[str]]:
    """Run external Web/TLS, security header, and exposed port checks on a public URL."""
    if not target_url or not target_url.strip():
        return [], []

    try:
        clean_url = validate_repo_url(target_url)
    except UnsafeRepoURLError as exc:
        return [], [f"Web probe skipped: {exc}"]

    parsed = urlparse(clean_url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    findings: list[Finding] = []
    warnings: list[str] = []

    if parsed.scheme != "https":
        findings.append(
            Finding(
                layer="web",
                severity=Severity.HIGH,
                title="Web Security: Target URL does not enforce HTTPS",
                file_path=clean_url,
                evidence=f"scheme={parsed.scheme}",
                remediation="Serve production traffic exclusively over HTTPS with HSTS enabled.",
            )
        )
    else:
        try:
            proto, days_left = await asyncio.to_thread(_check_tls_sync, hostname, port, timeout)
            if proto in {"TLSv1", "TLSv1.1", "SSLv3"}:
                findings.append(
                    Finding(
                        layer="web",
                        severity=Severity.CRITICAL,
                        title=f"Web TLS: Deprecated TLS protocol accepted ({proto})",
                        file_path=f"{hostname}:{port}",
                        evidence=f"negotiated={proto}",
                        remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                    )
                )
            if days_left is not None and days_left < 15:
                findings.append(
                    Finding(
                        layer="web",
                        severity=Severity.CRITICAL,
                        title=f"Web TLS: Certificate expires in {days_left} day(s)",
                        file_path=f"{hostname}:{port}",
                        evidence=f"days_remaining={days_left}",
                        remediation="Renew TLS certificate immediately (e.g. certbot / Caddy ACME).",
                    )
                )
            elif days_left is not None and days_left < 30:
                findings.append(
                    Finding(
                        layer="web",
                        severity=Severity.HIGH,
                        title=f"Web TLS: Certificate expires soon ({days_left} day(s) left)",
                        file_path=f"{hostname}:{port}",
                        evidence=f"days_remaining={days_left}",
                        remediation="Verify automated certificate renewal before expiry.",
                    )
                )
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"Web TLS probe error: {exc}")

    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True, transport=http_transport) as client:
            resp = await client.get(clean_url)
        headers_low = {k.lower(): v for k, v in resp.headers.items()}
        required_headers = [
            ("strict-transport-security", "HSTS", Severity.MEDIUM),
            ("content-security-policy", "Content-Security-Policy", Severity.MEDIUM),
            ("x-content-type-options", "X-Content-Type-Options", Severity.MEDIUM),
            ("x-frame-options", "X-Frame-Options", Severity.MEDIUM),
        ]
        for hdr_key, label, sev in required_headers:
            if hdr_key not in headers_low:
                findings.append(
                    Finding(
                        layer="web",
                        severity=sev,
                        title=f"Web Headers: Missing {label} security header",
                        file_path=clean_url,
                        evidence=f"missing={hdr_key}",
                        remediation=f"Configure reverse proxy (Caddy/Nginx/Cloudflare) to send {label}.",
                    )
                )
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"Web HTTP probe error: {exc}")

    if http_transport is None and hostname:
        port_checks = await asyncio.gather(*(_is_port_open(hostname, p) for p, _ in _SENSITIVE_PORTS))
        for (p, label), is_open in zip(_SENSITIVE_PORTS, port_checks):
            if is_open:
                findings.append(
                    Finding(
                        layer="web",
                        severity=Severity.CRITICAL,
                        title=f"Public Exposure: {label} port {p} is reachable from the Internet",
                        file_path=f"{hostname}:{p}",
                        evidence=f"tcp/{p}=open",
                        remediation=f"Close port {p} on firewall/security group and restrict access to VPN/Bastion.",
                    )
                )

    return findings, warnings
