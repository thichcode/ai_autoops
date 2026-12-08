from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import re
import ssl
from urllib.parse import ParseResult, urljoin, urlparse
import httpx
from app.git_utils import UnsafeRepoURLError, validate_repo_url
from app.models import Finding, HeaderCheckResult, Severity, WebPostureSummary

_SENSITIVE_PORTS: tuple[tuple[int, str], ...] = (
    (22, "SSH"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
)

_SENSITIVE_COOKIE_HINTS = ("session", "sid", "token", "jwt", "auth", "jsessionid", "phpsessid")
_DISCLOSURE_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
_SERVER_VERSION_RE = re.compile(r"/\d+\.\d+")
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_ENV_LINE_RE = re.compile(r"(?m)^[A-Z0-9_]{2,}=.+")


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


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _evaluate_bitsight_headers(
    headers_low: dict[str, str],
    is_https: bool,
    target_url: str,
) -> tuple[list[Finding], list[HeaderCheckResult], int]:
    """Evaluate BitSight HTTP security headers and version disclosure headers."""
    findings: list[Finding] = []
    checks: list[HeaderCheckResult] = []
    deduction = 0

    def _add_hdr_finding(title: str, evidence: str, remediation: str) -> None:
        findings.append(
            Finding(
                layer="web-headers",
                severity=Severity.MEDIUM,
                title=title,
                file_path=target_url,
                evidence=evidence,
                remediation=remediation,
            )
        )

    # 1. Strict-Transport-Security (20 pts)
    hsts = headers_low.get("strict-transport-security", "")
    if not hsts:
        ded = 20
        deduction += ded
        checks.append(
            HeaderCheckResult(
                header="Strict-Transport-Security",
                status="fail",
                observed="(missing)",
                recommendation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains",
                weight=20,
                deduction=ded,
            )
        )
        _add_hdr_finding(
            "BitSight Headers: Missing HSTS (Strict-Transport-Security) header",
            "missing=strict-transport-security",
            "Configure Strict-Transport-Security with max-age>=31536000 and includeSubDomains.",
        )
    else:
        m = _HSTS_MAX_AGE_RE.search(hsts)
        max_age = int(m.group(1)) if m else 0
        has_sub = "includesubdomains" in hsts.lower()
        if not is_https or max_age < 31536000:
            ded = 15
            deduction += ded
            checks.append(
                HeaderCheckResult(
                    header="Strict-Transport-Security",
                    status="fail",
                    observed=hsts,
                    recommendation="Use max-age>=31536000; includeSubDomains over HTTPS.",
                    weight=20,
                    deduction=ded,
                )
            )
            _add_hdr_finding(
                "BitSight Headers: Weak HSTS (Strict-Transport-Security) max-age",
                f"strict-transport-security={hsts}",
                "Increase HSTS max-age to at least 31536000 (1 year) and add includeSubDomains.",
            )
        elif not has_sub:
            ded = 5
            deduction += ded
            checks.append(
                HeaderCheckResult(
                    header="Strict-Transport-Security",
                    status="warn",
                    observed=hsts,
                    recommendation="Add includeSubDomains to Strict-Transport-Security.",
                    weight=20,
                    deduction=ded,
                )
            )
            _add_hdr_finding(
                "BitSight Headers: HSTS missing includeSubDomains directive",
                f"strict-transport-security={hsts}",
                "Add includeSubDomains to Strict-Transport-Security.",
            )
        else:
            checks.append(
                HeaderCheckResult(
                    header="Strict-Transport-Security",
                    status="pass",
                    observed=hsts,
                    weight=20,
                    deduction=0,
                )
            )

    # 2. Content-Security-Policy (20 pts)
    csp = headers_low.get("content-security-policy", "")
    csp_low = csp.lower()
    if not csp:
        ded = 20
        deduction += ded
        checks.append(
            HeaderCheckResult(
                header="Content-Security-Policy",
                status="fail",
                observed="(missing)",
                recommendation="Define a restrictive Content-Security-Policy with default-src and frame-ancestors.",
                weight=20,
                deduction=ded,
            )
        )
        _add_hdr_finding(
            "BitSight Headers: Missing Content-Security-Policy header",
            "missing=content-security-policy",
            "Configure Content-Security-Policy without unsafe-inline/unsafe-eval.",
        )
    else:
        weak_tokens: list[str] = []
        if "'unsafe-inline'" in csp_low:
            weak_tokens.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_low:
            weak_tokens.append("'unsafe-eval'")
        if "default-src *" in csp_low or "script-src *" in csp_low:
            weak_tokens.append("wildcard *")
        fa_match = re.search(r"frame-ancestors\s+([^;]+)", csp_low)
        fa_val = fa_match.group(1).strip() if fa_match else ""
        if fa_val == "*":
            weak_tokens.append("frame-ancestors *")
        if weak_tokens:
            ded = 10
            deduction += ded
            checks.append(
                HeaderCheckResult(
                    header="Content-Security-Policy",
                    status="warn",
                    observed=csp[:200],
                    recommendation=f"Remove weak CSP directives: {', '.join(weak_tokens)}.",
                    weight=20,
                    deduction=ded,
                )
            )
            _add_hdr_finding(
                "BitSight Headers: Weak Content-Security-Policy directives",
                f"weak={','.join(weak_tokens)}",
                "Remove 'unsafe-inline', 'unsafe-eval', and wildcard * from Content-Security-Policy.",
            )
        else:
            checks.append(
                HeaderCheckResult(
                    header="Content-Security-Policy",
                    status="pass",
                    observed=csp[:200],
                    weight=20,
                    deduction=0,
                )
            )

    # 3. X-Content-Type-Options (10 pts)
    xcto = headers_low.get("x-content-type-options", "")
    if xcto.strip().lower() != "nosniff":
        ded = 10
        deduction += ded
        checks.append(
            HeaderCheckResult(
                header="X-Content-Type-Options",
                status="fail",
                observed=xcto or "(missing)",
                recommendation="Set X-Content-Type-Options: nosniff.",
                weight=10,
                deduction=ded,
            )
        )
        _add_hdr_finding(
            "BitSight Headers: Missing or invalid X-Content-Type-Options header",
            f"x-content-type-options={xcto or 'missing'}",
            "Configure X-Content-Type-Options: nosniff.",
        )
    else:
        checks.append(
            HeaderCheckResult(
                header="X-Content-Type-Options",
                status="pass",
                observed=xcto,
                weight=10,
                deduction=0,
            )
        )

    # 4. X-Frame-Options (10 pts; satisfied if CSP has non-wildcard frame-ancestors)
    xfo = headers_low.get("x-frame-options", "")
    fa_match2 = re.search(r"frame-ancestors\s+([^;]+)", csp_low)
    fa_val2 = fa_match2.group(1).strip() if fa_match2 else ""
    has_frame_ancestors = bool(fa_val2 and fa_val2 != "*")
    if xfo.strip().upper() in {"DENY", "SAMEORIGIN"} or has_frame_ancestors:
        obs = xfo if xfo else "satisfied via CSP frame-ancestors"
        checks.append(
            HeaderCheckResult(
                header="X-Frame-Options",
                status="pass",
                observed=obs,
                weight=10,
                deduction=0,
            )
        )
    else:
        ded = 10
        deduction += ded
        checks.append(
            HeaderCheckResult(
                header="X-Frame-Options",
                status="fail",
                observed=xfo or "(missing)",
                recommendation="Set X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors.",
                weight=10,
                deduction=ded,
            )
        )
        _add_hdr_finding(
            "BitSight Headers: Missing X-Frame-Options (and CSP frame-ancestors)",
            f"x-frame-options={xfo or 'missing'}",
            "Set X-Frame-Options: DENY or SAMEORIGIN, or define CSP frame-ancestors.",
        )

    # 5. Referrer-Policy (10 pts)
    rp = headers_low.get("referrer-policy", "")
    rp_low = rp.strip().lower()
    if not rp_low or rp_low in {"unsafe-url", "no-referrer-when-downgrade"}:
        ded = 10
        deduction += ded
        checks.append(
            HeaderCheckResult(
                header="Referrer-Policy",
                status="fail",
                observed=rp or "(missing)",
                recommendation="Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
                weight=10,
                deduction=ded,
            )
        )
        _add_hdr_finding(
            "BitSight Headers: Missing or weak Referrer-Policy header",
            f"referrer-policy={rp or 'missing'}",
            "Set Referrer-Policy to strict-origin-when-cross-origin or no-referrer.",
        )
    else:
        checks.append(
            HeaderCheckResult(
                header="Referrer-Policy",
                status="pass",
                observed=rp,
                weight=10,
                deduction=0,
            )
        )

    # 6. Permissions-Policy (10 pts)
    pp = headers_low.get("permissions-policy", "")
    if not pp.strip():
        ded = 10
        deduction += ded
        checks.append(
            HeaderCheckResult(
                header="Permissions-Policy",
                status="fail",
                observed="(missing)",
                recommendation="Set Permissions-Policy to restrict camera, microphone, geolocation.",
                weight=10,
                deduction=ded,
            )
        )
        _add_hdr_finding(
            "BitSight Headers: Missing Permissions-Policy header",
            "missing=permissions-policy",
            "Configure Permissions-Policy to disable unused browser features.",
        )
    else:
        checks.append(
            HeaderCheckResult(
                header="Permissions-Policy",
                status="pass",
                observed=pp[:150],
                weight=10,
                deduction=0,
            )
        )

    # 7. Cross-Origin-Opener-Policy (5 pts)
    coop = headers_low.get("cross-origin-opener-policy", "")
    if coop.strip().lower() not in {"same-origin", "same-origin-allow-popups"}:
        ded = 5
        deduction += ded
        checks.append(
            HeaderCheckResult(
                header="Cross-Origin-Opener-Policy",
                status="warn",
                observed=coop or "(missing)",
                recommendation="Set Cross-Origin-Opener-Policy: same-origin.",
                weight=5,
                deduction=ded,
            )
        )
        _add_hdr_finding(
            "BitSight Headers: Missing Cross-Origin-Opener-Policy header",
            f"cross-origin-opener-policy={coop or 'missing'}",
            "Set Cross-Origin-Opener-Policy: same-origin.",
        )
    else:
        checks.append(
            HeaderCheckResult(
                header="Cross-Origin-Opener-Policy",
                status="pass",
                observed=coop,
                weight=5,
                deduction=0,
            )
        )

    # 8. Cross-Origin-Resource-Policy (5 pts)
    corp = headers_low.get("cross-origin-resource-policy", "")
    if corp.strip().lower() not in {"same-origin", "same-site"}:
        ded = 5
        deduction += ded
        checks.append(
            HeaderCheckResult(
                header="Cross-Origin-Resource-Policy",
                status="warn",
                observed=corp or "(missing)",
                recommendation="Set Cross-Origin-Resource-Policy: same-origin or same-site.",
                weight=5,
                deduction=ded,
            )
        )
        _add_hdr_finding(
            "BitSight Headers: Missing Cross-Origin-Resource-Policy header",
            f"cross-origin-resource-policy={corp or 'missing'}",
            "Set Cross-Origin-Resource-Policy: same-origin or same-site.",
        )
    else:
        checks.append(
            HeaderCheckResult(
                header="Cross-Origin-Resource-Policy",
                status="pass",
                observed=corp,
                weight=5,
                deduction=0,
            )
        )

    # Information disclosure headers (up to 10 pts)
    disclosure_ded = 0
    server_val = headers_low.get("server", "")
    if server_val and _SERVER_VERSION_RE.search(server_val):
        disclosure_ded += 5
        _add_hdr_finding(
            "BitSight Headers: Server version information disclosure",
            f"server={server_val}",
            "Suppress version numbers in the Server response header (e.g. server_tokens off).",
        )
    for dh in _DISCLOSURE_HEADERS:
        if dh in headers_low:
            disclosure_ded += 5
            _add_hdr_finding(
                f"BitSight Headers: Technology disclosure via {dh}",
                f"{dh}={headers_low[dh]}",
                f"Remove the {dh} header from production responses.",
            )
    deduction += min(10, disclosure_ded)

    return findings, checks, deduction


def _check_cookies(raw_cookies: list[str], is_https: bool, target_url: str) -> tuple[list[Finding], int]:
    """Validate Secure, HttpOnly, and SameSite flags on Set-Cookie headers."""
    findings: list[Finding] = []
    deduction = 0
    for cookie_hdr in raw_cookies:
        parts = [p.strip() for p in cookie_hdr.split(";") if p.strip()]
        if not parts:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip()
        attrs_low = {p.lower() for p in parts[1:]}
        is_sensitive = any(hint in cookie_name.lower() for hint in _SENSITIVE_COOKIE_HINTS)

        if is_https and "secure" not in attrs_low:
            deduction += 10
            findings.append(
                Finding(
                    layer="web",
                    severity=Severity.HIGH if is_sensitive else Severity.MEDIUM,
                    title=f"Web Cookie: '{cookie_name}' missing Secure flag",
                    file_path=target_url,
                    evidence=cookie_hdr[:160],
                    remediation="Add the Secure attribute to all cookies served over HTTPS.",
                )
            )
        if is_sensitive and "httponly" not in attrs_low:
            deduction += 10
            findings.append(
                Finding(
                    layer="web",
                    severity=Severity.HIGH,
                    title=f"Web Cookie: Sensitive cookie '{cookie_name}' missing HttpOnly flag",
                    file_path=target_url,
                    evidence=cookie_hdr[:160],
                    remediation="Add HttpOnly to session/auth cookies to mitigate XSS theft.",
                )
            )
        has_samesite = any(a.startswith("samesite=") for a in attrs_low)
        if not has_samesite:
            deduction += 5
            findings.append(
                Finding(
                    layer="web",
                    severity=Severity.MEDIUM,
                    title=f"Web Cookie: '{cookie_name}' missing SameSite attribute",
                    file_path=target_url,
                    evidence=cookie_hdr[:160],
                    remediation="Set SameSite=Lax or SameSite=Strict on cookies.",
                )
            )
        elif "samesite=none" in attrs_low and "secure" not in attrs_low:
            deduction += 5
            findings.append(
                Finding(
                    layer="web",
                    severity=Severity.MEDIUM,
                    title=f"Web Cookie: '{cookie_name}' uses SameSite=None without Secure",
                    file_path=target_url,
                    evidence=cookie_hdr[:160],
                    remediation="SameSite=None cookies must also include the Secure attribute.",
                )
            )
    return findings, min(20, deduction)


async def _safe_get_with_redirects(
    client: httpx.AsyncClient,
    url: str,
    headers: dict[str, str] | None = None,
    max_redirects: int = 5,
) -> httpx.Response:
    """Perform GET with manual redirect handling that validates every hop against SSRF."""
    current = url
    for _ in range(max_redirects + 1):
        resp = await client.get(current, headers=headers, follow_redirects=False)
        if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
            next_url = urljoin(current, resp.headers["location"])
            current = validate_repo_url(next_url)
            continue
        return resp
    raise ValueError(f"Too many redirects (>{max_redirects})")


async def _check_cors_redirect_and_paths(
    client: httpx.AsyncClient,
    clean_url: str,
    parsed: ParseResult,
) -> list[Finding]:
    """Run read-only CORS, HTTP->HTTPS redirect, and safe exposed path checks."""
    findings: list[Finding] = []
    base = f"{parsed.scheme}://{parsed.netloc}"

    # 1. CORS check with untrusted Origin
    try:
        cors_resp = await _safe_get_with_redirects(client, clean_url, headers={"Origin": "https://evil.example"})
        acao = cors_resp.headers.get("access-control-allow-origin", "").strip()
        acac = cors_resp.headers.get("access-control-allow-credentials", "").strip().lower()
        if (acao == "*" or acao == "https://evil.example") and acac == "true":
            findings.append(
                Finding(
                    layer="web",
                    severity=Severity.HIGH,
                    title="Web CORS: Permissive Access-Control-Allow-Origin with credentials",
                    file_path=clean_url,
                    evidence=f"acao={acao}, acac={acac}",
                    remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins.",
                )
            )
    except Exception:  # noqa: BLE001
        pass

    # 2. HTTP -> HTTPS redirect check (default port only)
    if parsed.scheme == "https" and parsed.port is None and parsed.hostname:
        try:
            http_url = f"http://{parsed.hostname}{parsed.path or '/'}"
            r_http = await client.get(http_url, follow_redirects=False)
            if r_http.status_code == 200:
                findings.append(
                    Finding(
                        layer="web",
                        severity=Severity.HIGH,
                        title="Web Security: HTTP endpoint serves 200 without HTTPS redirect",
                        file_path=http_url,
                        evidence=f"status={r_http.status_code}",
                        remediation="Redirect all HTTP (port 80) traffic to HTTPS with 301/308.",
                    )
                )
        except Exception:  # noqa: BLE001
            pass

    # 3. Safe read-only exposed path probes
    probes: tuple[tuple[str, Severity, str, object], ...] = (
        (
            "/.env",
            Severity.CRITICAL,
            "Public Exposure: Exposed .env file",
            lambda body: bool(_ENV_LINE_RE.search(body)) and "<html" not in body.lower(),
        ),
        (
            "/.git/HEAD",
            Severity.CRITICAL,
            "Public Exposure: Exposed .git/HEAD repository metadata",
            lambda body: body.lstrip().startswith("ref: refs/"),
        ),
        (
            "/actuator/env",
            Severity.HIGH,
            "Public Exposure: Spring Boot /actuator/env endpoint exposed",
            lambda body: ("propertySources" in body or "activeProfiles" in body) and "<html" not in body.lower(),
        ),
        (
            "/swagger-ui.html",
            Severity.MEDIUM,
            "Public Exposure: Swagger UI publicly accessible",
            lambda body: "swagger-ui" in body.lower(),
        ),
        (
            "/openapi.json",
            Severity.MEDIUM,
            "Public Exposure: OpenAPI specification publicly accessible",
            lambda body: ('"openapi"' in body or '"swagger"' in body) and "<html" not in body.lower(),
        ),
        (
            "/phpinfo.php",
            Severity.HIGH,
            "Public Exposure: phpinfo.php publicly accessible",
            lambda body: "phpinfo()" in body.lower() or "php version" in body.lower(),
        ),
    )
    for path, sev, title, matcher in probes:
        try:
            r = await client.get(f"{base}{path}", follow_redirects=False, timeout=3.0)
            if r.status_code == 200 and matcher(r.text):
                findings.append(
                    Finding(
                        layer="web",
                        severity=sev,
                        title=title,
                        file_path=f"{base}{path}",
                        evidence=f"status=200, bytes={len(r.text)}",
                        remediation=f"Block public access to {path} at reverse proxy or application level.",
                    )
                )
        except Exception:  # noqa: BLE001
            pass

    try:
        r_heap = await client.head(f"{base}/actuator/heapdump", follow_redirects=False, timeout=3.0)
        if r_heap.status_code == 200:
            ct = r_heap.headers.get("content-type", "").lower()
            if "html" not in ct:
                findings.append(
                    Finding(
                        layer="web",
                        severity=Severity.HIGH,
                        title="Public Exposure: Spring Boot /actuator/heapdump endpoint exposed",
                        file_path=f"{base}/actuator/heapdump",
                        evidence=f"status=200, content-type={ct or 'unknown'}",
                        remediation="Block public access to /actuator/heapdump immediately.",
                    )
                )
    except Exception:  # noqa: BLE001
        pass

    return findings


def _detect_waf_challenge(status_code: int, headers_low: dict[str, str], body_text: str) -> str | None:
    """Detect if an HTTP response is a Cloudflare or bot-management challenge page."""
    if headers_low.get("cf-mitigated", "").strip().lower() == "challenge":
        return "Cloudflare Managed Challenge (cf-mitigated: challenge)"
    csp_low = headers_low.get("content-security-policy", "").lower()
    if "cf-ray" in headers_low and "challenges.cloudflare.com" in csp_low:
        return "Cloudflare Challenge (CSP challenges.cloudflare.com)"
    if status_code in {403, 429, 503}:
        body_low = (body_text or "")[:8192].lower()
        if any(marker in body_low for marker in ("challenges.cloudflare.com", "__cf_chl_", "cf-challenge", "attention required! | cloudflare")):
            return f"Cloudflare Challenge page (HTTP {status_code})"
    return None


async def _check_openapi_contract(client: httpx.AsyncClient, clean_url: str, parsed) -> list[Finding]:
    """Check if /openapi.json is exposed and inspect sensitive routes for missing security."""
    findings: list[Finding] = []
    origin = f"{parsed.scheme}://{parsed.netloc}"
    try:
        r = await client.get(f"{origin}/openapi.json")
        if r.status_code != 200:
            return []
        spec = r.json()
        if not isinstance(spec, dict) or "paths" not in spec:
            return []
        findings.append(
            Finding(
                layer="web",
                severity=Severity.MEDIUM,
                title="API Posture: OpenAPI specification (/openapi.json) is publicly accessible",
                file_path=f"{origin}/openapi.json",
                evidence=f"paths={len(spec.get('paths') or {})}",
                remediation="Disable or restrict /openapi.json and /docs in production environments.",
            )
        )
        global_sec = bool(spec.get("security"))
        unauth_sensitive: list[str] = []
        for path, methods in (spec.get("paths") or {}).items():
            if not any(tok in str(path).lower() for tok in ("/admin", "/users", "/internal", "/debug", "/config")):
                continue
            if not isinstance(methods, dict):
                continue
            for m_name, op in methods.items():
                if m_name.lower() in {"get", "post", "put", "patch", "delete"} and isinstance(op, dict):
                    op_sec = op.get("security")
                    if op_sec == [] or (op_sec is None and not global_sec):
                        unauth_sensitive.append(f"{m_name.upper()} {path}")
        if unauth_sensitive:
            findings.append(
                Finding(
                    layer="web",
                    severity=Severity.HIGH,
                    title="API Contract: Sensitive OpenAPI endpoint(s) lack declared security scheme",
                    file_path=f"{origin}/openapi.json",
                    evidence=", ".join(unauth_sensitive[:8]),
                    remediation="Enforce authentication (Bearer/OIDC/Session) on sensitive API endpoints.",
                )
            )
    except Exception:  # noqa: BLE001
        pass
    return findings


async def probe_web_target(
    target_url: str | None,
    timeout: float = 8.0,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[list[Finding], list[str], WebPostureSummary | None]:
    """Run external Web/TLS, BitSight header audit, web posture, and exposed port checks."""
    if not target_url or not target_url.strip():
        return [], [], None

    try:
        clean_url = validate_repo_url(target_url)
    except UnsafeRepoURLError as exc:
        return [], [f"Web probe skipped: {exc}"], None

    parsed = urlparse(clean_url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_https = parsed.scheme == "https"

    findings: list[Finding] = []
    warnings: list[str] = []
    posture: WebPostureSummary | None = None
    extra_deduction = 0

    if not is_https:
        extra_deduction += 15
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
                extra_deduction += 20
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
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, transport=http_transport) as client:
            resp = await _safe_get_with_redirects(client, clean_url)
            headers_low = {k.lower(): v for k, v in resp.headers.items()}
            waf_reason = _detect_waf_challenge(resp.status_code, headers_low, resp.text)
            if waf_reason:
                warnings.append(
                    f"WAF/Bot Challenge detected ({waf_reason}): target returned a challenge page instead of the origin app; whitelist scanner IP or scan staging/origin directly."
                )
                findings.append(
                    Finding(
                        layer="web",
                        severity=Severity.MEDIUM,
                        title="Web WAF Challenge: Target blocked scanner with Cloudflare/Bot Challenge",
                        file_path=clean_url,
                        evidence=waf_reason,
                        remediation="Whitelist the scanner IP in Cloudflare WAF (Custom Rules -> Skip) or scan the staging/origin URL directly.",
                    )
                )
            hdr_findings, hdr_checks, hdr_deduction = _evaluate_bitsight_headers(headers_low, is_https, clean_url)
            findings.extend(hdr_findings)

            raw_cookies = resp.headers.get_list("set-cookie")
            cookie_findings, cookie_deduction = _check_cookies(raw_cookies, is_https, clean_url)
            findings.extend(cookie_findings)

            posture_findings = await _check_cors_redirect_and_paths(client, clean_url, parsed)
            findings.extend(posture_findings)
            openapi_findings = await _check_openapi_contract(client, clean_url, parsed)
            findings.extend(openapi_findings)

            total_score = max(0, 100 - hdr_deduction - cookie_deduction - extra_deduction)
            passed_count = sum(1 for c in hdr_checks if c.status == "pass")
            posture = WebPostureSummary(
                target_url=clean_url,
                score=total_score,
                grade=_score_to_grade(total_score),
                https_enforced=is_https,
                headers_passed=passed_count,
                headers_total=len(hdr_checks),
                header_checks=hdr_checks,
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
                        evidence=f"port={p} open",
                        remediation=f"Restrict port {p} ({label}) to internal VPC/VPN or firewall allowlist.",
                    )
                )

    return findings, warnings, posture
