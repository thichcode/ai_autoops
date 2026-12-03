import asyncio
import base64
from collections import defaultdict, deque
import hashlib
import io
import secrets
import shutil
import tarfile
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
import httpx
from datetime import datetime, timedelta, timezone
from fastapi import Body, BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import BaseModel
from app.auth import OTPManager, load_or_create_secret, send_telegram_otp, sign_session, verify_session
from app.cleanup import periodic_cleanup_loop
from app.config import Settings, get_settings
from app.gate import build_control_results, evaluate_gate
from app.git_utils import UnsafeRepoURLError, validate_repo_url
from app.infra_audit import (
    InfraAuditIntake,
    build_infra_audit_script,
    build_windows_audit_script,
    evaluate_infra_evidence,
)
from app.models import AuditSummary, ExceptionRecord, ScanJob, ScanRequest, ScanStatus, Severity, ToolStatus, WorkloadProfile
from app.orchestrator import run_scan_job
from app.report import render_report_html, render_report_pdf
from app.scanners.dast_scanner import scan_dast
from app.scanners.web_probe import probe_web_target
from app.store import ScanStore


class InfraTokenRequest(BaseModel):
    client_name: str | None = None
    profile: WorkloadProfile = WorkloadProfile.STANDARD


class ExceptionCreateRequest(BaseModel):
    check_id: str
    reason: str
    expires_days: int = 14
    approved_by: str = "admin"


class WebAuditRequest(BaseModel):
    target_url: str
    client_name: str | None = None
    profile: WorkloadProfile = WorkloadProfile.STANDARD
    enable_dast: bool | None = None
    dast_tool: str | None = None
    async_mode: bool = False


class OTPRequestPayload(BaseModel):
    turnstile_token: str | None = None


class OTPVerifyRequest(BaseModel):
    code: str


def create_app(
    settings: Settings | None = None,
    turnstile_transport: httpx.AsyncBaseTransport | None = None,
    telegram_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create and configure the Vibe-Scanner FastAPI application."""
    cfg = settings or get_settings()
    store = ScanStore(cfg.DATA_DIR / "scans.db")
    semaphore = asyncio.Semaphore(cfg.MAX_CONCURRENT_SCANS)
    rate_buckets: dict[str, deque[float]] = defaultdict(deque)
    otp_manager = OTPManager()
    session_secret = load_or_create_secret(cfg.DATA_DIR, cfg.SESSION_SECRET)
    otp_enabled = bool(cfg.TELEGRAM_BOT_TOKEN and cfg.TELEGRAM_CHAT_ID)
    templates_dir = Path(__file__).resolve().parent.parent / "templates"
    jinja_env = Environment(loader=FileSystemLoader(str(templates_dir)), autoescape=select_autoescape(["html", "xml"]))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        cfg.DATA_DIR.mkdir(parents=True, exist_ok=True)
        store.init_db()
        store.fail_interrupted_jobs()
        cleanup_task = asyncio.create_task(
            periodic_cleanup_loop(
                temp_scan_dir=cfg.TEMP_SCAN_DIR,
                data_dir=cfg.DATA_DIR,
                report_retention_days=cfg.REPORT_RETENTION_DAYS,
            )
        )
        try:
            yield
        finally:
            cleanup_task.cancel()
            try:
                await cleanup_task
            except asyncio.CancelledError:
                pass

    application = FastAPI(title="Vibe-Scanner — Vibe-Audit Kit", version="1.0.0", lifespan=lifespan)

    cors_origins = [o.strip() for o in cfg.CORS_ORIGINS.split(",") if o.strip()]
    if cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    api_keys = [k.strip() for k in cfg.API_KEYS.split(",") if k.strip()]

    def _client_ip(request: Request) -> str:
        real_ip = (request.headers.get("x-real-ip") or "").strip()
        if real_ip:
            return real_ip
        xff = request.headers.get("x-forwarded-for") or ""
        if xff:
            return xff.split(",")[-1].strip()
        return request.client.host if request.client else "unknown"

    def _validate_scan_id(scan_id: str) -> str:
        try:
            return str(uuid.UUID(scan_id))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid scan ID") from exc

    @application.middleware("http")
    async def auth_middleware(request: Request, call_next):
        public_paths = {
            "/health",
            "/login",
            "/api/v1/auth/request-otp",
            "/api/v1/auth/verify-otp",
            "/api/v1/auth/logout",
            "/scripts/infra-audit.sh",
            "/scripts/infra-audit.ps1",
            "/api/v1/cis/manifest.json",
            "/downloads/hardening-kit.tar.gz",
            "/api/v1/infra-audits",
        }
        if request.url.path in public_paths or request.url.path.startswith("/scripts/cis/"):
            return await call_next(request)

        auth_header = request.headers.get("Authorization", "")
        if api_keys and auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            if any(secrets.compare_digest(token, k) for k in api_keys):
                return await call_next(request)
            return Response(status_code=401, content="Invalid API key")

        if otp_enabled:
            cookie = request.cookies.get("vibe_session", "")
            if not verify_session(session_secret, cookie):
                if request.url.path == "/" or "text/html" in request.headers.get("accept", ""):
                    return RedirectResponse(url="/login", status_code=302)
                return Response(status_code=401, content="Unauthorized")
        elif cfg.BASIC_AUTH_USER and cfg.BASIC_AUTH_PASS:
            auth = request.headers.get("Authorization", "")
            authorized = False
            if auth.startswith("Basic "):
                try:
                    decoded = base64.b64decode(auth[6:]).decode("utf-8")
                    user, passwd = decoded.split(":", 1)
                    authorized = secrets.compare_digest(user, cfg.BASIC_AUTH_USER) and secrets.compare_digest(
                        passwd, cfg.BASIC_AUTH_PASS
                    )
                except Exception:  # noqa: BLE001
                    authorized = False
            if not authorized:
                return Response(
                    status_code=401,
                    headers={"WWW-Authenticate": 'Basic realm="Vibe-Audit Kit"'},
                    content="Unauthorized",
                )
        return await call_next(request)

    async def _guarded_scan(scan_id: str, repo_url: str, git_token: str | None) -> None:
        async with semaphore:
            await run_scan_job(scan_id, repo_url, git_token, store, cfg)

    async def _verify_turnstile(token: str | None, client_ip: str) -> None:
        if not cfg.TURNSTILE_SECRET_KEY:
            return
        if not token:
            raise HTTPException(status_code=403, detail="Turnstile verification required")
        form_data: dict[str, str] = {"secret": cfg.TURNSTILE_SECRET_KEY, "response": token}
        if client_ip and client_ip != "unknown":
            form_data["remoteip"] = client_ip
        async with httpx.AsyncClient(timeout=10.0, transport=turnstile_transport) as client:
            verify_resp = await client.post(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data=form_data,
            )
        if verify_resp.status_code != 200:
            raise HTTPException(status_code=403, detail="Turnstile verification service error")
        body = verify_resp.json()
        if not body.get("success"):
            codes = body.get("error-codes") or []
            suffix = f" ({', '.join(codes)})" if codes else ""
            raise HTTPException(status_code=403, detail=f"Turnstile verification failed{suffix}")

    @application.get("/login", response_class=HTMLResponse)
    def login_page() -> HTMLResponse:
        html = jinja_env.get_template("login.html").render(turnstile_site_key=cfg.TURNSTILE_SITE_KEY)
        return HTMLResponse(content=html)

    @application.post("/api/v1/auth/request-otp")
    async def request_otp(request: Request, payload: OTPRequestPayload | None = Body(default=None)) -> dict:
        if not otp_enabled:
            raise HTTPException(status_code=400, detail="Telegram OTP is not configured")
        client_ip = _client_ip(request)
        await _verify_turnstile(payload.turnstile_token if payload else None, client_ip)
        if not otp_manager.can_request(client_ip):
            raise HTTPException(status_code=429, detail="Too many OTP requests. Please wait 5 minutes.")
        code = otp_manager.issue_otp(client_ip)
        await send_telegram_otp(
            cfg.TELEGRAM_BOT_TOKEN,
            cfg.TELEGRAM_CHAT_ID,
            code,
            client_ip,
            http_transport=telegram_transport,
        )
        return {"ok": True}

    @application.post("/api/v1/auth/verify-otp")
    def verify_otp(payload: OTPVerifyRequest, request: Request, response: Response) -> dict:
        if not otp_enabled:
            raise HTTPException(status_code=400, detail="Telegram OTP is not configured")
        if not otp_manager.verify_otp(payload.code):
            raise HTTPException(status_code=401, detail="Invalid or expired OTP code")
        token = sign_session(session_secret, "admin", ttl_seconds=cfg.SESSION_TTL_SECONDS)
        is_https = request.headers.get("x-forwarded-proto") == "https" or request.url.scheme == "https"
        response.set_cookie(
            key="vibe_session",
            value=token,
            max_age=cfg.SESSION_TTL_SECONDS,
            httponly=True,
            samesite="lax",
            secure=is_https,
        )
        return {"ok": True}

    @application.post("/api/v1/auth/logout")
    def logout(response: Response) -> dict:
        response.delete_cookie("vibe_session")
        return {"ok": True}

    @application.get("/", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        html = jinja_env.get_template("index.html").render(otp_enabled=otp_enabled)
        return HTMLResponse(content=html)

    @application.get("/health")
    def health() -> dict:
        tools = {name: shutil.which(name) is not None for name in ("git", "gitleaks", "trufflehog", "semgrep", "trivy", "sonar-scanner", "docker")}
        return {"status": "ok", "active_scans": store.count_active_jobs(), "tools": tools}

    @application.get("/api/v1/scans")
    def list_scans(limit: int = 20) -> list[ScanJob]:
        return store.list_jobs(limit=min(max(limit, 1), 100))

    @application.post("/api/v1/scans", status_code=202)
    async def create_scan(req: ScanRequest, request: Request, background_tasks: BackgroundTasks) -> dict:
        client_ip = _client_ip(request)
        now = time.monotonic()
        bucket = rate_buckets[client_ip]
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= cfg.RATE_LIMIT_SCANS_PER_MINUTE:
            raise HTTPException(status_code=429, detail="Rate limit exceeded. Please wait a minute before scanning again.")

        bucket.append(now)

        try:
            clean_url = validate_repo_url(req.repo_url)
            clean_webhook = validate_repo_url(req.webhook_url) if (req.webhook_url and req.webhook_url.strip()) else None
        except UnsafeRepoURLError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        scan_id = str(uuid.uuid4())
        job = ScanJob(
            scan_id=scan_id,
            repo_url=clean_url,
            client_name=req.client_name,
            profile=req.profile,
            target_url=req.target_url,
            enable_dast=req.enable_dast,
            dast_tool=req.dast_tool,
            webhook_url=clean_webhook,
            status=ScanStatus.QUEUED,
        )
        store.create_job(job)
        store.record_audit_event(_client_ip(request), "scan.created", scan_id, f"{clean_url} ({req.profile.value})")
        background_tasks.add_task(_guarded_scan, scan_id, clean_url, req.git_token)
        return {"scan_id": scan_id, "status": job.status.value}

    @application.get("/api/v1/scans/{scan_id}")
    def get_scan(scan_id: str) -> ScanJob:
        clean_id = _validate_scan_id(scan_id)
        job = store.get_job(clean_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Scan job not found")
        return job

    @application.get("/api/v1/scans/{scan_id}/report.html")
    def get_report_html(scan_id: str) -> HTMLResponse:
        clean_id = _validate_scan_id(scan_id)
        report_file = cfg.DATA_DIR / "reports" / clean_id / "report.html"
        if not report_file.is_file():
            raise HTTPException(status_code=404, detail="HTML report not found")
        return HTMLResponse(content=report_file.read_text(encoding="utf-8"))

    @application.get("/api/v1/scans/{scan_id}/report.pdf")
    def get_report_pdf(scan_id: str) -> FileResponse:
        clean_id = _validate_scan_id(scan_id)
        report_file = cfg.DATA_DIR / "reports" / clean_id / "report.pdf"
        if not report_file.is_file():
            raise HTTPException(status_code=404, detail="PDF report not found")
        return FileResponse(path=report_file, media_type="application/pdf", filename=f"vibe-audit-{clean_id}.pdf")

    def _public_base_url(request: Request) -> str:
        proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "https").split(",")[0].strip()
        host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").strip()
        if host:
            return f"{proto}://{host}"
        return str(request.base_url).rstrip("/")

    @application.post("/api/v1/infra-audits/tokens")
    def create_infra_token(request: Request, payload: InfraTokenRequest | None = Body(default=None)) -> dict:
        token = secrets.token_urlsafe(24)
        client_name = (payload.client_name or "").strip() or None if payload else None
        store.create_infra_token(token, client_name=client_name, ttl_seconds=1800)
        store.record_audit_event(_client_ip(request), "infra_token.issued", token[:8], client_name or "")
        base_url = _public_base_url(request)
        cmd = f"curl -sSL {base_url}/scripts/infra-audit.sh | bash -s -- --token {token}"
        win_cmd = f"$env:VIBE_AUDIT_TOKEN='{token}'; irm {base_url}/scripts/infra-audit.ps1 | iex"
        return {"token": token, "expires_in": 1800, "command": cmd, "windows_command": win_cmd}

    @application.get("/scripts/infra-audit.sh")
    def get_infra_audit_script(request: Request) -> PlainTextResponse:
        script = build_infra_audit_script(_public_base_url(request))
        return PlainTextResponse(content=script, media_type="text/x-shellscript")

    @application.get("/scripts/infra-audit.ps1")
    def get_windows_audit_script(request: Request) -> PlainTextResponse:
        script = build_windows_audit_script(_public_base_url(request))
        return PlainTextResponse(content=script, media_type="text/plain")

    def _resolve_kit_root() -> Path | None:
        for candidate in (cfg.DATA_DIR / "hardening-kit", Path(__file__).resolve().parent.parent.parent):
            if (candidate / "blueprints").is_dir():
                return candidate
        return None

    @application.get("/scripts/cis/{filename}")
    def download_cis_script(filename: str) -> PlainTextResponse:
        allowed = {
            "auto-harden.sh",
            "cis-os.sh",
            "cis-docker.sh",
            "cis-windows.ps1",
            "cis-k8s-policy.yaml",
            "cis-postgres.conf",
            "cis-check.sh",
            "cis-rules.json",
        }
        if filename not in allowed:
            raise HTTPException(status_code=404, detail="CIS script not found")
        kit_root = _resolve_kit_root()
        if kit_root is None:
            raise HTTPException(status_code=404, detail="Hardening kit not installed on server")
        target = kit_root / "blueprints" / "shared" / "cis-hardening" / filename
        if not target.is_file():
            raise HTTPException(status_code=404, detail="CIS script file missing")
        return PlainTextResponse(content=target.read_text(encoding="utf-8"), media_type="text/plain")

    @application.get("/api/v1/cis/manifest.json")
    def get_cis_manifest() -> dict:
        kit_root = _resolve_kit_root()
        if kit_root is None:
            raise HTTPException(status_code=404, detail="Hardening kit not installed on server")
        cis_dir = kit_root / "blueprints" / "shared" / "cis-hardening"
        files: dict[str, dict] = {}
        for name in (
            "auto-harden.sh",
            "cis-os.sh",
            "cis-docker.sh",
            "cis-windows.ps1",
            "cis-k8s-policy.yaml",
            "cis-postgres.conf",
            "cis-check.sh",
            "cis-rules.json",
        ):
            p = cis_dir / name
            if p.is_file():
                raw = p.read_bytes()
                files[name] = {
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "size": len(raw),
                    "url": f"/scripts/cis/{name}",
                }
        bundle_hash = hashlib.sha256(
            "|".join(f"{k}:{v['sha256']}" for k, v in sorted(files.items())).encode("utf-8")
        ).hexdigest()[:12]
        return {"catalog_version": bundle_hash, "files": files}

    @application.get("/downloads/hardening-kit.tar.gz")
    def download_hardening_kit() -> Response:
        kit_root = _resolve_kit_root()
        if kit_root is None:
            raise HTTPException(status_code=404, detail="Hardening kit not installed on server")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for folder in ("blueprints", "ci-guardrails"):
                src = kit_root / folder
                if src.is_dir():
                    tar.add(src, arcname=folder)
        return Response(
            content=buf.getvalue(),
            media_type="application/gzip",
            headers={"Content-Disposition": 'attachment; filename="vibe-hardening-kit.tar.gz"'},
        )

    @application.post("/api/v1/infra-audits", status_code=201)
    def submit_infra_audit(payload: InfraAuditIntake) -> dict:
        ok, client_name = store.consume_infra_token(payload.token)
        if not ok:
            raise HTTPException(status_code=401, detail="Invalid, expired, or already-used audit token")

        findings, tool_statuses, summary = evaluate_infra_evidence(payload.evidence, data_dir=cfg.DATA_DIR)
        control_results = build_control_results(tool_statuses, findings, profile=WorkloadProfile.STANDARD)
        gate_decision = evaluate_gate(control_results, profile=WorkloadProfile.STANDARD)
        scan_id = str(uuid.uuid4())
        job = ScanJob(
            scan_id=scan_id,
            repo_url=f"infra://{payload.evidence.hostname}",
            client_name=client_name,
            status=ScanStatus.COMPLETED,
            stage="completed",
            findings=findings,
            tool_statuses=tool_statuses,
            control_results=control_results,
            gate_decision=gate_decision,
            summary=summary,
        )
        report_dir = cfg.DATA_DIR / "reports" / scan_id
        report_dir.mkdir(parents=True, exist_ok=True)
        html = render_report_html(job)
        (report_dir / "report.html").write_text(html, encoding="utf-8")
        try:
            render_report_pdf(html, report_dir / "report.pdf")
        except Exception as exc:  # noqa: BLE001
            job.warnings.append(f"PDF export unavailable: {exc}")

        store.create_job(job)
        store.record_audit_event(payload.evidence.hostname, "infra_audit.submitted", scan_id, gate_decision.decision)
        return {
            "scan_id": scan_id,
            "status": job.status.value,
            "critical": summary.critical_count,
            "high": summary.high_count,
            "medium": summary.medium_count,
            "gate_decision": gate_decision.decision,
        }

    @application.get("/api/v1/scans/{scan_id}/evidence.json")
    def get_scan_evidence(scan_id: str) -> dict:
        clean_id = _validate_scan_id(scan_id)
        job = store.get_job(clean_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Scan job not found")
        return {
            "schema_version": "1.0",
            "scan_id": job.scan_id,
            "repo_url": job.repo_url,
            "client_name": job.client_name,
            "profile": job.profile.value,
            "gate_decision": job.gate_decision.model_dump() if job.gate_decision else None,
            "control_results": [c.model_dump() for c in job.control_results],
            "exceptions": [e.model_dump() for e in job.exceptions],
            "findings": [f.model_dump() for f in job.findings],
        }

    @application.post("/api/v1/scans/{scan_id}/exceptions", status_code=201)
    def create_scan_exception(scan_id: str, payload: ExceptionCreateRequest) -> dict:
        clean_id = _validate_scan_id(scan_id)
        job = store.get_job(clean_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Scan job not found")
        expires_at = (datetime.now(timezone.utc) + timedelta(days=max(1, min(payload.expires_days, 90)))).isoformat()
        exc = ExceptionRecord(
            exception_id=str(uuid.uuid4()),
            check_id=payload.check_id.strip(),
            reason=payload.reason.strip(),
            approved_by=payload.approved_by.strip() or "admin",
            expires_at=expires_at,
        )
        job.exceptions.append(exc)
        job.gate_decision = evaluate_gate(job.control_results, profile=job.profile, exceptions=job.exceptions)
        store.update_job(job)
        store.record_audit_event(exc.approved_by, "exception.created", scan_id, f"{exc.check_id}: {exc.reason}")
        return {"exception": exc.model_dump(), "gate_decision": job.gate_decision.model_dump()}

    @application.get("/api/v1/scans/{scan_id}/sbom.json")
    def get_scan_sbom(scan_id: str) -> FileResponse:
        clean_id = _validate_scan_id(scan_id)
        sbom_file = cfg.DATA_DIR / "reports" / clean_id / "sbom.cdx.json"
        if not sbom_file.is_file():
            raise HTTPException(status_code=404, detail="SBOM not available for this scan")
        return FileResponse(path=sbom_file, media_type="application/json", filename=f"vibe-sbom-{clean_id}.cdx.json")

    @application.get("/api/v1/audit-events")
    def list_audit_events(limit: int = 100) -> list[dict]:
        return store.list_audit_events(limit=min(max(limit, 1), 500))

    @application.post("/api/v1/web-audits", status_code=201)
    async def run_web_audit(payload: WebAuditRequest, background_tasks: BackgroundTasks) -> dict:
        try:
            clean_url = validate_repo_url(payload.target_url)
        except UnsafeRepoURLError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        scan_id = str(uuid.uuid4())
        job = ScanJob(
            scan_id=scan_id,
            repo_url=clean_url,
            client_name=payload.client_name,
            profile=payload.profile,
            target_url=clean_url,
            enable_dast=payload.enable_dast,
            dast_tool=payload.dast_tool,
            status=ScanStatus.RUNNING,
            stage="web_probe",
        )
        store.create_job(job)

        async def _execute_web_audit() -> None:
            from app.orchestrator import _build_tool_statuses

            try:
                job.stage = "web_probe"
                store.update_job(job)
                web_f, web_w, web_posture = await probe_web_target(clean_url)

                dast_enabled = cfg.ENABLE_DAST_SCAN if payload.enable_dast is None else payload.enable_dast
                if dast_enabled:
                    pref = (payload.dast_tool or cfg.DAST_TOOL).strip().lower()
                    job.stage = (
                        "dast_zap_playwright"
                        if pref == "zap_playwright"
                        else (
                            "dast_zap"
                            if pref == "zap"
                            else (
                                "dast_ffuf"
                                if pref == "ffuf"
                                else ("dast_nuclei" if pref in {"nuclei", "both", "all"} else "dast")
                            )
                        )
                    )
                    store.update_job(job)

                dast_f, dast_w = await scan_dast(
                    clean_url,
                    cfg,
                    enable_dast=payload.enable_dast,
                    dast_tool=payload.dast_tool,
                )
                findings = [*web_f, *dast_f]
                warnings = [*web_w, *dast_w]

                all_statuses = _build_tool_statuses(
                    findings,
                    warnings,
                    cfg,
                    target_url=clean_url,
                    enable_dast=payload.enable_dast,
                )
                web_tool_names = {
                    "Web / TLS & Public Ports",
                    "BitSight Web Headers",
                    "Automated DAST (ZAP / Nuclei)",
                }
                tool_statuses = [s for s in all_statuses if s.name in web_tool_names]
                control_results = build_control_results(tool_statuses, findings, profile=payload.profile)
                gate_decision = evaluate_gate(control_results, profile=payload.profile)
                crit = sum(1 for f in findings if f.severity == Severity.CRITICAL)
                high = sum(1 for f in findings if f.severity == Severity.HIGH)
                med = sum(1 for f in findings if f.severity == Severity.MEDIUM)
                summary = AuditSummary(
                    critical_count=crit,
                    high_count=high,
                    medium_count=med,
                    executive_summary=(
                        f"External Web/TLS & port exposure probe for {clean_url} ({payload.profile.value}): "
                        f"{crit} critical, {high} high, {med} medium finding(s). Release gate: {gate_decision.decision}."
                    ),
                    business_risks=[f.title for f in findings[:5]] or ["No external TLS or port exposure issues detected."],
                    recommended_next_steps=[f.remediation for f in findings[:5]] or ["Maintain TLS & security header posture."],
                )

                job.stage = "rendering"
                job.findings = findings
                job.warnings = warnings
                job.tool_statuses = tool_statuses
                job.control_results = control_results
                job.gate_decision = gate_decision
                job.web_posture = web_posture
                job.summary = summary
                store.update_job(job)

                report_dir = cfg.DATA_DIR / "reports" / scan_id
                report_dir.mkdir(parents=True, exist_ok=True)
                html = render_report_html(job)
                (report_dir / "report.html").write_text(html, encoding="utf-8")
                try:
                    render_report_pdf(html, report_dir / "report.pdf")
                except Exception as exc:  # noqa: BLE001
                    job.warnings.append(f"PDF export unavailable: {exc}")

                job.status = ScanStatus.COMPLETED
                job.stage = "completed"
                store.update_job(job)
                store.record_audit_event(clean_url, "web_audit.executed", scan_id, gate_decision.decision)
            except Exception as exc:  # noqa: BLE001
                job.status = ScanStatus.FAILED
                job.stage = "failed"
                job.error = str(exc)
                store.update_job(job)

        if payload.async_mode:
            background_tasks.add_task(_execute_web_audit)
            return {
                "scan_id": scan_id,
                "status": job.status.value,
                "gate_decision": "PENDING",
            }

        await _execute_web_audit()
        gd = job.gate_decision.decision if job.gate_decision else "PASS"
        crit = job.summary.critical_count if job.summary else 0
        high = job.summary.high_count if job.summary else 0
        med = job.summary.medium_count if job.summary else 0
        return {
            "scan_id": scan_id,
            "status": job.status.value,
            "gate_decision": gd,
            "critical": crit,
            "high": high,
            "medium": med,
        }

    return application


app = create_app()
