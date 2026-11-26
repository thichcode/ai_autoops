import asyncio
import base64
import secrets
import shutil
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, Response
from app.config import Settings, get_settings
from app.git_utils import UnsafeRepoURLError, validate_repo_url
from app.models import ScanJob, ScanRequest, ScanStatus
from app.orchestrator import run_scan_job
from app.store import ScanStore


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the Vibe-Scanner FastAPI application."""
    cfg = settings or get_settings()
    store = ScanStore(cfg.DATA_DIR / "scans.db")
    semaphore = asyncio.Semaphore(cfg.MAX_CONCURRENT_SCANS)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        cfg.DATA_DIR.mkdir(parents=True, exist_ok=True)
        store.init_db()
        yield

    application = FastAPI(title="Vibe-Scanner (Vibe-Audit Kit Module 1)", version="1.0.0", lifespan=lifespan)

    @application.middleware("http")
    async def basic_auth_middleware(request: Request, call_next):
        if cfg.BASIC_AUTH_USER and cfg.BASIC_AUTH_PASS and request.url.path != "/health":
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

    @application.get("/", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        index_file = Path(__file__).resolve().parent.parent / "templates" / "index.html"
        return HTMLResponse(content=index_file.read_text(encoding="utf-8"))

    @application.get("/health")
    def health() -> dict:
        tools = {name: shutil.which(name) is not None for name in ("git", "gitleaks", "trufflehog", "semgrep", "trivy", "sonar-scanner")}
        return {"status": "ok", "tools": tools}

    @application.get("/api/v1/scans")
    def list_scans(limit: int = 20) -> list[ScanJob]:
        return store.list_jobs(limit=min(max(limit, 1), 100))

    @application.post("/api/v1/scans", status_code=202)
    def create_scan(req: ScanRequest, background_tasks: BackgroundTasks) -> dict:
        try:
            clean_url = validate_repo_url(req.repo_url)
        except UnsafeRepoURLError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        scan_id = str(uuid.uuid4())
        job = ScanJob(
            scan_id=scan_id,
            repo_url=clean_url,
            client_name=req.client_name,
            status=ScanStatus.QUEUED,
        )
        store.create_job(job)
        background_tasks.add_task(_guarded_scan, scan_id, clean_url, req.git_token)
        return {"scan_id": scan_id, "status": job.status.value}

    @application.get("/api/v1/scans/{scan_id}")
    def get_scan(scan_id: str) -> ScanJob:
        job = store.get_job(scan_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Scan job not found")
        return job

    @application.get("/api/v1/scans/{scan_id}/report.html")
    def get_report_html(scan_id: str) -> HTMLResponse:
        report_file = cfg.DATA_DIR / "reports" / scan_id / "report.html"
        if not report_file.is_file():
            raise HTTPException(status_code=404, detail="HTML report not found")
        return HTMLResponse(content=report_file.read_text(encoding="utf-8"))

    @application.get("/api/v1/scans/{scan_id}/report.pdf")
    def get_report_pdf(scan_id: str) -> FileResponse:
        report_file = cfg.DATA_DIR / "reports" / scan_id / "report.pdf"
        if not report_file.is_file():
            raise HTTPException(status_code=404, detail="PDF report not found")
        return FileResponse(path=report_file, media_type="application/pdf", filename=f"vibe-audit-{scan_id}.pdf")

    return application


app = create_app()
