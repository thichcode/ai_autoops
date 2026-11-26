import asyncio
import shutil
from pathlib import Path
from app.ai_summarizer import summarize_findings
from app.config import Settings
from app.git_utils import clone_repo
from app.models import ScanStatus
from app.report import render_report_html, render_report_pdf
from app.scanners.baas_probe import probe_baas
from app.scanners.container import scan_container
from app.scanners.sast_deps import scan_sast_and_deps
from app.scanners.secrets import scan_secrets
from app.scanners.sonar import scan_sonar
from app.store import ScanStore


async def run_scan_job(
    scan_id: str,
    repo_url: str,
    git_token: str | None,
    store: ScanStore,
    settings: Settings,
) -> None:
    """Clone repo, run all scan layers, summarize via LLM, render reports, and clean up."""
    job = store.get_job(scan_id)
    if job is None:
        return

    repo_dir: Path = settings.TEMP_SCAN_DIR / scan_id
    try:
        job.status = ScanStatus.RUNNING
        job.stage = "cloning"
        store.update_job(job)

        await clone_repo(
            repo_url=repo_url,
            dest_dir=repo_dir,
            git_token=git_token,
            timeout=settings.SCAN_TOOL_TIMEOUT_SECONDS,
        )

        job.stage = "scanning"
        store.update_job(job)

        (sec_f, sec_w), (sast_f, sast_w), (baas_f, baas_w), (sonar_f, sonar_w), (ctr_f, ctr_w) = await asyncio.gather(
            scan_secrets(repo_dir, timeout=settings.SCAN_TOOL_TIMEOUT_SECONDS),
            scan_sast_and_deps(repo_dir, timeout=settings.SCAN_TOOL_TIMEOUT_SECONDS),
            probe_baas(repo_dir),
            scan_sonar(
                repo_dir,
                scan_id=scan_id,
                sonar_host_url=settings.SONAR_HOST_URL,
                sonar_token=settings.SONAR_TOKEN,
                timeout=settings.SCAN_TOOL_TIMEOUT_SECONDS,
            ),
            scan_container(
                repo_dir,
                scan_id=scan_id,
                enable_image_build=settings.ENABLE_IMAGE_BUILD_SCAN,
                timeout=settings.SCAN_TOOL_TIMEOUT_SECONDS,
            ),
        )
        job.findings = [*sec_f, *sast_f, *baas_f, *sonar_f, *ctr_f]
        job.warnings.extend([*sec_w, *sast_w, *baas_w, *sonar_w, *ctr_w])

        job.stage = "summarizing"
        store.update_job(job)

        summary, llm_warnings = await summarize_findings(job.findings, settings)
        job.summary = summary
        job.warnings.extend(llm_warnings)

        job.stage = "rendering"
        store.update_job(job)

        report_dir = settings.DATA_DIR / "reports" / scan_id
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
    except Exception as exc:  # noqa: BLE001
        job.status = ScanStatus.FAILED
        job.stage = "failed"
        job.error = str(exc)
        store.update_job(job)
    finally:
        if repo_dir.exists():
            shutil.rmtree(repo_dir, ignore_errors=True)
