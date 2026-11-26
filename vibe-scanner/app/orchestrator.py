import asyncio
import shutil
from pathlib import Path
from app.ai_summarizer import summarize_findings
from app.config import Settings
from app.git_utils import clone_repo
from app.models import Finding, ScanStatus, ToolStatus
from app.report import render_report_html, render_report_pdf
from app.scanners.baas_probe import probe_baas
from app.scanners.container import scan_container
from app.scanners.sast_deps import scan_sast_and_deps
from app.scanners.secrets import scan_secrets
from app.scanners.sonar import scan_sonar
from app.store import ScanStore


def _build_tool_statuses(
    findings: list[Finding],
    warnings: list[str],
    settings: Settings,
) -> list[ToolStatus]:
    def _warn_for(prefixes: tuple[str, ...]) -> str | None:
        for w in warnings:
            low = w.lower()
            if any(p in low for p in prefixes):
                return w
        return None

    def _status(name: str, prefixes: tuple[str, ...], count: int, skipped_reason: str = "") -> ToolStatus:
        if skipped_reason:
            return ToolStatus(name=name, status="skipped", findings_count=0, detail=skipped_reason)
        err = _warn_for(prefixes)
        if err:
            return ToolStatus(name=name, status="failed", findings_count=count, detail=err)
        return ToolStatus(name=name, status="pass", findings_count=count)

    return [
        _status("Gitleaks (Git Secrets)", ("gitleaks",), sum(1 for f in findings if f.layer == "secrets" and "Git history" in f.title)),
        _status("TruffleHog (Verified Secrets)", ("trufflehog",), sum(1 for f in findings if f.layer == "secrets" and "TruffleHog" in f.title)),
        _status("Frontend Env Leak Check", (), sum(1 for f in findings if f.layer == "secrets" and "env" in f.title.lower())),
        _status("Semgrep (SAST)", ("semgrep",), sum(1 for f in findings if f.layer == "sast")),
        _status("Trivy FS (Dependencies CVEs)", ("trivy failed", "trivy produced"), sum(1 for f in findings if f.layer == "deps" and "CVE" in f.title)),
        _status("NPM/PyPI Hallucination Check", (), sum(1 for f in findings if f.layer == "deps" and ("Hallucinated" in f.title or "Newly created" in f.title))),
        _status("BaaS / Supabase RLS Probe", ("supabase probe",), sum(1 for f in findings if f.layer == "baas")),
        _status(
            "SonarQube (Code Quality)",
            ("sonar",),
            sum(1 for f in findings if f.layer == "sonar"),
            skipped_reason="" if settings.SONAR_HOST_URL else "SONAR_HOST_URL not configured",
        ),
        _status("Container / Dockerfile Scan", ("trivy config", "trivy image", "trivy base image", "docker build"), sum(1 for f in findings if f.layer == "container")),
    ]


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
        job.tool_statuses = _build_tool_statuses(job.findings, job.warnings, settings)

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
