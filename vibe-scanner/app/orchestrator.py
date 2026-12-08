import asyncio
import hashlib
import hmac
import json
import shutil
from pathlib import Path
import httpx
from app.ai_summarizer import summarize_findings
from app.config import Settings
from app.gate import build_control_results, evaluate_gate
from app.git_utils import UnsafeRepoURLError, clone_repo, validate_repo_url
from app.models import Finding, ScanJob, ScanStatus, Severity, ToolStatus
from app.report import render_report_html, render_report_pdf
from app.scanners.baas_probe import probe_baas
from app.scanners.container import scan_container
from app.scanners.dast_scanner import scan_dast
from app.scanners.iac_audit import scan_iac
from app.scanners.sast_deps import scan_sast_and_deps
from app.scanners.secrets import scan_secrets
from app.scanners.sonar import scan_sonar
from app.scanners.web_probe import probe_web_target
from app.store import ScanStore


def _build_tool_statuses(
    findings: list[Finding],
    warnings: list[str],
    settings: Settings,
    target_url: str | None = None,
    enable_dast: bool | None = None,
    iac_present: bool = True,
) -> list[ToolStatus]:
    def _warn_for(prefixes: tuple[str, ...]) -> str | None:
        for w in warnings:
            low = w.lower()
            if any(p in low for p in prefixes):
                return w
        return None

    def _gate_status(
        name: str,
        prefixes: tuple[str, ...],
        matched: list[Finding],
        fail_if: bool,
        skipped_reason: str = "",
        pass_note: str = "",
    ) -> ToolStatus:
        if skipped_reason:
            return ToolStatus(name=name, status="skipped", findings_count=0, detail=skipped_reason)
        err = _warn_for(prefixes)
        if err:
            return ToolStatus(name=name, status="error", findings_count=len(matched), detail=err)
        if fail_if:
            return ToolStatus(name=name, status="fail", findings_count=len(matched), detail=pass_note)
        return ToolStatus(name=name, status="pass", findings_count=len(matched), detail=pass_note)

    gl_f = [f for f in findings if f.layer == "secrets" and "Git history" in f.title]
    th_f = [f for f in findings if f.layer == "secrets" and "TruffleHog" in f.title]
    fe_f = [f for f in findings if f.layer == "secrets" and "env" in f.title.lower()]
    sg_f = [f for f in findings if f.layer == "sast"]
    tv_f = [f for f in findings if f.layer == "deps" and "CVE" in f.title]
    hl_f = [f for f in findings if f.layer == "deps" and ("Hallucinated" in f.title or "Newly created" in f.title)]
    baas_f = [f for f in findings if f.layer == "baas"]
    sonar_f = [f for f in findings if f.layer == "sonar"]
    ctr_f = [f for f in findings if f.layer == "container"]
    iac_f = [f for f in findings if f.layer == "iac"]
    web_f = [f for f in findings if f.layer == "web"]
    hdr_f = [f for f in findings if f.layer == "web-headers"]
    dast_f = [f for f in findings if f.layer == "dast"]

    sonar_gate_hits = sum(1 for f in sonar_f if f.severity == Severity.CRITICAL or "Hotspot" in f.title)

    return [
        _gate_status("Gitleaks (Git Secrets)", ("gitleaks",), gl_f, fail_if=len(gl_f) > 0),
        _gate_status("TruffleHog (Verified Secrets)", ("trufflehog",), th_f, fail_if=len(th_f) > 0),
        _gate_status("Frontend Env Leak Check", (), fe_f, fail_if=len(fe_f) > 0),
        _gate_status(
            "Semgrep (SAST)",
            ("semgrep",),
            sg_f,
            fail_if=any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in sg_f),
        ),
        _gate_status(
            "Trivy FS (Dependencies CVEs)",
            ("trivy failed", "trivy produced"),
            tv_f,
            fail_if=any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in tv_f),
        ),
        _gate_status("NPM/PyPI Hallucination Check", (), hl_f, fail_if=len(hl_f) > 0),
        _gate_status("BaaS / Supabase RLS Probe", ("supabase probe",), baas_f, fail_if=len(baas_f) > 0),
        _gate_status(
            "SonarQube (Code Quality)",
            ("sonar",),
            sonar_f,
            fail_if=sonar_gate_hits > 0,
            skipped_reason="" if settings.SONAR_HOST_URL else "SONAR_HOST_URL not configured",
            pass_note="Gate: Blocker + Critical + Hotspot = 0",
        ),
        _gate_status(
            "Container / Dockerfile Scan",
            ("trivy config", "trivy image", "trivy base image", "docker build"),
            ctr_f,
            fail_if=any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in ctr_f),
        ),
        _gate_status(
            "IaC & Cloud Posture (TF/K8s)",
            ("checkov scan",),
            iac_f,
            fail_if=any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in iac_f),
            skipped_reason="" if iac_present else "No Terraform (.tf) or Kubernetes manifests found",
        ),
        _gate_status(
            "Web / TLS & Public Ports",
            ("web tls probe", "web http probe", "web probe skipped"),
            web_f,
            fail_if=any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in web_f),
            skipped_reason="" if (target_url and target_url.strip()) else "No target_url provided",
        ),
        _gate_status(
            "BitSight Web Headers",
            ("web http probe", "web probe skipped"),
            hdr_f,
            fail_if=len(hdr_f) > 0,
            skipped_reason="" if (target_url and target_url.strip()) else "No target_url provided",
            pass_note="BitSight HTTP Security Headers & Posture",
        ),
        _gate_status(
            "Automated DAST (ZAP / Nuclei)",
            (
                "dast nuclei error",
                "dast zap error",
                "dast ffuf error",
                "dast zap_playwright error",
                "dast nuclei timed out",
                "dast zap timed out",
                "dast ffuf timed out",
                "dast zap_playwright timed out",
                "waf/bot challenge detected",
            ),
            dast_f,
            fail_if=any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in dast_f),
            skipped_reason=(
                "ENABLE_DAST_SCAN is false"
                if not (settings.ENABLE_DAST_SCAN if enable_dast is None else enable_dast)
                else (
                    "No target_url provided"
                    if not (target_url and target_url.strip())
                    else (_warn_for(("dast skipped:",)) or "")
                )
            ),
            pass_note="Baseline passive DAST by default",
        ),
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

        (sec_f, sec_w), (sast_f, sast_w), (baas_f, baas_w), (sonar_f, sonar_w), (ctr_f, ctr_w), (iac_f, iac_w, iac_present), (web_f, web_w, web_posture), (dast_f, dast_w) = await asyncio.gather(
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
            scan_iac(repo_dir, timeout=settings.SCAN_TOOL_TIMEOUT_SECONDS),
            probe_web_target(job.target_url),
            scan_dast(job.target_url, settings, enable_dast=job.enable_dast, dast_tool=job.dast_tool),
        )
        job.findings = [*sec_f, *sast_f, *baas_f, *sonar_f, *ctr_f, *iac_f, *web_f, *dast_f]
        job.warnings.extend([*sec_w, *sast_w, *baas_w, *sonar_w, *ctr_w, *iac_w, *web_w, *dast_w])
        job.web_posture = web_posture
        job.tool_statuses = _build_tool_statuses(
            job.findings,
            job.warnings,
            settings,
            target_url=job.target_url,
            enable_dast=job.enable_dast,
            iac_present=iac_present,
        )
        job.control_results = build_control_results(job.tool_statuses, job.findings, profile=job.profile)
        job.gate_decision = evaluate_gate(job.control_results, profile=job.profile, exceptions=job.exceptions)

        job.stage = "summarizing"
        store.update_job(job)

        summary, llm_warnings = await summarize_findings(job.findings, settings)
        job.summary = summary
        job.warnings.extend(llm_warnings)

        job.stage = "rendering"
        store.update_job(job)

        report_dir = settings.DATA_DIR / "reports" / scan_id
        report_dir.mkdir(parents=True, exist_ok=True)
        await _generate_sbom(repo_dir, report_dir / "sbom.cdx.json", timeout=settings.SCAN_TOOL_TIMEOUT_SECONDS)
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
        await send_webhook_callback(job, settings.SESSION_SECRET)
        if repo_dir.exists():
            shutil.rmtree(repo_dir, ignore_errors=True)


async def send_webhook_callback(
    job: ScanJob,
    signing_secret: str = "",
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> None:
    """Deliver signed JSON webhook notification when a scan finishes."""
    if not job.webhook_url or not job.webhook_url.strip():
        return
    try:
        clean_hook = validate_repo_url(job.webhook_url)
        body = json.dumps(
            {
                "scan_id": job.scan_id,
                "status": job.status.value,
                "profile": job.profile.value,
                "repo_url": job.repo_url,
                "gate_decision": job.gate_decision.model_dump() if job.gate_decision else None,
                "summary": job.summary.model_dump() if job.summary else None,
                "error": job.error,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if signing_secret:
            sig = hmac.new(signing_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-Vibe-Signature"] = f"sha256={sig}"
        async with httpx.AsyncClient(timeout=8.0, transport=http_transport) as client:
            await client.post(clean_hook, content=body, headers=headers)
    except (UnsafeRepoURLError, Exception) as exc:  # noqa: BLE001
        job.warnings.append(f"Webhook delivery failed: {exc}")


async def _generate_sbom(repo_dir: Path, output_path: Path, timeout: int = 120) -> None:
    """Generate CycloneDX SBOM via Trivy FS (best-effort, non-blocking)."""
    if not shutil.which("trivy"):
        return
    try:
        proc = await asyncio.create_subprocess_exec(
            "trivy",
            "fs",
            "--quiet",
            "--format",
            "cyclonedx",
            "--output",
            str(output_path),
            str(repo_dir),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except Exception:  # noqa: BLE001
        return
