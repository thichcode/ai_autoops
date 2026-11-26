from pathlib import Path
from app.models import Finding, ScanJob, ScanStatus, Severity
from app.store import ScanStore


def test_store_crud_and_findings_roundtrip(tmp_path: Path) -> None:
    store = ScanStore(tmp_path / "scans.db")
    store.init_db()
    job = ScanJob(
        scan_id="scan-123",
        repo_url="https://github.com/example/app",
        status=ScanStatus.QUEUED,
        findings=[
            Finding(
                layer="secrets",
                severity=Severity.CRITICAL,
                title="Exposed OpenAI Key",
                file_path=".env",
                line=1,
                evidence="sk-p...wxyz",
                remediation="Rotate key immediately.",
            )
        ],
    )
    store.create_job(job)
    loaded = store.get_job("scan-123")
    assert loaded is not None
    assert loaded.scan_id == "scan-123"
    assert loaded.status == ScanStatus.QUEUED
    assert len(loaded.findings) == 1
    assert loaded.findings[0].severity == Severity.CRITICAL

    loaded.status = ScanStatus.COMPLETED
    loaded.warnings.append("trivy timed out")
    store.update_job(loaded)
    updated = store.get_job("scan-123")
    assert updated is not None
    assert updated.status == ScanStatus.COMPLETED
    assert updated.warnings == ["trivy timed out"]
    assert store.get_job("missing") is None
    jobs = store.list_jobs(limit=10)
    assert len(jobs) == 1
    assert jobs[0].scan_id == "scan-123"

    store.create_job(ScanJob(scan_id="scan-running", repo_url="https://github.com/a/b", status=ScanStatus.RUNNING))
    assert store.count_active_jobs() == 1
    assert store.fail_interrupted_jobs() == 1
    assert store.count_active_jobs() == 0
    interrupted = store.get_job("scan-running")
    assert interrupted is not None and interrupted.status == ScanStatus.FAILED
