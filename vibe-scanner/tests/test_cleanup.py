import os
import time
from pathlib import Path
from app.cleanup import cleanup_stale_artifacts


def test_cleanup_stale_artifacts_removes_old_and_keeps_recent(tmp_path: Path) -> None:
    temp_dir = tmp_path / "tmp"
    reports_dir = tmp_path / "data" / "reports"
    old_scan = temp_dir / "old-scan"
    new_scan = temp_dir / "new-scan"
    old_report = reports_dir / "old-report"
    new_report = reports_dir / "new-report"

    for d in (old_scan, new_scan, old_report, new_report):
        d.mkdir(parents=True)
        (d / "file.txt").write_text("x")

    now = time.time()
    os.utime(old_scan, (now - 8000, now - 8000))
    os.utime(old_report, (now - 40 * 86400, now - 40 * 86400))

    removed = cleanup_stale_artifacts(
        temp_scan_dir=temp_dir,
        data_dir=tmp_path / "data",
        max_temp_age_seconds=7200,
        report_retention_days=30,
    )
    assert removed == 2
    assert not old_scan.exists()
    assert new_scan.exists()
    assert not old_report.exists()
    assert new_report.exists()
