import asyncio
import shutil
import time
from pathlib import Path


def _prune_old_dirs(base_dir: Path, max_age_seconds: float) -> int:
    if not base_dir.is_dir():
        return 0
    now = time.time()
    removed = 0
    for entry in base_dir.iterdir():
        if not entry.is_dir():
            continue
        try:
            age = now - entry.stat().st_mtime
            if age > max_age_seconds:
                shutil.rmtree(entry, ignore_errors=True)
                removed += 1
        except OSError:
            continue
    return removed


def cleanup_stale_artifacts(
    temp_scan_dir: Path,
    data_dir: Path,
    max_temp_age_seconds: int = 7200,
    report_retention_days: int = 30,
) -> int:
    """Remove stale temporary clone directories and expired report artifacts."""
    removed = _prune_old_dirs(temp_scan_dir, max_temp_age_seconds)
    removed += _prune_old_dirs(data_dir / "reports", report_retention_days * 86400)
    return removed


async def periodic_cleanup_loop(
    temp_scan_dir: Path,
    data_dir: Path,
    report_retention_days: int = 30,
    interval_seconds: int = 21600,
) -> None:
    """Periodically clean up stale temp clones and expired reports."""
    while True:
        cleanup_stale_artifacts(
            temp_scan_dir=temp_scan_dir,
            data_dir=data_dir,
            report_retention_days=report_retention_days,
        )
        await asyncio.sleep(interval_seconds)
