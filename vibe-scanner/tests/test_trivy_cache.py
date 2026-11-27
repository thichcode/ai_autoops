import asyncio
import os
import time
from pathlib import Path
import pytest
from app.scanners.runner import ensure_trivy_db


def test_ensure_trivy_db_downloads_only_when_missing_or_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []
    db_file = tmp_path / "db" / "trivy.db"

    async def fake_run(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        calls.append(cmd)
        db_file.parent.mkdir(parents=True, exist_ok=True)
        db_file.write_text("db")
        return (0, "", "")

    monkeypatch.setattr("app.scanners.runner.run_command", fake_run)

    # First call: missing -> downloads once
    flag1 = asyncio.run(ensure_trivy_db(cache_dir=tmp_path))
    assert len(calls) == 1
    assert "--download-db-only" in calls[0]
    assert flag1 == ["--skip-db-update"]

    # Second call: fresh (<24h) -> skips download
    flag2 = asyncio.run(ensure_trivy_db(cache_dir=tmp_path))
    assert len(calls) == 1
    assert flag2 == ["--skip-db-update"]

    # Stale (>24h) -> downloads again
    stale = time.time() - 90000
    os.utime(db_file, (stale, stale))
    asyncio.run(ensure_trivy_db(cache_dir=tmp_path))
    assert len(calls) == 2
