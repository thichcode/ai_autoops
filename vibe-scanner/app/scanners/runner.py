import asyncio
import time
from pathlib import Path

_TRIVY_DB_LOCK = asyncio.Lock()


async def run_command(cmd: list[str], timeout: int) -> tuple[int, str, str]:
    """Run a CLI tool subprocess with timeout and capture stdout/stderr."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError:
        return (127, "", f"Tool not found: {cmd[0]}")

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return (124, "", f"Tool {cmd[0]} timed out after {timeout}s")

    return (
        proc.returncode or 0,
        stdout.decode("utf-8", errors="replace"),
        stderr.decode("utf-8", errors="replace"),
    )


async def ensure_trivy_db(
    cache_dir: Path | None = None,
    max_age_seconds: int = 86400,
) -> list[str]:
    """Download Trivy vulnerability DB at most once per day and return --skip-db-update flag."""
    base = cache_dir or (Path.home() / ".cache" / "trivy")
    db_file = base / "db" / "trivy.db"
    async with _TRIVY_DB_LOCK:
        if db_file.is_file() and (time.time() - db_file.stat().st_mtime) < max_age_seconds:
            return ["--skip-db-update"]
        rc, _, _ = await run_command(
            ["trivy", "image", "--download-db-only", "--cache-dir", str(base)],
            timeout=180,
        )
        if rc == 0 or db_file.is_file():
            return ["--skip-db-update"]
        return []
