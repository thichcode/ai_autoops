import sqlite3
from pathlib import Path
from app.models import ScanJob, ScanStatus


class ScanStore:
    """SQLite-backed persistence for scan jobs."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        return sqlite3.connect(self.db_path)

    def init_db(self) -> None:
        """Create the scans table if it does not exist."""
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def create_job(self, job: ScanJob) -> None:
        """Insert a new scan job."""
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO scans (scan_id, payload) VALUES (?, ?)",
                (job.scan_id, job.model_dump_json()),
            )
            conn.commit()

    def get_job(self, scan_id: str) -> ScanJob | None:
        """Fetch a scan job by ID, returning None if not found."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload FROM scans WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
        if row is None:
            return None
        return ScanJob.model_validate_json(row[0])

    def update_job(self, job: ScanJob) -> None:
        """Persist updated scan job state."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE scans SET payload = ? WHERE scan_id = ?",
                (job.model_dump_json(), job.scan_id),
            )
            conn.commit()

    def list_jobs(self, limit: int = 20) -> list[ScanJob]:
        """Return most recently inserted scan jobs."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM scans ORDER BY rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [ScanJob.model_validate_json(r[0]) for r in rows]

    def count_active_jobs(self) -> int:
        """Count jobs currently in queued or running state."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE json_extract(payload, '$.status') IN (?, ?)",
                (ScanStatus.QUEUED.value, ScanStatus.RUNNING.value),
            ).fetchone()
        return int(row[0]) if row else 0

    def fail_interrupted_jobs(self) -> int:
        """Mark any leftover queued/running jobs from a previous crash/restart as failed."""
        count = 0
        for job in self.list_jobs(limit=200):
            if job.status in (ScanStatus.QUEUED, ScanStatus.RUNNING):
                job.status = ScanStatus.FAILED
                job.stage = "failed"
                job.error = "Interrupted by server restart"
                self.update_job(job)
                count += 1
        return count
