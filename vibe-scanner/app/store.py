import sqlite3
import time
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
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS infra_tokens (
                    token TEXT PRIMARY KEY,
                    client_name TEXT,
                    expires_at REAL NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT ''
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

    def create_infra_token(self, token: str, client_name: str | None, ttl_seconds: int = 1800) -> None:
        """Persist a single-use infra audit intake token."""
        expires_at = time.time() + ttl_seconds
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO infra_tokens (token, client_name, expires_at, used) VALUES (?, ?, ?, 0)",
                (token, client_name, expires_at),
            )
            conn.commit()

    def consume_infra_token(self, token: str) -> tuple[bool, str | None]:
        """Atomically consume a valid, unexpired single-use infra audit token."""
        now = time.time()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT client_name, expires_at, used FROM infra_tokens WHERE token = ?",
                (token,),
            ).fetchone()
            if row is None or int(row[2]) != 0 or float(row[1]) < now:
                return False, None
            cur = conn.execute(
                "UPDATE infra_tokens SET used = 1 WHERE token = ? AND used = 0",
                (token,),
            )
            conn.commit()
            if cur.rowcount != 1:
                return False, None
            return True, row[0]

    def record_audit_event(self, actor: str, action: str, target_id: str, detail: str = "") -> None:
        """Append an immutable compliance audit event."""
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_events (created_at, actor, action, target_id, detail) VALUES (?, ?, ?, ?, ?)",
                (time.time(), actor, action, target_id, detail),
            )
            conn.commit()

    def list_audit_events(self, limit: int = 100) -> list[dict]:
        """Return most recent audit events."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, created_at, actor, action, target_id, detail FROM audit_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r[0],
                "created_at": r[1],
                "actor": r[2],
                "action": r[3],
                "target_id": r[4],
                "detail": r[5],
            }
            for r in rows
        ]
