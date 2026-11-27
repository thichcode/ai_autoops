import asyncio
import re
from pathlib import Path
import httpx
from app.models import Finding, Severity
from app.scanners.runner import run_command as _run_command

_CE_TASK_RE = re.compile(r"^ceTaskId=(.+)$", re.MULTILINE)


def _map_sonar_severity(raw: str) -> Severity:
    upper = raw.upper()
    if upper in {"BLOCKER", "CRITICAL"}:
        return Severity.CRITICAL
    if upper == "MAJOR":
        return Severity.HIGH
    return Severity.MEDIUM


async def _wait_for_ce_task(
    client: httpx.AsyncClient,
    host: str,
    task_id: str,
    max_polls: int = 30,
) -> bool:
    for _ in range(max_polls):
        resp = await client.get(f"{host}/api/ce/task", params={"id": task_id})
        if resp.status_code != 200:
            return False
        status = resp.json().get("task", {}).get("status", "")
        if status == "SUCCESS":
            return True
        if status in {"FAILED", "CANCELED"}:
            return False
        await asyncio.sleep(2)
    return False


async def scan_sonar(
    repo_path: Path,
    scan_id: str,
    sonar_host_url: str,
    sonar_token: str = "",
    timeout: int = 180,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[list[Finding], list[str]]:
    """Run optional SonarQube scan if SONAR_HOST_URL is configured."""
    if not sonar_host_url.strip():
        return [], []

    host = sonar_host_url.rstrip("/")
    project_key = f"vibe-{scan_id}"
    warnings: list[str] = []
    auth = httpx.BasicAuth(sonar_token, "") if sonar_token else None

    async with httpx.AsyncClient(timeout=15.0, auth=auth, transport=http_transport) as client:
        try:
            create_resp = await client.post(
                f"{host}/api/projects/create",
                data={"project": project_key, "name": project_key},
            )
            if create_resp.status_code not in (200, 400):
                warnings.append(f"SonarQube project create returned HTTP {create_resp.status_code}")
        except httpx.HTTPError as exc:
            warnings.append(f"SonarQube project create failed: {exc}")

    cmd = [
        "sonar-scanner",
        f"-Dsonar.projectKey={project_key}",
        f"-Dsonar.sources={repo_path}",
        f"-Dsonar.host.url={host}",
        f"-Dsonar.working.directory={repo_path / '.scannerwork'}",
    ]
    if sonar_token:
        cmd.append(f"-Dsonar.token={sonar_token}")

    rc, _, err = await _run_command(cmd, timeout)
    if rc != 0:
        warnings.append(f"sonar-scanner failed (exit {rc}): {err.strip()[:200]}")
        return [], warnings

    report_task = repo_path / ".scannerwork" / "report-task.txt"
    ce_task_id = None
    if report_task.is_file():
        m = _CE_TASK_RE.search(report_task.read_text(encoding="utf-8", errors="ignore"))
        if m:
            ce_task_id = m.group(1).strip()

    findings: list[Finding] = []
    async with httpx.AsyncClient(timeout=15.0, auth=auth, transport=http_transport) as client:
        if ce_task_id:
            ok = await _wait_for_ce_task(client, host, ce_task_id)
            if not ok:
                warnings.append("SonarQube analysis task did not finish cleanly.")
                return findings, warnings

        issues_resp = await client.get(
            f"{host}/api/issues/search",
            params={"componentKeys": project_key, "severities": "BLOCKER,CRITICAL,MAJOR", "ps": "50"},
        )
        if issues_resp.status_code == 200:
            for issue in issues_resp.json().get("issues", []):
                comp = str(issue.get("component", "")).split(":", 1)[-1]
                findings.append(
                    Finding(
                        layer="sonar",
                        severity=_map_sonar_severity(str(issue.get("severity", "MAJOR"))),
                        title=f"Sonar ({issue.get('type', 'ISSUE')}): {issue.get('message', '')}",
                        file_path=comp,
                        line=issue.get("line"),
                        evidence=f"Severity={issue.get('severity')}",
                        remediation="Refactor flagged code according to SonarQube rule.",
                    )
                )

        measures_resp = await client.get(
            f"{host}/api/measures/component",
            params={"component": project_key, "metricKeys": "duplicated_lines_density,sqale_index"},
        )
        hotspots_resp = await client.get(
            f"{host}/api/hotspots/search",
            params={"projectKey": project_key, "status": "TO_REVIEW", "ps": "50"},
        )
        if hotspots_resp.status_code == 200:
            for hs in hotspots_resp.json().get("hotspots", []):
                comp = str(hs.get("component", "")).split(":", 1)[-1]
                prob = str(hs.get("vulnerabilityProbability", "MEDIUM")).upper()
                findings.append(
                    Finding(
                        layer="sonar",
                        severity=Severity.HIGH if prob in {"HIGH", "MEDIUM"} else Severity.MEDIUM,
                        title=f"Sonar Security Hotspot: {hs.get('message', '')}",
                        file_path=comp,
                        line=hs.get("line"),
                        evidence=f"Probability={prob}",
                        remediation="Review and mark this Security Hotspot as Safe or Fixed in SonarQube.",
                    )
                )
        if measures_resp.status_code == 200:
            measures = {
                m.get("metric"): m.get("value")
                for m in measures_resp.json().get("component", {}).get("measures", [])
            }
            dup = float(measures.get("duplicated_lines_density", 0) or 0)
            debt_mins = int(float(measures.get("sqale_index", 0) or 0))
            if dup >= 15.0:
                findings.append(
                    Finding(
                        layer="sonar",
                        severity=Severity.HIGH if dup >= 25.0 else Severity.MEDIUM,
                        title=f"High AI code duplication: {dup}% (Tech debt: {debt_mins} mins)",
                        file_path=project_key,
                        evidence=f"duplicated_lines_density={dup}%, sqale_index={debt_mins}m",
                        remediation="Consolidate duplicated AI-generated blocks into shared modules before scaling.",
                    )
                )

    return findings, warnings
