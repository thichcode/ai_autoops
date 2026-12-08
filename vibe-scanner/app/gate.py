from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from app.models import (
    ControlResult,
    ControlStatus,
    ExceptionRecord,
    Finding,
    GateDecision,
    Severity,
    ToolStatus,
    WorkloadProfile,
)

_CHECK_CATALOG: dict[str, tuple[str, Severity, bool]] = {
    "Gitleaks (Git Secrets)": ("SRC-SECRET-001", Severity.CRITICAL, True),
    "TruffleHog (Verified Secrets)": ("SRC-SECRET-002", Severity.CRITICAL, True),
    "Frontend Env Leak Check": ("SRC-ENV-001", Severity.CRITICAL, True),
    "Semgrep (SAST)": ("SRC-SAST-001", Severity.HIGH, True),
    "Trivy FS (Dependencies CVEs)": ("SRC-SCA-001", Severity.HIGH, True),
    "NPM/PyPI Hallucination Check": ("SRC-SUPPLY-001", Severity.HIGH, True),
    "BaaS / Supabase RLS Probe": ("BAAS-RLS-001", Severity.CRITICAL, True),
    "SonarQube (Code Quality)": ("SRC-SONAR-001", Severity.HIGH, True),
    "Container / Dockerfile Scan": ("SRC-IAC-001", Severity.HIGH, True),
    "IaC & Cloud Posture (TF/K8s)": ("IAC-CLOUD-001", Severity.HIGH, True),
    "Web / TLS & Public Ports": ("WEB-TLS-001", Severity.HIGH, True),
    "BitSight Web Headers": ("WEB-HDR-001", Severity.MEDIUM, False),
    "Automated DAST (ZAP / Nuclei)": ("WEB-DAST-001", Severity.HIGH, True),
    "CIS OS & SSH Hardening": ("INFRA-LINUX-001", Severity.HIGH, True),
    "CIS Windows Host Hardening": ("INFRA-WIN-001", Severity.HIGH, True),
    "Docker Runtime Hardening": ("INFRA-DOCKER-001", Severity.HIGH, True),
    "Kubernetes Cluster Policy": ("INFRA-K8S-001", Severity.HIGH, True),
    "Database Security Hardening": ("INFRA-DB-001", Severity.HIGH, True),
}


def _sha256_json(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_control_results(
    tool_statuses: list[ToolStatus],
    findings: list[Finding],
    profile: WorkloadProfile = WorkloadProfile.STANDARD,
) -> list[ControlResult]:
    """Convert ToolStatus records into canonical 6-state ControlResult evidence."""
    results: list[ControlResult] = []
    now_iso = datetime.now(timezone.utc).isoformat()

    for idx, ts in enumerate(tool_statuses, start=1):
        check_id, default_sev, default_blocking = _CHECK_CATALOG.get(
            ts.name, (f"CTRL-{idx:03d}", Severity.HIGH, True)
        )
        raw_status = ts.status.strip().lower()
        reason = ""
        if raw_status == "pass":
            c_status = ControlStatus.PASS
        elif raw_status in ("fail", "failed"):
            c_status = ControlStatus.FAIL
        elif raw_status == "error":
            # Missing privileges / unreadable telemetry maps to UNKNOWN when explicitly indicated
            low_det = ts.detail.lower()
            if "administrator" in low_det or "sudo" in low_det or "permission" in low_det or "not accessible" in low_det:
                c_status = ControlStatus.UNKNOWN
            else:
                c_status = ControlStatus.ERROR
        elif raw_status == "skipped":
            if profile == WorkloadProfile.STRICT and check_id in {"WEB-TLS-001", "SRC-SONAR-001"}:
                c_status = ControlStatus.NOT_RUN
                reason = ""
            else:
                c_status = ControlStatus.NOT_APPLICABLE
                reason = ts.detail or "Not applicable for target workload"
        else:
            c_status = ControlStatus.NOT_RUN

        blocking = default_blocking and (profile != WorkloadProfile.FAST or default_sev == Severity.CRITICAL)
        payload_for_hash = {
            "check_id": check_id,
            "title": ts.name,
            "status": c_status.value,
            "findings_count": ts.findings_count,
            "detail": ts.detail,
        }
        results.append(
            ControlResult(
                check_id=check_id,
                title=ts.name,
                status=c_status,
                severity=default_sev,
                blocking=blocking,
                observed_at=now_iso,
                expected="0 blocking findings",
                actual=f"{ts.findings_count} finding(s)",
                detail=ts.detail,
                applicability_reason=reason,
                evidence_sha256=_sha256_json(payload_for_hash),
            )
        )
    return results


def evaluate_gate(
    control_results: list[ControlResult],
    profile: WorkloadProfile = WorkloadProfile.STANDARD,
    exceptions: list[ExceptionRecord] | None = None,
) -> GateDecision:
    """Deterministic release gate evaluator (never uses AI to decide PASS/BLOCKED)."""
    now = datetime.now(timezone.utc)
    active_exceptions: dict[str, ExceptionRecord] = {}
    for exc in exceptions or []:
        try:
            exp_dt = datetime.fromisoformat(exc.expires_at.replace("Z", "+00:00"))
            if exp_dt > now:
                active_exceptions[exc.check_id] = exc
        except ValueError:
            continue

    blockers: list[str] = []
    for ctrl in control_results:
        if ctrl.status in {ControlStatus.FAIL, ControlStatus.ERROR, ControlStatus.NOT_RUN, ControlStatus.UNKNOWN}:
            if ctrl.blocking:
                if ctrl.severity != Severity.CRITICAL and ctrl.check_id in active_exceptions:
                    continue
                blockers.append(f"{ctrl.check_id}:{ctrl.status.value}")
        elif ctrl.status == ControlStatus.NOT_APPLICABLE:
            if not ctrl.applicability_reason.strip():
                blockers.append(f"{ctrl.check_id}:INVALID_NA")

    manifest_hash = _sha256_json([c.model_dump() for c in control_results])
    return GateDecision(
        decision="BLOCKED" if blockers else "PASS",
        profile=profile,
        blockers=blockers,
        evidence_manifest_sha256=manifest_hash,
    )
