from app.config import Settings
from app.models import Finding, Severity
from app.orchestrator import _build_tool_statuses


def test_build_tool_statuses_enforces_quality_gate_rules() -> None:
    settings = Settings(SONAR_HOST_URL="http://sonarqube:9000")
    findings = [
        Finding(layer="secrets", severity=Severity.CRITICAL, title="Git history secret (openai)"),
        Finding(layer="sast", severity=Severity.HIGH, title="SAST: xss"),
        Finding(layer="sonar", severity=Severity.HIGH, title="Sonar (CODE_SMELL): minor complexity"),
    ]
    statuses = {s.name: s for s in _build_tool_statuses(findings, warnings=[], settings=settings)}

    assert statuses["Gitleaks (Git Secrets)"].status == "fail"
    assert statuses["Semgrep (SAST)"].status == "fail"
    assert statuses["TruffleHog (Verified Secrets)"].status == "pass"
    # Sonar passes when Blocker + Critical + Hotspot == 0 (even with a non-hotspot MAJOR/HIGH smell)
    assert statuses["SonarQube (Code Quality)"].status == "pass"

    # Adding a Sonar Security Hotspot fails the Sonar gate
    findings_with_hotspot = [
        *findings,
        Finding(layer="sonar", severity=Severity.HIGH, title="Sonar Security Hotspot: weak crypto"),
    ]
    statuses2 = {s.name: s for s in _build_tool_statuses(findings_with_hotspot, warnings=[], settings=settings)}
    assert statuses2["SonarQube (Code Quality)"].status == "fail"

    # Tool warning produces error status
    statuses3 = {s.name: s for s in _build_tool_statuses([], warnings=["trivy failed (exit 2)"], settings=settings)}
    assert statuses3["Trivy FS (Dependencies CVEs)"].status == "error"


def test_build_tool_statuses_includes_bitsight_headers_and_dast() -> None:
    settings = Settings(ENABLE_DAST_SCAN=True)
    findings = [
        Finding(layer="web-headers", severity=Severity.MEDIUM, title="BitSight Headers: Missing HSTS"),
        Finding(layer="dast", severity=Severity.HIGH, title="DAST (Nuclei): XSS"),
    ]
    statuses = {
        s.name: s
        for s in _build_tool_statuses(findings, warnings=[], settings=settings, target_url="https://example.com")
    }
    assert statuses["BitSight Web Headers"].status == "fail"
    assert statuses["BitSight Web Headers"].findings_count == 1
    assert statuses["Automated DAST (ZAP / Nuclei)"].status == "fail"
    assert statuses["Automated DAST (ZAP / Nuclei)"].findings_count == 1

    # Missing DAST binary warning -> skipped
    statuses_skip = {
        s.name: s
        for s in _build_tool_statuses(
            [],
            warnings=["DAST skipped: no supported DAST binary (nuclei/zap) found in PATH"],
            settings=settings,
            target_url="https://example.com",
        )
    }
    assert statuses_skip["Automated DAST (ZAP / Nuclei)"].status == "skipped"
