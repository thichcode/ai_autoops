from pathlib import Path
from fastapi.testclient import TestClient
from app.config import Settings
from app.infra_audit import InfraEvidence, evaluate_infra_evidence
from app.main import create_app


def test_evaluate_infra_evidence_detects_os_docker_and_k8s_issues() -> None:
    ev = InfraEvidence(
        hostname="prod-vps-01",
        aslr="0",
        tcp_syncookies="1",
        sshd_config="permitrootlogin yes\npasswordauthentication yes",
        fail2ban_active="inactive",
        docker_ps=["vibe-postgres|postgres:16|0.0.0.0:5432->5432/tcp"],
        docker_privileged=["legacy-runner"],
        k8s_present=True,
        k8s_netpol_count=0,
        k8s_root_containers=["vibe-prod/web-1:web"],
        k8s_unlimited_containers=["vibe-prod/web-1:web"],
        k8s_cluster_admin_bindings=["dev-admin"],
        k8s_insecure_ingresses=["vibe-prod/web-ing"],
    )
    findings, statuses, summary = evaluate_infra_evidence(ev)
    assert summary.critical_count == 2  # PermitRootLogin + exposed 5432
    assert summary.high_count >= 6  # ASLR, PasswordAuth, privileged, k8s netpol, k8s root, k8s rbac, k8s ingress
    assert summary.medium_count >= 2  # fail2ban, k8s limits
    assert len(findings) >= 10
    assert all(s.status == "fail" for s in statuses[:3])
    assert statuses[3].name == "Database Security Hardening"
    assert statuses[3].status == "skipped"


def test_evaluate_windows_cis_evidence() -> None:
    ev = InfraEvidence(
        os_type="windows",
        hostname="WIN-PROD-01",
        win_is_admin=True,
        win_firewall_profiles={"Domain": True, "Public": False, "Private": True},
        win_defender_enabled=False,
        win_smbv1_enabled=True,
        win_rdp_enabled=True,
        win_rdp_nla=False,
        k8s_present=False,
    )
    findings, statuses, summary = evaluate_infra_evidence(ev)
    assert summary.critical_count == 2  # Defender off + SMBv1 on
    assert summary.high_count == 2  # Public firewall off + RDP without NLA
    assert statuses[0].name == "CIS Windows Host Hardening"
    assert statuses[0].status == "fail"
    assert len(findings) == 4


def test_evaluate_windows_missing_telemetry_reports_error() -> None:
    ev = InfraEvidence(
        os_type="windows",
        hostname="WIN-NONADMIN",
        win_is_admin=False,
        win_firewall_profiles={"Domain": True, "Public": True, "Private": True},
        win_defender_enabled=True,
        win_smbv1_enabled=None,
        win_rdp_enabled=False,
        docker_present=True,
        docker_accessible=False,
    )
    findings, statuses, summary = evaluate_infra_evidence(ev)
    assert summary.medium_count == 2
    assert statuses[0].status == "error"
    assert "SMBv1" in statuses[0].detail
    assert statuses[1].status == "error"
    assert "Run as Administrator" in findings[0].remediation


def test_evaluate_linux_unreadable_sshd_and_k8s_error_report_error() -> None:
    ev = InfraEvidence(
        os_type="linux",
        linux_is_root=False,
        hostname="linux-nonroot",
        aslr="2",
        tcp_syncookies="1",
        sshd_readable=False,
        fail2ban_active="active",
        docker_present=False,
        k8s_present=True,
        k8s_error="Forbidden: clusterrolebindings",
    )
    findings, statuses, summary = evaluate_infra_evidence(ev)
    assert summary.critical_count == 0
    assert summary.medium_count == 2
    assert statuses[0].status == "error"
    assert "sshd -T" in statuses[0].detail
    assert statuses[1].status == "skipped"
    assert statuses[2].status == "error"


def test_infra_audit_token_and_intake_lifecycle(tmp_path: Path) -> None:
    settings = Settings(
        DATA_DIR=tmp_path / "data",
        TEMP_SCAN_DIR=tmp_path / "tmp",
        BASIC_AUTH_USER="admin",
        BASIC_AUTH_PASS="s3cret",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        # Token creation requires auth
        assert client.post("/api/v1/infra-audits/tokens").status_code == 401
        tok_resp = client.post(
            "/api/v1/infra-audits/tokens",
            json={"client_name": "Acme Corp"},
            auth=("admin", "s3cret"),
        )
        assert tok_resp.status_code == 200
        data = tok_resp.json()
        token = data["token"]
        assert "/scripts/infra-audit.sh" in data["command"]
        assert "/scripts/infra-audit.ps1" in data["windows_command"]

        # Collector scripts are public
        script_resp = client.get("/scripts/infra-audit.sh")
        assert script_resp.status_code == 200
        assert "/api/v1/infra-audits" in script_resp.text

        ps1_resp = client.get("/scripts/infra-audit.ps1")
        assert ps1_resp.status_code == 200
        assert "Invoke-RestMethod" in ps1_resp.text

        # Submit raw evidence using the one-time token (no basic auth needed)
        payload = {
            "token": token,
            "evidence": {
                "hostname": "acme-vm-01",
                "aslr": "2",
                "tcp_syncookies": "1",
                "sshd_config": "permitrootlogin no\npasswordauthentication no",
                "fail2ban_active": "active",
                "docker_ps": ["vibe-app|app:1.0|3000/tcp"],
                "docker_privileged": [],
                "k8s_present": False,
            },
        }
        intake_resp = client.post("/api/v1/infra-audits", json=payload)
        assert intake_resp.status_code == 201
        scan_id = intake_resp.json()["scan_id"]
        assert intake_resp.json()["critical"] == 0

        # Replay of same one-time token must fail
        assert client.post("/api/v1/infra-audits", json=payload).status_code == 401

        # Report and history are visible to admin
        scans = client.get("/api/v1/scans", auth=("admin", "s3cret")).json()
        assert any(s["scan_id"] == scan_id and s["repo_url"] == "infra://acme-vm-01" for s in scans)
        assert client.get(f"/api/v1/scans/{scan_id}/report.html", auth=("admin", "s3cret")).status_code == 200
