import asyncio
import json
from pathlib import Path
import pytest
from app.models import Severity
from app.scanners.container import extract_base_images, scan_container


def test_extract_base_images_handles_multistage_and_scratch(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text(
        "FROM node:20-alpine AS builder\n"
        "FROM builder AS prod\n"
        "FROM python:3.11-slim\n"
        "FROM scratch\n"
    )
    assert extract_base_images(df) == ["node:20-alpine", "python:3.11-slim"]


def test_scan_container_config_and_base_image_when_build_disabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "Dockerfile").write_text("FROM node:20-alpine\nUSER root\n")

    trivy_cfg = json.dumps({
        "Results": [{
            "Target": "Dockerfile",
            "Misconfigurations": [{
                "ID": "DS002",
                "Title": "Image user should not be 'root'",
                "Severity": "HIGH",
            }],
        }]
    })
    trivy_img = json.dumps({
        "Results": [{
            "Target": "node:20-alpine",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2025-9999",
                "PkgName": "openssl",
                "Severity": "CRITICAL",
                "Title": "OpenSSL overflow",
            }],
        }]
    })

    async def fake_run_cmd(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        if cmd[:2] == ["trivy", "config"]:
            return (0, trivy_cfg, "")
        if cmd[:2] == ["trivy", "image"]:
            return (0, trivy_img, "")
        return (0, "", "")

    monkeypatch.setattr("app.scanners.container._run_command", fake_run_cmd)
    findings, warnings = asyncio.run(scan_container(tmp_path, scan_id="s1", enable_image_build=False))

    assert warnings == []
    assert any(f.layer == "container" and "DS002" in f.title and f.severity == Severity.HIGH for f in findings)
    assert any(f.layer == "container" and "CVE-2025-9999" in f.title and f.severity == Severity.CRITICAL for f in findings)


def test_scan_container_builds_and_cleans_up_image_when_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\n")
    calls: list[list[str]] = []

    async def fake_run_cmd(cmd: list[str], timeout: int) -> tuple[int, str, str]:
        calls.append(cmd)
        if cmd[:2] == ["trivy", "image"]:
            return (0, json.dumps({"Results": [{"Target": "vibe-scan-s2", "Vulnerabilities": []}]}), "")
        return (0, "", "")

    monkeypatch.setattr("app.scanners.container._run_command", fake_run_cmd)
    monkeypatch.setattr("app.scanners.container._docker_available", lambda: True)
    findings, warnings = asyncio.run(scan_container(tmp_path, scan_id="s2", enable_image_build=True))

    assert warnings == []
    assert findings == []
    assert any(c[:2] == ["docker", "build"] and "vibe-scan-s2" in c for c in calls)
    assert any(c[:2] == ["trivy", "image"] and "vibe-scan-s2" in c for c in calls)
    assert any(c[:3] == ["docker", "rmi", "-f"] and "vibe-scan-s2" in c for c in calls)
