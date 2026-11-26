import socket
import pytest
from app.git_utils import UnsafeRepoURLError, validate_repo_url


@pytest.mark.parametrize("bad_url", [
    "file:///etc/passwd",
    "ssh://git@github.com/org/repo.git",
    "http://127.0.0.1/repo.git",
    "https://169.254.169.254/latest/meta-data",
    "http://10.0.0.5/org/repo",
    "http://192.168.1.10/org/repo",
    "http://[::1]/repo",
])
def test_validate_repo_url_rejects_unsafe_urls(bad_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, *args, **kwargs):
        ip_map = {
            "127.0.0.1": "127.0.0.1",
            "169.254.169.254": "169.254.169.254",
            "10.0.0.5": "10.0.0.5",
            "192.168.1.10": "192.168.1.10",
            "::1": "::1",
        }
        ip = ip_map.get(host, "93.184.216.34")
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (ip, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(UnsafeRepoURLError):
        validate_repo_url(bad_url)


def test_validate_repo_url_handles_dns_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_dns(*args, **kwargs):
        raise socket.gaierror("DNS failed")

    monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
    with pytest.raises(UnsafeRepoURLError):
        validate_repo_url("https://nonexistent.invalid/org/repo.git")


def test_validate_repo_url_accepts_public_https(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("140.82.121.4", 0))],
    )
    assert validate_repo_url("https://github.com/org/repo.git") == "https://github.com/org/repo.git"
