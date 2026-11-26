import asyncio
import ipaddress
import os
import socket
from pathlib import Path
from urllib.parse import quote, urlparse, urlunparse


class UnsafeRepoURLError(ValueError):
    """Raised when a Git repository URL fails SSRF or scheme validation."""


def validate_repo_url(repo_url: str) -> str:
    """Validate that repo_url is http(s) and resolves only to public IP addresses."""
    parsed = urlparse(repo_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise UnsafeRepoURLError(f"Unsupported or invalid repository URL scheme: {parsed.scheme}")

    try:
        addr_infos = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror as exc:
        raise UnsafeRepoURLError(f"Cannot resolve repository host: {parsed.hostname}") from exc

    if not addr_infos:
        raise UnsafeRepoURLError(f"No IP addresses resolved for host: {parsed.hostname}")

    for info in addr_infos:
        raw_ip = info[4][0].split("%")[0]
        ip_obj = ipaddress.ip_address(raw_ip)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            raise UnsafeRepoURLError(f"Repository host resolves to disallowed IP: {raw_ip}")

    return repo_url.strip()


async def clone_repo(
    repo_url: str,
    dest_dir: Path,
    git_token: str | None = None,
    timeout: int = 180,
) -> Path:
    """Clone a validated Git repository into dest_dir with full commit history."""
    validated_url = validate_repo_url(repo_url)
    clone_url = validated_url

    if git_token:
        parsed = urlparse(validated_url)
        safe_token = quote(git_token, safe="")
        netloc = f"oauth2:{safe_token}@{parsed.hostname}"
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
        clone_url = urlunparse(parsed._replace(netloc=netloc))

    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"

    proc = await asyncio.create_subprocess_exec(
        "git",
        "clone",
        "--no-single-branch",
        clone_url,
        str(dest_dir),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    try:
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise RuntimeError(f"git clone timed out after {timeout}s") from exc

    if proc.returncode != 0:
        err_msg = stderr.decode("utf-8", errors="replace")
        if git_token:
            err_msg = err_msg.replace(git_token, "***").replace(quote(git_token, safe=""), "***")
        raise RuntimeError(f"git clone failed: {err_msg.strip()}")

    return dest_dir
