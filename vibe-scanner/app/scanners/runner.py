import asyncio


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
