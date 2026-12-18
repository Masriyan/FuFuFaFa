"""Runs external scanners without letting the scanned files influence them."""

import os
import subprocess
import tempfile


def run_tool(
    command: list[str], timeout: int, hide: tuple[str, ...] = ()
) -> subprocess.CompletedProcess[str]:
    """
    Run a command and capture its output.

    The working directory is empty: Checkov and Trivy read configuration and ignore
    files from there, and a scanned project must not be able to switch checks off.
    The settings of FuFuFaFa may hold passwords, so they are not passed on. ``hide`` names
    prefixes of other variables that the tool does not need.

    Raises subprocess.TimeoutExpired.
    """
    environment = {k: v for k, v in os.environ.items() if not k.startswith(("FUFUFAFA_", *hide))}
    with tempfile.TemporaryDirectory(prefix="fufufafa_") as empty:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            cwd=empty,
            env=environment,
        )
