"""
Measures time, CPU time and memory on generated input.

    python -m benchmarks.performance
    python -m benchmarks.performance --json out.json

Numbers of two machines cannot be compared. Run it before and after a change.
"""

import argparse
import asyncio
import json
import platform
import resource
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from src.core.logger import console
from src.scanners.secrets.scanner import SecretScanner
from tests.samples import rnd
from tests.unit.test_iam_analyzer import ADMIN_ROLE, ROOT, allow, analyze, arn, role, trusts, user

ROUNDS = 3


def iam(identities: int) -> Callable[[], Any]:
    """Half users, half roles in one long chain, and one administrator."""
    half = range(identities // 2)
    users = [
        user(
            f"u{i}",
            allow(["s3:Get*", "ec2:Describe*", "logs:*"]),
            allow("sts:AssumeRole", arn("role", f"r{i}")),
            allow("iam:PassRole", arn("role", f"app-{i}*")),
        )
        for i in half
    ]
    roles = [
        role(
            f"r{i}",
            trusts(ROOT),
            allow("dynamodb:*", f"arn:aws:dynamodb:*:*:table/t{i}"),
            allow("sts:AssumeRole", arn("role", f"r{i + 1}")),
        )
        for i in half
    ]
    return lambda: analyze(users, [*roles, ADMIN_ROLE])


def repository(folder: Path, commits: int = 300) -> None:
    """A repository with 40 files that change again and again."""

    def git(*args: str) -> None:
        identity = ["-c", "user.name=Bench", "-c", "user.email=bench@example.com"]
        command = ["git", "-C", str(folder), *identity, "-c", "commit.gpgsign=false", *args]
        subprocess.run(command, check=True, capture_output=True)

    git("init", "-q")
    for c in range(commits):
        lines = (f"x{i} = compute('{rnd('abcdef ', 30, i + c)}')" for i in range(300))
        (folder / f"f{c % 40}.py").write_text("\n".join(lines))
        git("add", "-A")
        git("commit", "-qm", str(c))


def secrets(folder: Path, history: bool) -> Callable[[], Any]:
    """Scan the repository."""

    def run() -> Any:
        scanner = SecretScanner(show_progress=False, scan_git_history=history)
        return asyncio.run(scanner.scan(str(folder)))

    return run


def measure(task: Callable[[], Any]) -> dict[str, float]:
    """Best of a few rounds: everything above it is noise from other programs."""
    wall, cpu = [], []
    for _ in range(ROUNDS):
        start, start_cpu = time.perf_counter(), time.process_time()
        task()
        wall.append(time.perf_counter() - start)
        cpu.append(time.process_time() - start_cpu)
    return {"seconds": round(min(wall), 3), "cpu_seconds": round(min(cpu), 3)}


def main() -> None:
    """Command line."""
    parser = argparse.ArgumentParser(description="Performance benchmark")
    parser.add_argument("--json", type=Path, help="write the results to this file")
    options = parser.parse_args()
    console.quiet = True
    results: dict[str, Any] = {f"iam, {n} identities": measure(iam(n)) for n in (200, 400, 800)}
    with tempfile.TemporaryDirectory() as name:
        repository(Path(name))
        results["secrets, 40 files"] = measure(secrets(Path(name), False))
        results["secrets, 40 files and 300 commits"] = measure(secrets(Path(name), True))
    for label, r in results.items():
        print(f"{label:<36}{r['seconds']:>8.3f} s {r['cpu_seconds']:>8.3f} s CPU")
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
    print(f"{'peak memory':<36}{peak:>8} MB")
    if options.json:
        data = {"python": platform.python_version(), "peak_memory_mb": peak, "results": results}
        options.json.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
