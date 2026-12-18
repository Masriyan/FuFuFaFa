"""
Measures precision and recall on the labelled cases in dataset.py and aws_dataset.py.

    python -m benchmarks.accuracy                 # table and every wrong case
    python -m benchmarks.accuracy --holdout       # the more honest numbers, see holdout.py
    python -m benchmarks.accuracy --json out.json
    python -m benchmarks.accuracy --check         # exit code 1 below the targets

The cases are small and written by the maintainers of this project. The numbers show
whether a change makes detection better or worse. They do not predict the accuracy on
your code or account.
"""

import argparse
import asyncio
import json
import platform
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

from benchmarks import aws_dataset
from benchmarks.dataset import IAC_LABELLED, IAM_LABELLED, Case, file_cases
from benchmarks.holdout import holdout_cases
from src import __version__
from src.core.exceptions import FuFuFaFaError
from src.core.logger import console
from src.scanners.container.scanner import ContainerScanner
from src.scanners.iac.scanner import IaCScanner
from src.scanners.secrets.scanner import SecretScanner
from tests.unit.test_iam_analyzer import rules as iam_rules

TARGETS = {"precision": 0.95, "recall": 0.90}


def run_case(case: Case) -> set[str]:
    """Scan one case and return its labels."""
    if case.area == "iam":
        return {rule for rule, _ in iam_rules(**case.data)} & IAM_LABELLED
    if case.area in aws_dataset.AREAS:
        return aws_dataset.run(case)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / case.file
        path.write_text(case.data, encoding="utf-8")
        if case.area == "secrets":
            scanner: Any = SecretScanner(show_progress=False, scan_git_history=False)
            findings = asyncio.run(scanner.scan(str(path)))["findings"]
            return {"secret"} if findings else set()
        scanner = IaCScanner(framework="terraform") if case.area == "iac" else ContainerScanner()
        result = asyncio.run(scanner.scan(str(path)))
        if result["errors"]:
            raise RuntimeError(f"{case.name}: {result['errors']}")
        found = {f["rule_id"] for f in result["findings"]}
        return found & IAC_LABELLED if case.area == "iac" else found


def ratio(part: int, whole: int) -> Any:
    """None when there is nothing to divide by: that is not the same as 0 or 1."""
    return round(part / whole, 4) if whole else None


def measure(cases: list[Case]) -> dict[str, Any]:
    """Scan all cases and count."""
    count: dict[str, Counter[str]] = {}
    seconds: Counter[str] = Counter()
    wrong = []
    for case in cases:
        start = time.perf_counter()
        found = run_case(case)
        seconds[case.area] += time.perf_counter() - start  # type: ignore[assignment]
        c = count.setdefault(case.area, Counter())
        c["cases"] += 1
        c["tp"] += len(found & case.expected)
        c["fp"] += len(found - case.expected)
        c["fn"] += len(case.expected - found)
        if not case.expected:
            c["clean_cases"] += 1
            c["clean_cases_with_findings"] += bool(found)
        if found != case.expected:
            wrong.append(
                {
                    "area": case.area,
                    "case": case.name,
                    "missed": sorted(case.expected - found),
                    "unexpected": sorted(found - case.expected),
                }
            )
    areas = {}
    for area, c in count.items():
        areas[area] = {
            **{k: c[k] for k in ("cases", "tp", "fp", "fn", "clean_cases")},
            "precision": ratio(c["tp"], c["tp"] + c["fp"]),
            "recall": ratio(c["tp"], c["tp"] + c["fn"]),
            "false_positive_rate": ratio(c["clean_cases_with_findings"], c["clean_cases"]),
            "false_negative_rate": ratio(c["fn"], c["tp"] + c["fn"]),
            "ms_per_case": round(1000 * seconds[area] / c["cases"], 1),
        }
    return {
        "version": __version__,
        "python": platform.python_version(),
        "targets": TARGETS,
        "areas": areas,
        "wrong": wrong,
    }


def main() -> int:
    """Command line."""
    parser = argparse.ArgumentParser(description="Accuracy benchmark")
    parser.add_argument("--json", type=Path, help="write the results to this file")
    parser.add_argument("--check", action="store_true", help="exit with 1 below the targets")
    parser.add_argument(
        "--holdout", action="store_true", help="use the cases that never led to a change"
    )
    options = parser.parse_args()
    console.quiet = True

    cases = list(holdout_cases()) if options.holdout else [*file_cases(), *aws_dataset.cases()]
    try:
        IaCScanner._find_checkov()
    except FuFuFaFaError:
        cases = [c for c in cases if c.area != "iac"]
        print("Checkov is not installed: the area iac is NOT measured.\n")
    report = measure(cases)

    print(f"{'area':<12}{'cases':>6}{'precision':>11}{'recall':>8}{'FPR':>8}{'FNR':>8}{'ms':>9}")
    for area, r in report["areas"].items():
        numbers = (r["precision"], r["recall"], r["false_positive_rate"], r["false_negative_rate"])
        shown = ["-" if n is None else f"{n:.1%}" for n in numbers]
        print(
            f"{area:<12}{r['cases']:>6}{shown[0]:>11}{shown[1]:>8}{shown[2]:>8}{shown[3]:>8}"
            f"{r['ms_per_case']:>9}"
        )
    print(f"\nWrong cases: {len(report['wrong'])} of {len(cases)}")
    for w in report["wrong"]:
        print(f"  {w['area']}: {w['case']}: missed {w['missed']}, unexpected {w['unexpected']}")
    if options.json:
        options.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    low = [
        f"{area} {name}"
        for area, r in report["areas"].items()
        for name, target in TARGETS.items()
        if r[name] is not None and r[name] < target
    ]
    if low:
        print(f"\nBelow the target: {', '.join(low)}")
    return 1 if low and options.check else 0


if __name__ == "__main__":
    sys.exit(main())
