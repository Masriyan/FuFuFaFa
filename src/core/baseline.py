"""
Baselines: accept the findings that exist today and report only new ones.

The file stores how often each fingerprint was accepted. A second secret that looks
the same as an accepted one is therefore still reported.
"""

import json
from collections import Counter
from pathlib import Path
from typing import Any

from src.core.exceptions import ConfigurationError

VERSION = 1


def write_baseline(results: dict[str, Any], path: Path) -> int:
    """Write all current findings to a baseline file. Returns their number."""
    counts = Counter(f["fingerprint"] for f in results.get("findings", []))
    data = {"version": VERSION, "findings": dict(sorted(counts.items()))}
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return sum(counts.values())


def apply_baseline(results: dict[str, Any], path: Path) -> int:
    """Remove accepted findings from a result in place. Returns how many were removed."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        accepted = Counter({str(k): int(v) for k, v in data["findings"].items()})
        if data["version"] != VERSION:
            raise ValueError("unsupported version")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise ConfigurationError(f"Cannot read baseline {path}: {e}") from None
    kept = []
    for finding in results["findings"]:
        if accepted[finding["fingerprint"]] > 0:
            accepted[finding["fingerprint"]] -= 1
        else:
            kept.append(finding)
    removed = len(results["findings"]) - len(kept)
    results["findings"] = kept
    recount(results)
    results["metadata"]["suppressed_baseline"] = removed
    return removed


def recount(results: dict[str, Any]) -> None:
    """Bring the totals in line with the findings list."""
    counts = Counter(f["severity"] for f in results["findings"])
    results["total_findings"] = len(results["findings"])
    results["severity_counts"] = {
        s: counts.get(s, 0) for s in ("critical", "high", "medium", "low", "info")
    }
