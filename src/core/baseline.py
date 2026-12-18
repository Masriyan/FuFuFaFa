"""
Baselines: accept the findings that exist today and report only new ones.

The file stores how often each fingerprint was accepted. A second secret that looks
the same as an accepted one is therefore still reported. An entry can have an expiry
date and a reason, both of which may be edited by hand:

    "4f1c...": {"count": 1, "rule_id": "S3-NO-LOGGING", "first_seen": "2026-12-18",
                "expires": "2027-03-31", "reason": "Accepted by the platform team"}

Version 1 files (fingerprint and count only) are still read.
"""

import json
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from src.core.exceptions import ConfigurationError

VERSION = 2


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _read(path: Path) -> dict[str, Any]:
    """Read and check a baseline of any version. Returns version 2 data."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["version"] not in (1, VERSION):
            raise ValueError("unsupported version")
        entries = {}
        for fingerprint, entry in data["findings"].items():
            if data["version"] == 1:
                entry = {"count": entry}
            entry = {**entry, "count": int(entry["count"])}
            for key in ("first_seen", "expires"):
                if entry.get(key):
                    date.fromisoformat(entry[key])
            if not isinstance(entry.get("checks", []), list):
                raise ValueError("checks must be a list")
            entries[str(fingerprint)] = entry
        scopes = data.get("scopes") or {}
        if not all(isinstance(s, dict) for s in scopes.values()):
            raise ValueError("scopes must hold objects")
        return {"account_id": data.get("account_id"), "scopes": scopes, "findings": entries}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise ConfigurationError(f"Cannot read baseline {path}: {e}") from None


def _scope(results: dict[str, Any]) -> dict[str, Any]:
    """What a scan looked at. Only a scan that looked as far can say that something is gone."""
    metadata = results.get("metadata") or {}
    scope = {
        key: metadata[key]
        for key in ("services", "checks", "frameworks", "excludes", "ignored", "skipped_checks")
        if key in metadata
    }
    if "regions" in metadata:
        scope["regions"] = None if metadata.get("all_regions") else metadata["regions"]
    if "ignores_used" in metadata:
        scope["ignores_used"] = metadata["ignores_used"]
    if "history" in metadata:
        scope["history"] = metadata["history"] == "scanned"
    return scope


def _covers(new: dict[str, Any], old: dict[str, Any]) -> bool:
    """Did the new scan look at everything that the old one looked at?"""
    for key in ("services", "checks", "frameworks"):
        if set(old.get(key) or []) - set(new.get(key) or []):
            return False
    if new.get("ignores_used") and not old.get("ignores_used", True):
        return False
    for key in ("excludes", "ignored", "skipped_checks"):  # these make a scan smaller
        if set(new.get(key) or []) - set(old.get(key) or []):
            return False
    if new.get("regions") is not None:  # None: all regions, or a scan without regions
        if old.get("regions") is None or set(old["regions"]) - set(new["regions"]):
            return False
    return bool(new.get("history") or not old.get("history"))


def write_baseline(results: dict[str, Any], path: Path, days: Optional[int] = None) -> int:
    """
    Write all current findings to a baseline file. Returns their number.

    Dates and reasons of entries that are already in the file are kept. Entries that this
    scan did not find are removed only if it was complete and covered as much as before.

    Args:
        results: Scan result
        path: Baseline file
        days: New entries expire after this many days
    """
    previous = _read(path) if path.exists() else {"scopes": {}, "findings": {}}
    old, scopes = previous["findings"], dict(previous["scopes"])
    kind, scope = str(results.get("scan_type")), _scope(results)
    expires = (_today() + timedelta(days=days)).isoformat() if days else None
    entries: dict[str, dict[str, Any]] = {}
    for finding in results.get("findings", []):
        fingerprint = finding["fingerprint"]
        known = old.get(fingerprint, {})
        entry = entries.setdefault(
            fingerprint,
            {
                "count": 0,
                "rule_id": finding.get("rule_id"),
                "scan_type": kind,
                "first_seen": known.get("first_seen") or _today().isoformat(),
                # An expired exception that is written again is a new decision.
                "expires": expires if not known or _expired(known) else known.get("expires"),
                "reason": known.get("reason", ""),
            },
        )
        entry["count"] += 1
        check = (finding.get("metadata") or {}).get("secret_check")
        if check:
            entry["checks"] = sorted([*entry.get("checks", []), check])
    complete = not results.get("errors") and _covers(scope, scopes.get(kind, {}))
    for fingerprint, entry in old.items():
        if fingerprint not in entries and not (complete and entry.get("scan_type", kind) == kind):
            entries[fingerprint] = entry
    if complete or kind not in scopes:
        scopes[kind] = scope
    data = {
        "version": VERSION,
        "account_id": (results.get("metadata") or {}).get("account_id")
        or previous.get("account_id"),
        "scopes": scopes,
        "findings": dict(sorted(entries.items())),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return sum(e["count"] for e in entries.values())


def _expired(entry: dict[str, Any]) -> bool:
    return bool(entry.get("expires")) and date.fromisoformat(entry["expires"]) < _today()


def apply_baseline(results: dict[str, Any], path: Path) -> int:
    """
    Remove accepted findings from a result in place. Returns how many were removed.

    They are kept under ``suppressed``, so that the evidence is not lost. Accepted
    findings that no longer exist are listed as fixed, but only after a complete scan.
    """
    baseline = _read(path)
    account = (results.get("metadata") or {}).get("account_id")
    if baseline["account_id"] and account and baseline["account_id"] != account:
        raise ConfigurationError(
            f"Baseline {path} belongs to AWS account {baseline['account_id']}, not {account}"
        )
    entries = baseline["findings"]
    present = {f["fingerprint"] for f in results["findings"]}
    left = Counter({k: e["count"] for k, e in entries.items()})
    checks = {k: list(e["checks"]) for k, e in entries.items() if e.get("checks")}
    kept, suppressed, expired = [], [], 0
    for finding in results["findings"]:
        fingerprint = finding["fingerprint"]
        entry = entries.get(fingerprint)
        check = (finding.get("metadata") or {}).get("secret_check")
        if entry is None or left[fingerprint] <= 0:
            kept.append(finding)
        elif check and fingerprint in checks and check not in checks[fingerprint]:
            kept.append(finding)  # another secret in the place of the accepted one
        elif _expired(entry):
            expired += 1
            kept.append(
                {**finding, "status": "exception_expired", "first_seen": entry.get("first_seen")}
            )
        else:
            left[fingerprint] -= 1
            if check and fingerprint in checks:
                checks[fingerprint].remove(check)
            suppressed.append(
                {
                    **finding,
                    "status": "accepted",
                    "first_seen": entry.get("first_seen"),
                    "reason": entry.get("reason", ""),
                    "expires": entry.get("expires"),
                }
            )
    results["findings"] = kept
    results["suppressed"] = suppressed
    recount(results)
    kind = str(results.get("scan_type"))
    scope = baseline["scopes"].get(kind)  # files from 0.3.0 have none, so nothing is claimed
    fixed = (
        sorted(k for k in set(entries) - present if entries[k].get("scan_type") == kind)
        if scope is not None and not results.get("errors") and _covers(_scope(results), scope)
        else []
    )
    results["metadata"]["suppressed_baseline"] = len(suppressed)
    results["metadata"]["expired_exceptions"] = expired
    results["metadata"]["fixed_since_baseline"] = fixed
    return len(suppressed)


def recount(results: dict[str, Any]) -> None:
    """Bring the totals in line with the findings list."""
    counts = Counter(f["severity"] for f in results["findings"])
    results["total_findings"] = len(results["findings"])
    results["severity_counts"] = {
        s: counts.get(s, 0) for s in ("critical", "high", "medium", "low", "info")
    }
