"""
Report generator: JSON, Markdown, HTML and SARIF 2.1.0.

Titles, paths and resource names come from scanned systems, so every one of them is
escaped for its format. Files are readable by the owner only.
"""

import json
import os
import re
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

from src import __version__
from src.config import get_settings
from src.core.exceptions import ConfigurationError

SEVERITIES = ["critical", "high", "medium", "low", "info"]
EXTENSIONS = {"json": "json", "markdown": "md", "html": "html", "sarif": "sarif"}
PROJECT_URL = "https://github.com/Masriyan/FuFuFaFa"


def write_private(path: Path, text: str) -> None:
    """Write a file that only the owner can read. Reports describe weaknesses."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


class ReportGenerator:
    """Turns a scan result dictionary into report files."""

    def __init__(self, output_dir: Optional[str] = None, report_format: Optional[str] = None):
        """Args left as None use the configured defaults."""
        settings = get_settings()
        self.output_dir = Path(output_dir or settings.report_output_dir)
        self.report_format = report_format or settings.report_format

    def generate(
        self,
        scan_results: dict[str, Any],
        report_name: Optional[str] = None,
        formats: Optional[list[str]] = None,
    ) -> list[Path]:
        """Write one file per format and return the paths."""
        formats = formats or [self.report_format]
        unknown = [f for f in formats if f not in EXTENSIONS]
        if unknown:
            raise ConfigurationError(
                f"Unknown report format: {', '.join(unknown)}. Available: {', '.join(EXTENSIONS)}"
            )
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        kind = re.sub(r"\W+", "_", str(scan_results.get("scan_type", "scan")))
        name = report_name or f"fufufafa_{kind}_{stamp}"
        paths = []
        for fmt in formats:
            path = self.output_dir / f"{name}.{EXTENSIONS[fmt]}"
            write_private(path, render(scan_results, fmt))
            paths.append(path)
        return paths


def render(results: dict[str, Any], fmt: str) -> str:
    """Render a scan result as text in one format."""
    return {
        "json": _json,
        "markdown": _markdown,
        "html": _html,
        "sarif": _sarif,
    }[
        fmt
    ](results)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _sorted(results: dict[str, Any]) -> list[dict[str, Any]]:
    def rank(finding: dict[str, Any]) -> int:
        severity = finding.get("severity")
        return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)

    return sorted(results.get("findings", []), key=rank)


def _location(finding: dict[str, Any]) -> str:
    path = str(finding.get("file_path") or "")
    if path and finding.get("line_number"):
        path += f":{finding['line_number']}"
    if path and (finding.get("metadata") or {}).get("in_current_files") is False:
        path += f" (only in git history, commit {str(finding.get('commit_hash'))[:12]})"
    return path


def _facts(finding: dict[str, Any]) -> list[tuple[str, str]]:
    """Facts that every report shows in the same way. Files of old versions lack some."""
    facts = []
    if finding.get("region"):
        facts.append(("Region", str(finding["region"])))
    if finding.get("impact"):
        facts.append(("Impact", str(finding["impact"])))
    if finding.get("confidence") is not None:
        facts.append(("Confidence", f"{float(finding['confidence']):.0%}"))
    sources = sorted({str(e.get("source")) for e in finding.get("evidence") or []})
    if sources:
        facts.append(("Evidence", "; ".join(sources)))
    if finding.get("status") == "exception_expired":
        facts.append(("Status", "Accepted earlier, but the exception has expired"))
    return facts


def _notes(results: dict[str, Any]) -> list[str]:
    """Limits of the scan, and what a baseline did."""
    metadata = results.get("metadata") or {}
    notes = [str(text) for text in metadata.get("limitations") or []]
    if metadata.get("suppressed_baseline"):
        notes.append(f"{metadata['suppressed_baseline']} accepted findings are not shown")
    if metadata.get("expired_exceptions"):
        notes.append(f"{metadata['expired_exceptions']} exceptions have expired")
    if metadata.get("fixed_since_baseline"):
        notes.append(f"{len(metadata['fixed_since_baseline'])} accepted findings no longer exist")
    return notes


def _open_controls(report: dict[str, Any]) -> str:
    return (
        f"{report.get('not_applicable', 0)} not applicable, {report['not_assessed']} not assessed, "
        f"{report.get('error', 0)} with errors"
    )


def _verdict(results: dict[str, Any]) -> str:
    counts = results.get("severity_counts", {})
    if results.get("errors"):
        prefix = "Incomplete: some checks could not run. "
    else:
        prefix = ""
    for severity, text in (
        ("critical", "Critical issues were found. Act on them now."),
        ("high", "High severity issues were found."),
    ):
        if counts.get(severity):
            return prefix + text
    if results.get("findings"):
        return prefix + "Only issues of medium severity or lower were found."
    return prefix + ("No issues in the checks that ran." if prefix else "No issues were found.")


def _json(results: dict[str, Any]) -> str:
    report = {
        "report_info": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "generator": "FuFuFaFa",
            "version": __version__,
        },
        "scan_results": results,
    }
    return json.dumps(report, indent=2, default=str, ensure_ascii=False) + "\n"


# -- Markdown ------------------------------------------------------------------------


def _md(value: Any) -> str:
    """Escape text so it can break neither the layout nor inject HTML or links."""
    text = " ".join(str(value).split())
    return re.sub(r"([\\`*_\[\]<>|#~])", r"\\\1", text)


def _code(value: Any) -> str:
    text = " ".join(str(value).split()).replace("`", "'")
    return f"`{text}`"


def _markdown(results: dict[str, Any]) -> str:
    counts = results.get("severity_counts", {})
    findings = _sorted(results)
    lines = [
        "# FuFuFaFa Security Report",
        "",
        f"- **Target:** {_md(results.get('target', 'Unknown'))}",
        f"- **Scan type:** {_md(results.get('scan_type', 'Unknown'))}",
        f"- **Status:** {_md(results.get('status', 'Unknown'))}",
        f"- **Generated:** {_now()}",
        "",
        "## Summary",
        "",
        _verdict(results),
        "",
        "| Severity | Count |",
        "|---|---:|",
        *(f"| {s.title()} | {counts.get(s, 0)} |" for s in SEVERITIES),
        f"| **Total** | **{len(findings)}** |",
        "",
    ]
    if results.get("errors"):
        lines += ["## Checks that could not run", "", "| Area | Reason | Times |", "|---|---|---:|"]
        lines += [
            f"| {_md(e['component'])} | {_md(e['message'])} | {e['count']} |"
            for e in results["errors"]
        ] + [""]
    for report in results.get("compliance", []):
        lines += [
            f"## {_md(report['framework'])}",
            "",
            f"{report['failed']} failed, {report['passed']} passed, "
            f"{_open_controls(report)}. Only controls covered by FuFuFaFa are listed. "
            "This is not a certification.",
            "",
            "| Control | Title | Status | Reason | Findings |",
            "|---|---|---|---|---:|",
        ]
        lines += [
            f"| {_md(c['control_id'])} | {_md(c['title'])} | {_md(c['status'])} "
            f"| {_md(c.get('reason', ''))} | {c['findings']} |"
            for c in report["controls"]
        ] + [""]
    notes = _notes(results)
    if notes:
        lines += ["## Notes", "", *(f"- {_md(n)}" for n in notes), ""]
    lines += ["## Findings", ""]
    for number, f in enumerate(findings, 1):
        lines += [
            f"### {number}. [{str(f.get('severity', 'info')).upper()}] {_md(f.get('title'))}",
            "",
            _md(f.get("description", "")),
            "",
            f"- **Rule:** {_code(f.get('rule_id'))}",
        ]
        if f.get("resource_id"):
            lines.append(f"- **Resource:** {_code(f['resource_id'])}")
        for label, value in _facts(f):
            lines.append(f"- **{label}:** {_md(value)}")
        if f.get("file_path"):
            lines.append(f"- **Location:** {_code(_location(f))}")
        if f.get("suggestion"):
            lines.append(f"- **Fix:** {_md(f['suggestion'])}")
        lines.append("")
    if not findings:
        lines += ["None.", ""]
    lines += ["---", "", f"Generated by [FuFuFaFa]({PROJECT_URL}) {__version__}", ""]
    return "\n".join(lines)


# -- HTML ----------------------------------------------------------------------------

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1b2430;--muted:#586274;--line:#dde2ea;
--critical:#a8071a;--high:#c2410c;--medium:#8a6100;--low:#1d5fa8;--info:#586274}
@media(prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1b212a;--text:#e6eaf0;--muted:#9aa5b5;
--line:#2d3643;--critical:#ff7b86;--high:#ff9b61;--medium:#e6bd4a;--low:#74b0f4;--info:#9aa5b5}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,sans-serif}
main{max-width:960px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:1.7rem;margin:0 0 8px}h2{font-size:1.2rem;margin:40px 0 12px}
h3{font-size:1rem;margin:0 0 4px}p{margin:0 0 8px}
.muted,dt{color:var(--muted)}
.counts{display:flex;flex-wrap:wrap;gap:12px;margin:24px 0;padding:0;list-style:none}
.counts li{flex:1 1 110px;background:var(--card);border:1px solid var(--line);border-radius:8px;
padding:12px 16px}
.counts b{display:block;font-size:1.6rem;line-height:1.2}
.f{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 20px;
margin:0 0 12px;break-inside:avoid}
.sev{font-weight:600}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}
.low{color:var(--low)}.info{color:var(--info)}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:12px 0 0}
dd{margin:0;min-width:0;overflow-wrap:anywhere}
code{font:0.9em ui-monospace,monospace;overflow-wrap:anywhere}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;background:var(--card)}
th,td{text-align:left;padding:8px 12px;border:1px solid var(--line);vertical-align:top}
.warn{border-left:4px solid var(--high)}
"""


def _html(results: dict[str, Any]) -> str:
    def e(value: Any) -> str:
        return escape(str(value), quote=True)

    def table(head: list[str], rows: list[list[Any]]) -> str:
        top = "".join(f"<th>{e(h)}</th>" for h in head)
        body = "".join("<tr>" + "".join(f"<td>{e(c)}</td>" for c in r) + "</tr>" for r in rows)
        return f'<div class="scroll"><table><tr>{top}</tr>{body}</table></div>'

    counts = results.get("severity_counts", {})
    findings = _sorted(results)
    parts = [
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        # No scripts and no remote content can run, even if escaping had a gap.
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>FuFuFaFa report: {e(results.get('target', ''))}</title>"
        f"<style>{_CSS}</style></head>"
        "<body><main><h1>Security report</h1>"
        f"<p><code>{e(results.get('target', 'Unknown'))}</code></p>"
        f'<p class="muted">{e(results.get("scan_type", ""))} scan, {_now()}</p>'
        f"<p><strong>{e(_verdict(results))}</strong></p>",
        '<ul class="counts">',
        *(f'<li><b class="{s}">{int(counts.get(s, 0))}</b>{s.title()}</li>' for s in SEVERITIES),
        "</ul>",
    ]
    if results.get("errors"):
        rows = [[x["component"], x["message"], x["count"]] for x in results["errors"]]
        parts += ["<h2>Checks that could not run</h2>", table(["Area", "Reason", "Times"], rows)]
    for report in results.get("compliance", []):
        rows = [
            [c["control_id"], c["title"], c["status"], c.get("reason", ""), c["findings"]]
            for c in report["controls"]
        ]
        parts += [
            f"<h2>{e(report['framework'])}</h2>",
            f"<p>{report['failed']} failed, {report['passed']} passed, "
            f"{e(_open_controls(report))}. "
            "Only controls covered by FuFuFaFa are listed. This is not a certification.</p>",
            table(["Control", "Title", "Status", "Reason", "Findings"], rows),
        ]
    notes = _notes(results)
    if notes:
        parts.append("<h2>Notes</h2><ul>" + "".join(f"<li>{e(n)}</li>" for n in notes) + "</ul>")
    parts.append(f"<h2>Findings ({len(findings)})</h2>")
    for f in findings:
        severity = f.get("severity") if f.get("severity") in SEVERITIES else "info"
        facts = [
            ("Rule", f.get("rule_id")),
            ("Resource", f.get("resource_id")),
            ("Location", _location(f)),
        ]
        details = "".join(
            f"<dt>{label}</dt><dd><code>{e(value)}</code></dd>" for label, value in facts if value
        )
        details += "".join(f"<dt>{label}</dt><dd>{e(v)}</dd>" for label, v in _facts(f))
        if f.get("suggestion"):
            details += f"<dt>Fix</dt><dd>{e(f['suggestion'])}</dd>"
        parts.append(
            f'<article class="f"><h3><span class="sev {severity}">{str(severity).title()}</span> '
            f"{e(f.get('title', ''))}</h3><p>{e(f.get('description', ''))}</p><dl>{details}</dl>"
            "</article>"
        )
    if not findings:
        parts.append("<p>None.</p>")
    parts.append(f'<p class="muted">FuFuFaFa {__version__}</p></main></body></html>\n')
    return "".join(parts)


# -- SARIF ---------------------------------------------------------------------------

_LEVEL = {"critical": "error", "high": "error", "medium": "warning"}
_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def _sarif(results: dict[str, Any]) -> str:
    rules: dict[str, dict[str, Any]] = {}
    items = []
    for f in _sorted(results):
        rule_id, severity = str(f.get("rule_id")), str(f.get("severity"))
        links = [str(r) for r in f.get("references") or []]
        help_uri = next((r for r in links if r.startswith("https://")), None)
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": str(f.get("title") or rule_id)},
                **({"helpUri": help_uri} if help_uri else {}),
                "help": {"text": str(f.get("suggestion") or "Review this finding")},
                "properties": {
                    "security-severity": _SCORE.get(severity, "0.0"),
                    "tags": ["security"],
                },
            },
        )
        # GitHub needs a file for every result. Cloud resources get a virtual path.
        path = str(f.get("file_path") or f"{results.get('scan_type')}/{f.get('resource_id')}")
        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": quote(path.lstrip("/"))},
                "region": {"startLine": max(1, int(f.get("line_number") or 1))},
            }
        }
        if f.get("resource_arn") or f.get("resource_id"):
            name = str(f.get("resource_arn") or f.get("resource_id"))
            location["logicalLocations"] = [{"fullyQualifiedName": name}]
        items.append(
            {
                "ruleId": rule_id,
                "level": _LEVEL.get(severity, "note"),
                "message": {"text": str(f.get("description") or f.get("title"))},
                "locations": [location],
                "partialFingerprints": {"fufufafa/v1": str(f.get("fingerprint", ""))},
                "properties": {
                    k: f[k]
                    for k in ("severity", "confidence", "category", "region", "evidence", "status")
                    if f.get(k) is not None
                },
            }
        )
    errors = results.get("errors", [])
    run = {
        "tool": {
            "driver": {
                "name": "FuFuFaFa",
                "version": __version__,
                "informationUri": PROJECT_URL,
                "rules": list(rules.values()),
            }
        },
        "invocations": [
            {
                "executionSuccessful": not errors,
                "toolExecutionNotifications": [
                    {"level": "warning", "message": {"text": f"{x['component']}: {x['message']}"}}
                    for x in errors
                ],
            }
        ],
        "results": items,
    }
    return (
        json.dumps(
            {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [run],
            },
            indent=2,
        )
        + "\n"
    )
