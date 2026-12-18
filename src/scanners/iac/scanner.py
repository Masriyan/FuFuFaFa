"""Infrastructure as Code scanner. Runs Checkov and converts its results."""

import asyncio
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from src.config import get_settings
from src.core.exceptions import ConfigurationError, FuFuFaFaError, IaCScanError
from src.core.logger import ScanLogger
from src.scanners.base import BaseScanner, Finding, Severity
from src.utils.process import run_tool

FRAMEWORKS = (
    "terraform",
    "cloudformation",
    "serverless",
    "kubernetes",
    "helm",
    "dockerfile",
    "arm",
    "bicep",
    "github_actions",
)
DEFAULT_FRAMEWORKS = ("terraform", "cloudformation", "serverless", "kubernetes")

# Checkov reports a severity only with a Prisma Cloud key. Without one, the checks
# below are rated here and all others are MEDIUM.
CHECK_SEVERITY = {
    "CKV_AWS_24": Severity.CRITICAL,  # SSH open to the internet
    "CKV_AWS_25": Severity.CRITICAL,  # RDP open to the internet
    "CKV_AWS_41": Severity.CRITICAL,  # hardcoded AWS keys in the provider
    "CKV_AWS_57": Severity.CRITICAL,  # S3 ACL allows public write
    "CKV_AWS_17": Severity.HIGH,  # RDS public
    "CKV_AWS_20": Severity.HIGH,  # S3 ACL allows public read
    "CKV_AWS_62": Severity.HIGH,  # IAM policy with full administrator rights
    "CKV_AWS_63": Severity.HIGH,  # IAM policy with "*" actions
    "CKV_AWS_53": Severity.HIGH,  # S3 public access block settings
    "CKV_AWS_54": Severity.HIGH,
    "CKV_AWS_55": Severity.HIGH,
    "CKV_AWS_56": Severity.HIGH,
    "CKV_K8S_16": Severity.HIGH,  # privileged container
    "CKV_K8S_17": Severity.HIGH,  # host PID
    "CKV_K8S_18": Severity.HIGH,  # host IPC
    "CKV_K8S_19": Severity.HIGH,  # host network
    "CKV_K8S_20": Severity.HIGH,  # allowPrivilegeEscalation
}


class IaCScanner(BaseScanner):
    """Infrastructure as Code scanner using Checkov."""

    scanner_type = "iac"
    default_confidence = 0.9  # a static check does not know the deployed state

    def __init__(
        self,
        framework: Optional[str] = None,
        skip_checks: Optional[list[str]] = None,
        custom_rules_path: Optional[str] = None,
        config_file: Optional[str] = None,
    ):
        """
        Initialize the IaC scanner.

        Args:
            framework: One framework, or None for all common ones
            skip_checks: Check IDs to skip
            custom_rules_path: Directory with Checkov checks. Python files in it are executed
            config_file: Checkov configuration. A .checkov.yaml in the target is never used,
                because it can run code and switch checks off
        """
        super().__init__()
        settings = get_settings()
        if framework and framework not in FRAMEWORKS:
            raise ConfigurationError(
                f"Unknown framework: {framework}. Available: {', '.join(FRAMEWORKS)}"
            )
        self.frameworks = [framework] if framework else list(DEFAULT_FRAMEWORKS)
        self.skip_checks = skip_checks or settings.iac_skip_checks
        self.custom_rules_path = custom_rules_path or settings.iac_custom_rules_path
        self.config_file = config_file
        self.timeout = settings.scan_timeout
        self._version = ""
        self._stats: dict[str, int] = {}

    async def scan(self, target: str) -> dict[str, Any]:
        """Scan a file or directory."""
        started_at = datetime.now(timezone.utc)
        self.clear_findings()
        self._stats = {"checks_passed": 0, "checks_failed": 0, "checks_skipped": 0, "resources": 0}
        log = ScanLogger("iac", target)
        log.start()
        path = Path(target).expanduser().resolve()
        if not path.exists():
            raise IaCScanError(f"Target path does not exist: {target}")
        try:
            self._parse(await asyncio.to_thread(self._run_checkov, path), log)
        except FuFuFaFaError:
            raise
        except Exception as e:
            raise IaCScanError(f"IaC scan failed: {type(e).__name__}: {e}") from e
        if not self._stats["resources"]:
            # Nothing was examined, so "no issues" would be misleading.
            self.add_error("iac", "No infrastructure code was found in the target")
        result = self.create_result(
            target=str(path),
            started_at=started_at,
            metadata={
                "frameworks": self.frameworks,
                "skipped_checks": sorted(self.skip_checks or []),
                **self._stats,
                "checkov_version": self._version,
                "ignored_checkov_config": self._has_config(path),
            },
        )
        log.end(result.total_findings, len(result.errors))
        return result.to_dict()

    @staticmethod
    def _has_config(path: Path) -> bool:
        """The project has settings for Checkov that were deliberately not used."""
        folder = path if path.is_dir() else path.parent
        return any((folder / name).exists() for name in (".checkov.yaml", ".checkov.yml"))

    @staticmethod
    def _find_checkov() -> str:
        """Prefer the copy next to the running Python, then PATH."""
        local = Path(sys.executable).parent / "checkov"
        found = str(local) if local.is_file() else shutil.which("checkov")
        if not found:
            raise IaCScanError(
                'Checkov is not installed. In the FuFuFaFa folder, run: pip install ".[iac]"'
            )
        return found

    def _run_checkov(self, path: Path) -> list[dict[str, Any]]:
        cmd = [self._find_checkov(), "-o", "json", "--quiet", "--compact", "--skip-download"]
        cmd += ["--framework", *self.frameworks]
        # Checkov looks for "--directory" followed by a path, and then loads .checkov.yaml
        # from there. In this form it does not. See TestCheckovIsolation.
        cmd += ["--file", str(path)] if path.is_file() else [f"--directory={path}"]
        if self.skip_checks:
            cmd += ["--skip-check", ",".join(self.skip_checks)]
        if self.custom_rules_path:
            cmd += ["--external-checks-dir", str(Path(self.custom_rules_path).resolve())]
        if self.config_file:
            cmd += ["--config-file", str(Path(self.config_file).resolve())]
        try:
            # Checkov evaluates expressions from the scanned files, and its evaluator has had
            # sandbox escapes. It gets no credentials, because a local scan needs none.
            run = run_tool(cmd, self.timeout, hide=("AWS_", "GITHUB_", "GH_"))
        except subprocess.TimeoutExpired:
            raise IaCScanError(f"Checkov did not finish within {self.timeout} seconds") from None
        # 0: no findings, 1: findings. Anything else is a failure, not a clean result.
        try:
            if run.returncode not in (0, 1):
                raise ValueError
            data = json.loads(run.stdout)
        except ValueError:
            reason = (run.stderr.strip().splitlines() or ["no output"])[-1][:300]
            raise IaCScanError(f"Checkov failed (exit code {run.returncode}): {reason}") from None
        return data if isinstance(data, list) else [data]

    def _parse(self, reports: list[dict[str, Any]], log: ScanLogger) -> None:
        for report in reports:
            summary = report.get("summary", report)
            self._version = summary.get("checkov_version") or self._version
            if self._version and not self._version.startswith("3."):
                self.add_error(
                    "iac", f"Checkov {self._version} is not supported, its results may be misread"
                )
            self._stats["checks_passed"] += summary.get("passed", 0)
            self._stats["checks_failed"] += summary.get("failed", 0)
            self._stats["checks_skipped"] += summary.get("skipped", 0)
            self._stats["resources"] += summary.get("resource_count", 0)
            for _ in range(summary.get("parsing_errors", 0)):
                self.add_error("iac", "A file could not be parsed by Checkov")
            for check in report.get("results", {}).get("failed_checks", []):
                finding = self._to_finding(check)
                self.add_finding(finding)
                log.finding(finding.severity.value, finding.title, finding.file_path)

    def _to_finding(self, check: dict[str, Any]) -> Finding:
        check_id = check.get("check_id") or "UNKNOWN"
        try:
            severity = Severity(str(check.get("severity")).lower())
        except ValueError:
            severity = CHECK_SEVERITY.get(check_id, Severity.MEDIUM)
        title = check.get("check_name") or check_id
        resource = check.get("resource") or ""
        lines = check.get("file_line_range") or [None]
        # code_block is left out on purpose: it may contain secrets.
        return Finding(
            rule_id=check_id,
            severity=severity,
            title=title,
            description=f"{resource}: {title}" if resource else title,
            resource_id=resource or None,
            file_path=(check.get("file_path") or "").lstrip("/") or None,
            line_number=lines[0] or None,
            suggestion=check.get("guideline") or "Review and fix the configuration",
            references=[check["guideline"]] if check.get("guideline") else [],
            evidence=[
                {
                    "source": f"checkov {self._version}".strip(),
                    "resource": resource,
                    "observed": {"lines": check.get("file_line_range")},
                }
            ],
        )
