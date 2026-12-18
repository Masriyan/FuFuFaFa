"""
Base scanner class for all FuFuFaFa scanners.

Provides common interface and utilities for scanner implementations.
"""

import hashlib
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    """Severity levels for findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """0 is the most severe."""
        return SEVERITY_ORDER.index(self)


SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


@dataclass
class Finding:
    """Represents a security finding."""

    rule_id: str
    severity: Severity
    title: str
    description: str

    # Resource information
    resource_id: Optional[str] = None
    resource_type: Optional[str] = None
    resource_arn: Optional[str] = None

    # Location (for code-based findings)
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    commit_hash: Optional[str] = None

    # Remediation
    suggestion: Optional[str] = None

    # Additional metadata
    metadata: dict[str, Any] = field(default_factory=dict)
    # How sure the scanner is, 0 to 1. Independent of the severity, which is the damage.
    confidence: Optional[float] = None

    category: Optional[str] = None
    account_id: Optional[str] = None
    region: Optional[str] = None
    impact: Optional[str] = None
    references: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    # Tells two secrets apart that look the same when masked. Never written anywhere.
    identity: str = field(default="", repr=False)

    @property
    def fingerprint(self) -> str:
        """
        Stable ID used by baselines and SARIF.

        Line numbers and commits are left out on purpose, so moving code does not
        turn a known finding into a new one. It never includes an unmasked secret.
        """
        parts = (
            self.rule_id,
            self.file_path or "",
            self.resource_arn or self.resource_id or "",
            str(self.metadata.get("region", "")),
            str(self.metadata.get("matched_value", "")),
            str(self.metadata.get("discriminator", "")),
        )
        return hashlib.sha256("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()[:24]

    @property
    def finding_id(self) -> str:
        """Names this occurrence. The fingerprint names the problem, wherever it moves."""
        parts = (self.account_id, self.fingerprint, self.line_number, self.commit_hash)
        return hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()[:24]

    def to_dict(self) -> dict[str, Any]:
        """Convert finding to dictionary."""
        return {
            "finding_id": self.finding_id,
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "resource_arn": self.resource_arn,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "commit_hash": self.commit_hash,
            "suggestion": self.suggestion,
            "metadata": {k: v for k, v in self.metadata.items() if k != "discriminator"},
            "confidence": self.confidence,
            "category": self.category,
            "account_id": self.account_id,
            "region": self.region or self.metadata.get("region"),
            "impact": self.impact,
            "references": self.references,
            "evidence": self.evidence,
            "status": "open",
            "first_seen": None,  # known only with a baseline or a database
            "last_seen": None,
        }


@dataclass
class ScanResult:
    """Result of a scan operation."""

    scan_type: str
    target: str
    status: str = "completed"
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    findings: list[Finding] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    error_message: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def total_findings(self) -> int:
        """Total number of findings."""
        return len(self.findings)

    @property
    def critical_count(self) -> int:
        """Count of critical findings."""
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        """Count of high findings."""
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        """Count of medium findings."""
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        """Count of low findings."""
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def info_count(self) -> int:
        """Count of info findings."""
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    def to_dict(self) -> dict[str, Any]:
        """Convert scan result to dictionary."""
        seen = self.started_at.isoformat()
        return {
            "scan_type": self.scan_type,
            "target": self.target,
            "status": self.status,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "total_findings": self.total_findings,
            "severity_counts": {
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "info": self.info_count,
            },
            "findings": [{**f.to_dict(), "last_seen": seen} for f in self.findings],
            "errors": self.errors,
            "error_message": self.error_message,
            "metadata": self.metadata,
        }


class BaseScanner(ABC):
    """
    Abstract base class for all scanners.

    All scanner implementations should inherit from this class and implement
    the abstract methods.
    """

    scanner_type: str = "base"
    # Used for findings that do not set their own.
    category: str = "misconfiguration"
    default_confidence: float = 1.0

    def __init__(self) -> None:
        """Initialize the scanner."""
        self._findings: list[Finding] = []
        self._seen: set[tuple[Any, ...]] = set()
        self._errors: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._mutex = threading.Lock()

    @abstractmethod
    async def scan(self, target: str) -> dict[str, Any]:
        """
        Perform the scan.

        Args:
            target: Target to scan (path, profile, etc.)

        Returns:
            Dictionary containing scan results
        """
        pass

    def add_finding(self, finding: Finding) -> None:
        """Add a finding, unless the same one is there. Safe to call from worker threads."""
        finding.category = finding.category or self.category
        if finding.confidence is None:
            finding.confidence = self.default_confidence
        key = (finding.finding_id, finding.identity, finding.description)
        with self._mutex:
            if key not in self._seen:
                self._seen.add(key)
                self._findings.append(finding)

    def add_error(
        self, component: str, message: str, kind: str = "error", region: Optional[str] = None
    ) -> None:
        """
        Record a check that could not run.

        Any recorded error makes the result "partial": unknown is not clean.

        Args:
            component: AWS service or part of the scanner
            message: What failed
            kind: access_denied, throttled, unavailable or error
            region: AWS region, if the check was regional
        """
        with self._mutex:
            entry = self._errors.setdefault(
                (component, message, kind), {"count": 0, "regions": set()}
            )
            entry["count"] += 1
            if region:
                entry["regions"].add(region)

    def clear_findings(self) -> None:
        """Clear all findings and errors."""
        self._findings.clear()
        self._seen.clear()
        self._errors.clear()

    def get_findings(self) -> list[Finding]:
        """Get all findings."""
        return self._findings.copy()

    def create_result(
        self,
        target: str,
        started_at: datetime,
        metadata: Optional[dict[str, Any]] = None,
    ) -> ScanResult:
        """
        Create a scan result object.

        Args:
            target: Scan target
            started_at: Scan start time
            metadata: Additional metadata

        Returns:
            ScanResult object
        """
        findings = sorted(
            self._findings,
            key=lambda f: (
                f.severity.rank,
                f.rule_id,
                f.file_path or "",
                f.line_number or 0,
                f.resource_id or "",
            ),
        )
        return ScanResult(
            scan_type=self.scanner_type,
            target=target,
            status="partial" if self._errors else "completed",
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            findings=findings,
            errors=[
                {
                    "component": component,
                    "message": message,
                    "count": entry["count"],
                    "kind": kind,
                    "regions": sorted(entry["regions"]),
                }
                for (component, message, kind), entry in sorted(self._errors.items())
            ],
            metadata=metadata or {},
        )
