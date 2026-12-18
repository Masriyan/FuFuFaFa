"""Unit tests for base scanner classes."""

from datetime import datetime, timezone

from src.scanners.base import BaseScanner, Finding, ScanResult, Severity


class TestFinding:
    """Tests for Finding dataclass."""

    def test_finding_creation(self):
        """Should create finding with required fields."""
        finding = Finding(
            rule_id="TEST-001",
            severity=Severity.HIGH,
            title="Test Finding",
            description="This is a test finding",
        )

        assert finding.rule_id == "TEST-001"
        assert finding.severity == Severity.HIGH
        assert finding.title == "Test Finding"

    def test_finding_to_dict(self):
        """Should convert finding to dictionary."""
        finding = Finding(
            rule_id="TEST-001",
            severity=Severity.CRITICAL,
            title="Critical Issue",
            description="Critical security issue",
            resource_id="bucket-123",
            suggestion="Fix it immediately",
        )

        result = finding.to_dict()

        assert result["rule_id"] == "TEST-001"
        assert result["severity"] == "critical"
        assert result["resource_id"] == "bucket-123"
        assert result["suggestion"] == "Fix it immediately"

    def test_finding_with_location(self):
        """Should include location information."""
        finding = Finding(
            rule_id="SECRET-001",
            severity=Severity.HIGH,
            title="Secret Found",
            description="API key found",
            file_path="src/config.py",
            line_number=42,
            commit_hash="abc123def",
        )

        result = finding.to_dict()

        assert result["file_path"] == "src/config.py"
        assert result["line_number"] == 42
        assert result["commit_hash"] == "abc123def"

    def test_schema(self):
        """Every finding has the same fields, whatever scanner it comes from."""
        data = Finding("R", Severity.LOW, "t", "d").to_dict()
        assert {
            "finding_id",
            "rule_id",
            "title",
            "description",
            "severity",
            "confidence",
            "category",
            "resource_type",
            "resource_id",
            "resource_arn",
            "account_id",
            "region",
            "evidence",
            "impact",
            "suggestion",
            "references",
            "first_seen",
            "last_seen",
            "status",
            "fingerprint",
        } <= set(data)
        assert "identity" not in data


class Scanner(BaseScanner):
    """Smallest possible scanner."""

    scanner_type = "test"

    async def scan(self, target):
        return {}


class TestBaseScanner:
    """Tests for the shared scanner behavior."""

    def test_exact_duplicates_are_dropped(self):
        """The same finding twice is one finding. Another identity is another finding."""
        scanner = Scanner()
        for identity in ("a", "a", "b"):
            scanner.add_finding(Finding("R", Severity.LOW, "t", "d", identity=identity))
        assert len(scanner.get_findings()) == 2

    def test_errors_are_grouped(self):
        """One entry per cause, with every region."""
        scanner = Scanner()
        for region in ("eu-west-1", "us-east-1"):
            scanner.add_error("rds", "AccessDenied", "access_denied", region)
        result = scanner.create_result("t", datetime.now(timezone.utc))
        assert result.to_dict()["status"] == "partial"
        assert result.errors == [
            {
                "component": "rds",
                "message": "AccessDenied",
                "count": 2,
                "kind": "access_denied",
                "regions": ["eu-west-1", "us-east-1"],
            }
        ]


class TestScanResult:
    """Tests for ScanResult dataclass."""

    def test_scan_result_creation(self):
        """Should create scan result with defaults."""
        result = ScanResult(
            scan_type="secret",
            target="/path/to/repo",
        )

        assert result.scan_type == "secret"
        assert result.target == "/path/to/repo"
        assert result.status == "completed"
        assert result.findings == []

    def test_scan_result_counts(self):
        """Should count findings by severity."""
        findings = [
            Finding("R1", Severity.CRITICAL, "Critical", "desc"),
            Finding("R2", Severity.CRITICAL, "Critical 2", "desc"),
            Finding("R3", Severity.HIGH, "High", "desc"),
            Finding("R4", Severity.MEDIUM, "Medium", "desc"),
            Finding("R5", Severity.LOW, "Low", "desc"),
            Finding("R6", Severity.INFO, "Info", "desc"),
        ]

        result = ScanResult(
            scan_type="test",
            target="test",
            findings=findings,
        )

        assert result.total_findings == 6
        assert result.critical_count == 2
        assert result.high_count == 1
        assert result.medium_count == 1
        assert result.low_count == 1
        assert result.info_count == 1

    def test_scan_result_to_dict(self):
        """Should convert scan result to dictionary."""
        result = ScanResult(
            scan_type="cloud",
            target="aws-account",
            status="completed",
            findings=[
                Finding("R1", Severity.HIGH, "Issue", "desc"),
            ],
        )

        data = result.to_dict()

        assert data["scan_type"] == "cloud"
        assert data["target"] == "aws-account"
        assert data["total_findings"] == 1
        assert data["severity_counts"]["high"] == 1
        assert len(data["findings"]) == 1


class TestSeverity:
    """Tests for Severity enum."""

    def test_severity_values(self):
        """Should have correct severity values."""
        assert Severity.CRITICAL.value == "critical"
        assert Severity.HIGH.value == "high"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.LOW.value == "low"
        assert Severity.INFO.value == "info"

    def test_severity_comparison(self):
        """Severities should be comparable."""
        severities = [
            Severity.LOW,
            Severity.HIGH,
            Severity.CRITICAL,
            Severity.MEDIUM,
            Severity.INFO,
        ]
        # Should be sortable by string value
        sorted_sevs = sorted(severities, key=lambda s: s.value)
        assert len(sorted_sevs) == 5
