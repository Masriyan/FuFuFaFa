"""
Maps findings to compliance controls.

PASS needs proof: the scan that covers the control ran without errors, in all regions,
and found at least one resource that the control is about. Many requirements also ask
for processes that no scanner can see. Those are marked as partial: a finding shows that
they are not met, but the absence of findings leaves them NOT_ASSESSED.

Only controls that FuFuFaFa can check are listed, so a full PASS here is not a statement
about compliance with the whole framework, and no certification.

CIS numbers:
https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html
"""

from dataclasses import dataclass
from typing import Any, Optional

from src.core.exceptions import ConfigurationError

PASS, FAIL, ERROR = "PASS", "FAIL", "ERROR"
NOT_APPLICABLE, NOT_ASSESSED = "NOT_APPLICABLE", "NOT_ASSESSED"
STATUSES = (PASS, FAIL, NOT_APPLICABLE, NOT_ASSESSED, ERROR)

REGIONAL = {"ec2", "rds", "lambda", "vpc", "kms", "guardduty"}
MAX_EVIDENCE = 50


@dataclass(frozen=True)
class Control:
    """One requirement and the rules that show it is not met."""

    control_id: str
    title: str
    areas: tuple[str, ...]  # AWS services or scan types that must have run
    rules: tuple[str, ...]  # a trailing * matches any ending
    resource: Optional[str] = None  # without such a resource the control does not apply
    partial: bool = False  # the rules cover only a part of the requirement


# What a group of rules is about: (areas, rules). Used by the broader frameworks.
_ACCESS = (
    ("iam",),
    ("IAM-USER-DIRECT-POLICY", "IAM-ROOT-ACCESS-KEY", "IAM-UNUSED-CREDENTIAL"),
)
_PUBLIC_DATA = (
    ("s3", "ec2", "lambda"),
    ("S3-PUBLIC-*", "S3-NO-PUBLIC-*", "EC2-PUBLIC-*", "LAMBDA-PUBLIC"),
)
_MFA = (("iam",), ("IAM-USER-NO-MFA", "IAM-ROOT-NO-MFA"))
_PASSWORDS = (
    ("iam",),
    ("IAM-NO-PASSWORD-POLICY", "IAM-WEAK-PASSWORD-POLICY", "IAM-PASSWORD-REUSE"),
)
_ROTATION = (("iam",), ("IAM-ACCESS-KEY-OLD", "IAM-UNUSED-CREDENTIAL"))
_NETWORK = (
    ("ec2", "rds"),
    ("EC2-SG-OPEN-*", "EC2-DEFAULT-SG-RULES", "RDS-PUBLIC-ACCESS"),
)
_AT_REST = (
    ("s3", "ec2", "rds"),
    ("S3-NO-ENCRYPTION", "EC2-EBS-*", "RDS-NO-ENCRYPTION"),
)
_IN_TRANSIT = (("s3",), ("S3-NO-TLS-POLICY",))
_LOGGING = (
    ("cloudtrail", "vpc", "s3"),
    (
        "CLOUDTRAIL-NOT-*",
        "VPC-NO-FLOW-LOGS",
        "S3-NO-LOGGING",
    ),
)
_LOG_PROTECTION = (("cloudtrail",), ("CLOUDTRAIL-NO-*",))
_MONITORING = (("guardduty",), ("GUARDDUTY-NOT-ENABLED",))
_BACKUP = (("rds", "s3"), ("RDS-LOW-BACKUP-RETENTION", "S3-NO-VERSIONING"))
_KEYS = (("kms",), ("KMS-NO-ROTATION",))
_UPDATES = (("lambda", "rds"), ("LAMBDA-OUTDATED-RUNTIME", "RDS-NO-MINOR-UPGRADE"))


def _selected(*rows: tuple[str, str, tuple[tuple[str, ...], tuple[str, ...]]]) -> list[Control]:
    return [Control(number, title, *group, partial=True) for number, title, group in rows]


FRAMEWORKS: dict[str, tuple[str, list[Control]]] = {
    "cis-aws": (
        "CIS AWS Foundations Benchmark v5.0.0",
        [
            Control("1.3", "No access keys for the root user", ("iam",), ("IAM-ROOT-ACCESS-KEY",)),
            Control("1.4", "MFA enabled for the root user", ("iam",), ("IAM-ROOT-NO-MFA",)),
            Control(
                "1.7",
                "Password policy requires 14 characters or more",
                ("iam",),
                ("IAM-NO-PASSWORD-POLICY", "IAM-WEAK-PASSWORD-POLICY"),
            ),
            Control(
                "1.8",
                "Password policy prevents password reuse",
                ("iam",),
                ("IAM-NO-PASSWORD-POLICY", "IAM-PASSWORD-REUSE"),
            ),
            Control(
                "1.9",
                "MFA enabled for all users with a console password",
                ("iam",),
                ("IAM-USER-NO-MFA",),
                resource="iam:console_user",
            ),
            Control(
                "1.11",
                "Credentials unused for 45 days are disabled",
                ("iam",),
                ("IAM-UNUSED-CREDENTIAL",),
                resource="iam:user",
            ),
            Control(
                "1.13",
                "Access keys rotated every 90 days",
                ("iam",),
                ("IAM-ACCESS-KEY-OLD",),
                resource="iam:access_key",
            ),
            Control(
                "1.14",
                "Users receive permissions only through groups",
                ("iam",),
                ("IAM-USER-DIRECT-POLICY",),
                resource="iam:user",
            ),
            Control(
                "2.1.1",
                "S3 bucket policy denies HTTP requests",
                ("s3",),
                ("S3-NO-TLS-POLICY",),
                resource="s3:bucket",
            ),
            Control(
                "2.1.4",
                "S3 block public access enabled",
                ("s3",),
                ("S3-PUBLIC-ACCESS-BLOCK", "S3-NO-PUBLIC-ACCESS-BLOCK"),
                resource="s3:bucket",
            ),
            Control(
                "2.2.1",
                "RDS encryption at rest enabled",
                ("rds",),
                ("RDS-NO-ENCRYPTION",),
                resource="rds:instance",
            ),
            Control(
                "2.2.2",
                "RDS automatic minor version upgrade enabled",
                ("rds",),
                ("RDS-NO-MINOR-UPGRADE",),
                resource="rds:instance",
            ),
            Control(
                "2.2.3",
                "RDS instances not publicly accessible",
                ("rds",),
                ("RDS-PUBLIC-ACCESS",),
                resource="rds:instance",
            ),
            Control(
                "3.1",
                "CloudTrail enabled in all regions",
                ("cloudtrail",),
                ("CLOUDTRAIL-NOT-ENABLED", "CLOUDTRAIL-NOT-MULTIREGION"),
            ),
            Control(
                "3.2",
                "CloudTrail log file validation enabled",
                ("cloudtrail",),
                ("CLOUDTRAIL-NOT-ENABLED", "CLOUDTRAIL-NO-LOG-VALIDATION"),
            ),
            Control(
                "3.5",
                "CloudTrail logs encrypted with KMS",
                ("cloudtrail",),
                ("CLOUDTRAIL-NOT-ENABLED", "CLOUDTRAIL-NO-KMS"),
            ),
            Control(
                "3.6",
                "Rotation enabled for symmetric customer keys",
                ("kms",),
                ("KMS-NO-ROTATION",),
                resource="kms:customer_key",
            ),
            Control(
                "3.7",
                "VPC flow logging enabled in all VPCs",
                ("vpc",),
                ("VPC-NO-FLOW-LOGS",),
                resource="vpc:vpc",
            ),
            Control(
                "5.1.1", "EBS default encryption enabled", ("ec2",), ("EC2-EBS-DEFAULT-ENCRYPTION",)
            ),
            Control(
                "5.3",
                "No security group opens admin ports to 0.0.0.0/0",
                ("ec2",),
                ("EC2-SG-OPEN-SENSITIVE-PORT",),
            ),
            Control(
                "5.4",
                "No security group opens admin ports to ::/0",
                ("ec2",),
                ("EC2-SG-OPEN-SENSITIVE-PORT-IPV6",),
            ),
            Control(
                "5.5",
                "Default security group restricts all traffic",
                ("ec2",),
                ("EC2-DEFAULT-SG-RULES",),
            ),
            Control(
                "5.7",
                "EC2 metadata service allows only IMDSv2",
                ("ec2",),
                ("EC2-IMDSV1-ENABLED",),
                resource="ec2:instance",
            ),
        ],
    ),
    "pci-dss": (
        "PCI DSS v4.0.1 (selected requirements)",
        [
            Control(
                "1.4",
                "Connections between trusted and untrusted networks are controlled",
                ("ec2", "rds"),
                ("EC2-SG-OPEN-*", "RDS-PUBLIC-ACCESS"),
                partial=True,
            ),
            Control(
                "8.4",
                "Multi-factor authentication is used",
                ("iam",),
                ("IAM-USER-NO-MFA", "IAM-ROOT-NO-MFA"),
                partial=True,
            ),
            Control(
                "8.6.2",
                "No passwords hardcoded in scripts, files or source code",
                ("secret",),
                ("*",),
            ),
            Control(
                "10.2",
                "Audit logs are implemented",
                ("cloudtrail",),
                ("CLOUDTRAIL-NOT-ENABLED", "CLOUDTRAIL-NOT-LOGGING"),
                partial=True,
            ),
        ],
    ),
    "nist-800-53": (
        "NIST SP 800-53 Rev. 5 (selected controls)",
        _selected(
            ("AC-3", "Access enforcement", _PUBLIC_DATA),
            ("AC-6", "Least privilege", _ACCESS),
            ("AU-9", "Protection of audit information", _LOG_PROTECTION),
            ("AU-12", "Audit record generation", _LOGGING),
            ("CP-9", "System backup", _BACKUP),
            ("IA-2", "Identification and authentication", _MFA),
            ("IA-5", "Authenticator management", _ROTATION),
            ("SC-7", "Boundary protection", _NETWORK),
            ("SC-8", "Transmission confidentiality and integrity", _IN_TRANSIT),
            ("SC-12", "Cryptographic key establishment and management", _KEYS),
            ("SC-28", "Protection of information at rest", _AT_REST),
            ("SI-4", "System monitoring", _MONITORING),
        ),
    ),
    "nist-csf": (
        "NIST Cybersecurity Framework 2.0 (selected outcomes)",
        _selected(
            ("PR.AA-01", "Identities and credentials are managed", _ROTATION),
            ("PR.AA-03", "Users, services and hardware are authenticated", _MFA),
            ("PR.AA-05", "Access permissions follow least privilege", _ACCESS),
            ("PR.DS-01", "Data at rest is protected", _AT_REST),
            ("PR.DS-02", "Data in transit is protected", _IN_TRANSIT),
            ("PR.DS-11", "Backups are created, protected and tested", _BACKUP),
            ("PR.PS-04", "Log records are generated", _LOGGING),
            ("PR.IR-01", "Networks are protected from unauthorized access", _NETWORK),
            ("DE.CM-01", "Networks are monitored", _MONITORING),
        ),
    ),
    "iso-27001": (
        "ISO/IEC 27001:2022 Annex A (selected controls)",
        _selected(
            ("A.5.17", "Authentication information", _PASSWORDS),
            ("A.8.2", "Privileged access rights", _ACCESS),
            ("A.8.3", "Information access restriction", _PUBLIC_DATA),
            ("A.8.5", "Secure authentication", _MFA),
            ("A.8.8", "Management of technical vulnerabilities", _UPDATES),
            ("A.8.13", "Information backup", _BACKUP),
            ("A.8.15", "Logging", _LOGGING),
            ("A.8.16", "Monitoring activities", _MONITORING),
            ("A.8.20", "Networks security", _NETWORK),
            ("A.8.24", "Use of cryptography", _AT_REST),
        ),
    ),
    "soc2": (
        "SOC 2 Trust Services Criteria (selected criteria)",
        _selected(
            ("CC6.1", "Logical access to protected information is restricted", _ACCESS),
            ("CC6.6", "Threats from outside the system boundary are blocked", _NETWORK),
            ("CC6.7", "Transmission of information is restricted and protected", _IN_TRANSIT),
            ("CC7.2", "System components are monitored for anomalies", _MONITORING),
            ("A1.2", "Backup and recovery infrastructure is in place", _BACKUP),
        ),
    ),
    "aws-waf-security": (
        "AWS Well-Architected, Security Pillar (selected best practices)",
        _selected(
            ("SEC02-BP01", "Use strong sign-in mechanisms", _MFA),
            ("SEC02-BP05", "Audit and rotate credentials periodically", _ROTATION),
            ("SEC03-BP07", "Analyze public and cross-account access", _PUBLIC_DATA),
            ("SEC04-BP01", "Configure service and application logging", _LOGGING),
            ("SEC05-BP02", "Control traffic flow within your network layers", _NETWORK),
            ("SEC08-BP01", "Implement secure key management", _KEYS),
            ("SEC08-BP02", "Enforce encryption at rest", _AT_REST),
            ("SEC09-BP02", "Enforce encryption in transit", _IN_TRANSIT),
        ),
    ),
}


def assess(results: dict[str, Any], framework: str) -> dict[str, Any]:
    """Assess one scan result against a framework."""
    if framework not in FRAMEWORKS:
        raise ConfigurationError(
            f"Unknown framework: {framework}. Available: {', '.join(FRAMEWORKS)}"
        )
    title, controls = FRAMEWORKS[framework]
    metadata = results.get("metadata", {})
    scan_type = results.get("scan_type")
    covered = set(metadata.get("services", [])) if scan_type == "aws_cloud" else set()
    incomplete = {e["component"] for e in results.get("errors", [])}
    if scan_type == "secret":
        covered = {"secret"}
        incomplete = {"secret"} if incomplete else set()

    rows = []
    for control in controls:
        areas = set(control.areas)
        # Rule "*" belongs to the secret scan only, and informational hits do not count.
        hits = [
            f
            for f in results.get("findings", [])
            if areas & covered
            and f["severity"] != "info"
            and any(_matches(f["rule_id"], rule) for rule in control.rules)
        ]
        status, reason = _status(control, bool(hits), covered, incomplete, metadata)
        rows.append(
            {
                "control_id": control.control_id,
                "title": control.title,
                "status": status,
                "reason": reason,
                "coverage": "partial" if control.partial else "full",
                "rules": list(control.rules),
                "findings": len(hits),
                "evidence": [f.get("finding_id") for f in hits[:MAX_EVIDENCE]],
                "remediation": sorted({str(f["suggestion"]) for f in hits if f.get("suggestion")}),
            }
        )
    count = {status: sum(r["status"] == status for r in rows) for status in STATUSES}
    return {
        "framework": title,
        "passed": count[PASS],
        "failed": count[FAIL],
        "not_applicable": count[NOT_APPLICABLE],
        "not_assessed": count[NOT_ASSESSED],
        "error": count[ERROR],
        "controls": rows,
    }


def _status(
    control: Control,
    failed: bool,
    covered: set[str],
    incomplete: set[str],
    metadata: dict[str, Any],
) -> tuple[str, str]:
    """Status and the reason for it. The order matters: PASS is what is left at the end."""
    areas = set(control.areas)
    if failed:
        return FAIL, "Findings show that the control is not met"
    if not areas <= covered:
        return NOT_ASSESSED, f"Not scanned: {', '.join(sorted(areas - covered))}"
    if areas & incomplete:
        return ERROR, f"Checks could not run: {', '.join(sorted(areas & incomplete))}"
    if areas & REGIONAL and not metadata.get("all_regions"):
        return NOT_ASSESSED, "Only selected regions were scanned"
    if control.partial:
        return NOT_ASSESSED, "No finding, but the rules cover only a part of the requirement"
    if control.resource and not metadata.get("resources", {}).get(control.resource):
        return NOT_APPLICABLE, "The account has no such resource"
    return PASS, "All checks ran and found nothing"


def _matches(rule_id: str, pattern: str) -> bool:
    return rule_id.startswith(pattern[:-1]) if pattern.endswith("*") else rule_id == pattern
