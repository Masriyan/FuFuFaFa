"""
Maps findings to compliance controls.

A control is PASS only when the scan that covers it ran without errors. Otherwise it
is NOT ASSESSED. Only controls that FuFuFaFa can check are listed, so a full PASS
here is not a statement about compliance with the whole framework.

CIS numbers:
https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html
"""

from dataclasses import dataclass
from typing import Any

from src.core.exceptions import ConfigurationError


@dataclass(frozen=True)
class Control:
    """One requirement and the rules that show it is not met."""

    control_id: str
    title: str
    areas: tuple[str, ...]  # AWS services or scan types that must have run
    rules: tuple[str, ...]  # a trailing * matches any ending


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
            ),
            Control(
                "1.11",
                "Credentials unused for 45 days are disabled",
                ("iam",),
                ("IAM-UNUSED-CREDENTIAL",),
            ),
            Control("1.13", "Access keys rotated every 90 days", ("iam",), ("IAM-ACCESS-KEY-OLD",)),
            Control(
                "1.14",
                "Users receive permissions only through groups",
                ("iam",),
                ("IAM-USER-DIRECT-POLICY",),
            ),
            Control(
                "2.1.1", "S3 bucket policy denies HTTP requests", ("s3",), ("S3-NO-TLS-POLICY",)
            ),
            Control(
                "2.1.4",
                "S3 block public access enabled",
                ("s3",),
                ("S3-PUBLIC-ACCESS-BLOCK", "S3-NO-PUBLIC-ACCESS-BLOCK"),
            ),
            Control("2.2.1", "RDS encryption at rest enabled", ("rds",), ("RDS-NO-ENCRYPTION",)),
            Control(
                "2.2.2",
                "RDS automatic minor version upgrade enabled",
                ("rds",),
                ("RDS-NO-MINOR-UPGRADE",),
            ),
            Control(
                "2.2.3", "RDS instances not publicly accessible", ("rds",), ("RDS-PUBLIC-ACCESS",)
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
            ),
            Control("3.7", "VPC flow logging enabled in all VPCs", ("vpc",), ("VPC-NO-FLOW-LOGS",)),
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
                "5.7", "EC2 metadata service allows only IMDSv2", ("ec2",), ("EC2-IMDSV1-ENABLED",)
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
            ),
            Control(
                "8.4",
                "Multi-factor authentication is used",
                ("iam",),
                ("IAM-USER-NO-MFA", "IAM-ROOT-NO-MFA"),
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
            ),
        ],
    ),
}


def assess(results: dict[str, Any], framework: str) -> dict[str, Any]:
    """Assess one scan result against a framework."""
    if framework not in FRAMEWORKS:
        raise ConfigurationError(
            f"Unknown framework: {framework}. Available: {', '.join(FRAMEWORKS)}"
        )
    title, controls = FRAMEWORKS[framework]
    scan_type = results.get("scan_type")
    covered = (
        set(results.get("metadata", {}).get("services", []))
        if scan_type == "aws_cloud"
        else {scan_type}
    )
    incomplete = {e["component"] for e in results.get("errors", [])}
    if scan_type == "secret" and incomplete:
        incomplete.add("secret")

    rows = []
    for control in controls:
        # Rule "*" belongs to the secret scan only, and informational hits do not count.
        hits = sum(
            1
            for f in results.get("findings", [])
            if set(control.areas) & covered
            and f["severity"] != "info"
            and any(_matches(f["rule_id"], rule) for rule in control.rules)
        )
        if hits:
            status = "FAIL"
        elif set(control.areas) <= covered and not set(control.areas) & incomplete:
            status = "PASS"
        else:
            status = "NOT ASSESSED"
        rows.append(
            {
                "control_id": control.control_id,
                "title": control.title,
                "status": status,
                "findings": hits,
            }
        )
    return {
        "framework": title,
        "passed": sum(r["status"] == "PASS" for r in rows),
        "failed": sum(r["status"] == "FAIL" for r in rows),
        "not_assessed": sum(r["status"] == "NOT ASSESSED" for r in rows),
        "controls": rows,
    }


def _matches(rule_id: str, pattern: str) -> bool:
    return rule_id.startswith(pattern[:-1]) if pattern.endswith("*") else rule_id == pattern
