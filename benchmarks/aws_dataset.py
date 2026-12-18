"""Labelled AWS accounts in moto, and labelled compliance results."""

import asyncio
import json
import os
from collections.abc import Callable, Iterator
from typing import Any
from unittest.mock import patch

import boto3
from moto import mock_aws

from benchmarks.dataset import Case
from src.core.compliance_mapper import assess
from src.scanners.aws_cloud.scanner import AWSCloudScanner

AREAS = {"s3", "ec2", "compliance"}
REGION = "us-east-1"
ANYONE = "0.0.0.0/0"

# Rules that a case is about. moto differs from AWS in the defaults of the others.
LABELLED = {
    "s3": {
        "S3-NO-PUBLIC-ACCESS-BLOCK",
        "S3-PUBLIC-ACCESS-BLOCK",
        "S3-PUBLIC-ACL",
        "S3-NO-TLS-POLICY",
        "S3-NO-VERSIONING",
    },
    "ec2": {
        "EC2-SG-OPEN-SENSITIVE-PORT",
        "EC2-SG-OPEN-SENSITIVE-PORT-IPV6",
        "EC2-SG-OPEN-DATA-PORT",
        "EC2-SG-OPEN-TO-WORLD",
        "EC2-EBS-NOT-ENCRYPTED",
        "EC2-IMDSV1-ENABLED",
    },
}


def _bucket(
    block: bool = True, tls: Any = True, versioning: bool = True, acl: str = ""
) -> Callable[[], None]:
    def build() -> None:
        s3 = boto3.client("s3", REGION)
        s3.create_bucket(Bucket="bucket-1")
        if block:
            names = (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
            s3.put_public_access_block(
                Bucket="bucket-1", PublicAccessBlockConfiguration=dict.fromkeys(names, True)
            )
        else:
            s3.delete_public_access_block(Bucket="bucket-1")
        if acl:
            s3.put_bucket_acl(Bucket="bucket-1", ACL=acl)
        if versioning:
            s3.put_bucket_versioning(
                Bucket="bucket-1", VersioningConfiguration={"Status": "Enabled"}
            )
        if tls:
            statement = {
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": ["arn:aws:s3:::bucket-1", "arn:aws:s3:::bucket-1/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                **(tls if isinstance(tls, dict) else {}),
            }
            document = {"Version": "2012-10-17", "Statement": [statement]}
            s3.put_bucket_policy(Bucket="bucket-1", Policy=json.dumps(document))

    return build


def _group(protocol: str, low: int, high: int, cidr: str) -> Callable[[], None]:
    def build() -> None:
        ec2 = boto3.client("ec2", REGION)
        group = ec2.create_security_group(GroupName="g", Description="g")["GroupId"]
        rule: dict[str, Any] = {"IpProtocol": protocol, "FromPort": low, "ToPort": high}
        rule |= (
            {"Ipv6Ranges": [{"CidrIpv6": cidr}]}
            if ":" in cidr
            else {"IpRanges": [{"CidrIp": cidr}]}
        )
        ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[rule])

    return build


def _volume(encrypted: bool) -> Callable[[], None]:
    return lambda: boto3.client("ec2", REGION).create_volume(
        AvailabilityZone=f"{REGION}a", Size=1, Encrypted=encrypted
    )


def _instance(tokens: str) -> Callable[[], None]:
    def build() -> None:
        ec2 = boto3.client("ec2", REGION)
        image = ec2.register_image(Name="image")["ImageId"]
        ec2.run_instances(
            ImageId=image, MinCount=1, MaxCount=1, MetadataOptions={"HttpTokens": tokens}
        )

    return build


ALL = ["s3", "iam", "cloudtrail", "ec2", "rds", "lambda", "vpc", "kms", "guardduty"]


def _result(findings: tuple[str, ...] = (), errors: tuple[str, ...] = (), **metadata: Any) -> Any:
    return {
        "scan_type": "aws_cloud",
        "findings": [{"rule_id": r, "severity": "high", "finding_id": r} for r in findings],
        "errors": [{"component": c} for c in errors],
        "metadata": {"services": ALL, "all_regions": True, "resources": {}, **metadata},
    }


def cases() -> Iterator[Case]:
    """All AWS cases."""
    tls, block = "S3-NO-TLS-POLICY", "S3-NO-PUBLIC-ACCESS-BLOCK"
    sensitive, data, world = (
        "EC2-SG-OPEN-SENSITIVE-PORT",
        "EC2-SG-OPEN-DATA-PORT",
        "EC2-SG-OPEN-TO-WORLD",
    )
    for name, build, expected in (
        ("Good bucket", _bucket(), set()),
        ("No access block", _bucket(block=False), {block}),
        ("Public ACL", _bucket(block=False, acl="public-read"), {block, "S3-PUBLIC-ACL"}),
        ("ACL neutralised by the block", _bucket(acl="public-read"), set()),
        ("No TLS policy", _bucket(tls=False), {tls}),
        ("TLS only for uploads", _bucket(tls={"Action": "s3:PutObject"}), {tls}),
        ("TLS only for a prefix", _bucket(tls={"Resource": "arn:aws:s3:::bucket-1/x/*"}), {tls}),
        ("No versioning", _bucket(versioning=False), {"S3-NO-VERSIONING"}),
    ):
        yield Case("s3", name, build, expected)
    for name, build, expected in (
        ("SSH", _group("tcp", 22, 22, ANYONE), {sensitive}),
        ("SSH inside a range", _group("tcp", 20, 30, ANYONE), {sensitive}),
        ("SSH on IPv6", _group("tcp", 22, 22, "::/0"), {sensitive + "-IPV6"}),
        ("SSH for one address", _group("tcp", 22, 22, "198.51.100.7/32"), set()),
        ("Half of the internet", _group("tcp", 3389, 3389, "0.0.0.0/1"), {sensitive}),
        ("HTTPS", _group("tcp", 443, 443, ANYONE), set()),
        ("Redis", _group("tcp", 6379, 6379, ANYONE), {data}),
        ("MySQL internal", _group("tcp", 3306, 3306, "172.16.0.0/12"), set()),
        ("Unknown port", _group("tcp", 9999, 9999, ANYONE), {world}),
        ("UDP 22 is not SSH", _group("udp", 22, 22, ANYONE), {world}),
        ("Ping", _group("icmp", -1, -1, ANYONE), set()),
        ("Quarter of the internet", _group("tcp", 22, 22, "0.0.0.0/2"), {sensitive}),
        ("Unencrypted volume", _volume(False), {"EC2-EBS-NOT-ENCRYPTED"}),
        ("Encrypted volume", _volume(True), set()),
        ("IMDSv1", _instance("optional"), {"EC2-IMDSV1-ENABLED", "EC2-EBS-NOT-ENCRYPTED"}),
        ("IMDSv2", _instance("required"), {"EC2-EBS-NOT-ENCRYPTED"}),
    ):
        yield Case("ec2", name, build, expected)

    # The label is the set of CIS controls that may be shown as PASS
    some = {"rds:instance": 1, "s3:bucket": 1}
    rds, bucket = {"2.2.1", "2.2.2", "2.2.3"}, {"2.1.1", "2.1.4"}
    for name, result, expected in (
        ("Clean databases and buckets", _result(resources=some), rds | bucket),
        ("No resources", _result(), set()),
        ("One region", _result(resources=some, all_regions=False), bucket),
        ("RDS was denied", _result(resources=some, errors=("rds",)), bucket),
        ("S3 was not scanned", _result(resources=some, services=["rds"]), rds),
        (
            "Public database",
            _result(("RDS-PUBLIC-ACCESS",), resources=some),
            (rds | bucket) - {"2.2.3"},
        ),
        ("Other scan type", {**_result(resources=some), "scan_type": "iam_analysis"}, set()),
    ):
        yield Case("compliance", name, result, expected)


def run(case: Case) -> set[str]:
    """Build the account, scan it and return the labelled rules."""
    if case.area == "compliance":
        relevant = {"2.1.1", "2.1.4", "2.2.1", "2.2.2", "2.2.3"}
        controls = assess(case.data, "cis-aws")["controls"]
        return {c["control_id"] for c in controls if c["status"] == "PASS"} & relevant
    fake = dict.fromkeys(("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"), "testing")
    with patch.dict(os.environ, {**fake, "AWS_DEFAULT_REGION": REGION}), mock_aws():
        case.data()
        scanner = AWSCloudScanner(regions=[REGION], services=[case.area], show_progress=False)
        result = asyncio.run(scanner.scan())
        if result["errors"]:
            raise RuntimeError(f"{case.name}: {result['errors']}")
        return {f["rule_id"] for f in result["findings"]} & LABELLED[case.area]
