"""
AWS misconfiguration scanner.

Each check runs in a worker thread, because boto3 blocks. A check that fails, for
example because a permission is missing, is recorded as an error. The result is then
"partial": a check that could not run is never shown as clean.
"""

import asyncio
import ipaddress
import json
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from botocore.exceptions import BotoCoreError, ClientError

from src.config import get_settings
from src.core.exceptions import CloudScanError, ConfigurationError, FuFuFaFaError
from src.core.logger import ScanLogger
from src.scanners.aws_cloud.knowledge import RULES
from src.scanners.base import BaseScanner, Finding, Severity
from src.scanners.iam_analyzer.conditions import as_list
from src.scanners.iam_analyzer.public import function_access, is_public_principal
from src.scanners.secrets.detector import SecretDetector
from src.utils.aws_boto_helper import AWSClient, error_code, error_kind, partition_of
from src.utils.progress import ScanProgress

Check = Callable[[str], None]

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
SENSITIVE_PORTS = {
    **ADMIN_PORTS,
    23: "Telnet",
    445: "SMB",
    1433: "SQL Server",
    1521: "Oracle",
    2375: "Docker API",
    3306: "MySQL",
    5432: "PostgreSQL",
    5601: "Kibana",
    5984: "CouchDB",
    6379: "Redis",
    6443: "Kubernetes API",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

# The others in SENSITIVE_PORTS speak TCP only.
UDP_PORTS = {3389, 11211}

# https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.md (checked 2026-12-18)
DEPRECATED_RUNTIMES = {
    "dotnet5.0",
    "dotnet6",
    "dotnet7",
    "dotnet8",
    "dotnet9",
    "dotnetcore1.0",
    "dotnetcore2.0",
    "dotnetcore2.1",
    "dotnetcore3.1",
    "go1.x",
    "java8",
    "nodejs",
    "nodejs4.3",
    "nodejs4.3-edge",
    "nodejs6.10",
    "nodejs8.10",
    "nodejs10.x",
    "nodejs12.x",
    "nodejs14.x",
    "nodejs16.x",
    "nodejs18.x",
    "nodejs20.x",
    "provided",
    "provided.al2",
    "python2.7",
    "python3.6",
    "python3.7",
    "python3.8",
    "python3.9",
    "python3.10",
    "ruby2.5",
    "ruby2.7",
    "ruby3.2",
}

PUBLIC_GROUPS = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)


def is_internet(network: str) -> bool:
    """
    True for the whole internet and for large parts of it, such as 0.0.0.0/1.

    No organization owns more than a /8 of IPv4, or so much of 2000::/3 of IPv6.
    """
    try:
        parsed = ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False
    return parsed.prefixlen < (8 if parsed.version == 4 else 7)


def active_blocks(*settings: Optional[dict[str, bool]]) -> dict[str, bool]:
    """Public access block flags in force. The stricter of account and bucket applies."""
    flags = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    return {f: any((s or {}).get(f) for s in settings) for f in flags}


def public_access_block(client: Any, **target: str) -> dict[str, bool]:
    """Settings of a bucket (s3) or of the account (s3control). Empty when there are none."""
    try:
        return dict(client.get_public_access_block(**target)["PublicAccessBlockConfiguration"])
    except ClientError as e:
        if error_code(e) != "NoSuchPublicAccessBlockConfiguration":
            raise
        return {}


def public_grants(s3: Any, name: str) -> list[str]:
    """Permissions that the ACL of a bucket gives to everyone."""
    grants = s3.get_bucket_acl(Bucket=name).get("Grants", [])
    return sorted(
        {g["Permission"] for g in grants if g.get("Grantee", {}).get("URI") in PUBLIC_GROUPS}
    )


def resolve_prefix_lists(
    aws: AWSClient,
    ec2: Any,
    groups: Iterable[dict[str, Any]],
    failed: Callable[[Exception], None],
) -> Iterator[dict[str, Any]]:
    """
    Add the networks of prefix lists to the rules that use them.

    Yields one group at a time, so that the groups before a failed page are not lost.
    ``failed`` is called for a list that cannot be read. Its rule stays as it is.
    """
    known: dict[str, list[str]] = {}

    def networks(key: str) -> list[str]:
        if key not in known:
            known[key] = []
            try:
                entries = aws.paginate(
                    ec2, "get_managed_prefix_list_entries", "Entries", PrefixListId=key
                )
                known[key].extend(e["Cidr"] for e in entries)
            except (ClientError, BotoCoreError) as e:
                failed(e)
        return known[key]

    for group in groups:
        rules = []
        for rule in group.get("IpPermissions", []):
            added = [
                n for item in rule.get("PrefixListIds", []) for n in networks(item["PrefixListId"])
            ]
            v4 = [{"CidrIp": n} for n in added if ":" not in n]
            v6 = [{"CidrIpv6": n} for n in added if ":" in n]
            rules.append(
                {
                    **rule,
                    "IpRanges": [*rule.get("IpRanges", []), *v4],
                    "Ipv6Ranges": [*rule.get("Ipv6Ranges", []), *v6],
                }
            )
        yield {**group, "IpPermissions": rules}


def _denies_http(statement: dict[str, Any], bucket_arn: str) -> bool:
    """Does the statement deny plain HTTP for everyone, every action and every object?"""
    condition = statement.get("Condition") or {}
    values = [
        str(v).lower()
        for operator in ("Bool", "BoolIfExists")
        for key, value in (condition.get(operator) or {}).items()
        if key.lower() == "aws:securetransport"
        for v in as_list(value)
    ]
    # Every further condition would be an exception to the rule.
    only_this = sum(len(block) for block in condition.values()) == 1
    return (
        statement.get("Effect") == "Deny"
        and values == ["false"]
        and only_this
        and is_public_principal(statement.get("Principal"))
        and bool({"*", "s3:*"} & {str(a).lower() for a in as_list(statement.get("Action"))})
        and bool(
            {"*", f"{bucket_arn}/*", f"{bucket_arn}*"} & set(as_list(statement.get("Resource")))
        )
    )


def _records_management_events(answer: dict[str, Any]) -> bool:
    """Does a trail record reads and writes of the management API?"""
    kinds: set[str] = set()
    for selector in answer.get("EventSelectors") or []:
        if selector.get("IncludeManagementEvents"):
            kinds.add(selector.get("ReadWriteType", "All"))
    for selector in answer.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in selector.get("FieldSelectors", [])}
        if "Management" in fields.get("eventCategory", {}).get("Equals", []):
            only = fields.get("readOnly", {}).get("Equals")
            kinds.add({"true": "ReadOnly", "false": "WriteOnly"}[only[0]] if only else "All")
    return "All" in kinds or {"ReadOnly", "WriteOnly"} <= kinds


class AWSCloudScanner(BaseScanner):
    """Scans AWS resources for security misconfigurations."""

    scanner_type = "aws_cloud"

    GLOBAL_SERVICES = ["s3", "iam", "cloudtrail"]
    REGIONAL_SERVICES = ["ec2", "rds", "lambda", "vpc", "kms", "guardduty"]
    AVAILABLE_SERVICES = [*GLOBAL_SERVICES, *REGIONAL_SERVICES]

    def __init__(
        self,
        profile: Optional[str] = None,
        regions: Optional[list[str]] = None,
        services: Optional[list[str]] = None,
        max_workers: Optional[int] = None,
        show_progress: bool = True,
        aws: Optional[AWSClient] = None,
    ):
        """
        Initialize the AWS Cloud scanner.

        Args:
            profile: AWS profile name
            regions: Regions to scan (None = all enabled regions)
            services: Services to scan (None = all)
            max_workers: Parallel checks (default: FUFUFAFA_MAX_CONCURRENT_SCANS)
            show_progress: Show a progress bar
            aws: Client to use instead of a new one
        """
        super().__init__()
        unknown = sorted(set(services or []) - set(self.AVAILABLE_SERVICES))
        if unknown:
            raise ConfigurationError(
                f"Unknown service: {', '.join(unknown)}. "
                f"Available: {', '.join(self.AVAILABLE_SERVICES)}"
            )
        self.profile = profile
        self.regions = regions
        self.services = list(dict.fromkeys(services or self.AVAILABLE_SERVICES))
        self.max_workers = max_workers or get_settings().max_concurrent_scans
        self.show_progress = show_progress
        self._aws = aws
        self._account_id = ""
        self._partition = "aws"
        self._resources: dict[str, int] = {}
        self._log = ScanLogger("cloud", "")

    @property
    def aws(self) -> AWSClient:
        """AWS client, created on first use."""
        if self._aws is None:
            self._aws = AWSClient(profile=self.profile)
        return self._aws

    async def scan(self, target: str = "") -> dict[str, Any]:
        """Scan the account behind the configured credentials. ``target`` is not used."""
        started_at = datetime.now(timezone.utc)
        self.clear_findings()
        self._resources = {}
        self._log = ScanLogger("cloud", f"AWS account (profile: {self.profile or 'default'})")
        self._log.start()
        try:
            self._account_id = await asyncio.to_thread(self.aws.get_account_id)
            regional = [s for s in self.services if s in self.REGIONAL_SERVICES]
            regions = self.regions or (
                await asyncio.to_thread(self.aws.get_enabled_regions) if regional else []
            )
            self._partition = partition_of((regions or [self.aws.region])[0])
            await self._run_all(regions)
        except FuFuFaFaError:
            raise
        except Exception as e:
            raise CloudScanError(f"AWS Cloud scan failed: {type(e).__name__}: {e}") from e

        result = self.create_result(
            target=f"AWS account {self._account_id}",
            started_at=started_at,
            metadata={
                "account_id": self._account_id,
                "regions": regions,
                "services": self.services,
                # A control for all regions cannot pass on a part of them.
                "all_regions": self.regions is None,
                # Console users are counted among the users already
                "resources_scanned": sum(
                    n for kind, n in self._resources.items() if kind != "iam:console_user"
                ),
                "resources": dict(sorted(self._resources.items())),
            },
        )
        self._log.end(result.total_findings, len(result.errors))
        return result.to_dict()

    async def _run_all(self, regions: list[str]) -> None:
        checks: dict[str, list[Check]] = {
            "s3": [self._check_s3],
            "iam": [self._check_account, self._check_password_policy, self._check_users],
            "cloudtrail": [self._check_cloudtrail],
            "ec2": [
                self._check_security_groups,
                self._check_ebs,
                self._check_instances,
                self._check_public_images,
            ],
            "rds": [self._check_rds],
            "lambda": [self._check_lambda],
            "vpc": [self._check_vpc],
            "kms": [self._check_kms],
            "guardduty": [self._check_guardduty],
        }
        home = (regions or [self.aws.region])[0]
        jobs = [
            (service, region, check)
            for service in self.services
            for check in checks[service]
            for region in ([home] if service in self.GLOBAL_SERVICES else regions)
        ]
        semaphore = asyncio.Semaphore(self.max_workers)

        with ScanProgress(self.show_progress) as progress:
            progress.add_task("checks", len(jobs), "Running AWS checks")

            async def run(service: str, region: str, check: Check) -> None:
                async with semaphore:
                    await asyncio.to_thread(self._guard, service, region, check, region)
                progress.update("checks")

            await asyncio.gather(*(run(*job) for job in jobs))

    def _guard(
        self, component: str, region: Optional[str], check: Callable[..., None], *args: Any
    ) -> None:
        """Run one check. A failure is recorded and never stops the other checks."""
        name = getattr(check, "__name__", "check").lstrip("_")
        try:
            check(*args)
        except (ClientError, BotoCoreError, FuFuFaFaError) as e:
            self.add_error(component, f"{name}: {error_code(e)}", error_kind(e), region)
        except Exception as e:  # unexpected response shape: a bug here must be visible too
            self.add_error(component, f"{name}: unexpected {type(e).__name__}: {e}", region=region)

    def _report(
        self,
        rule_id: str,
        severity: Severity,
        title: str,
        description: str,
        resource: str,
        resource_type: str,
        suggestion: str,
        arn: Optional[str] = None,
        confidence: float = 1.0,
        observed: Optional[dict[str, Any]] = None,
        **metadata: Any,
    ) -> None:
        source, impact = RULES[rule_id]
        self.add_finding(
            Finding(
                rule_id=rule_id,
                severity=severity,
                title=title,
                description=description,
                resource_id=resource,
                resource_type=resource_type,
                resource_arn=arn,
                suggestion=suggestion,
                metadata=metadata,
                confidence=confidence,
                account_id=self._account_id,
                impact=impact,
                evidence=[
                    {
                        "source": source,
                        "resource": arn or resource,
                        "observed": observed or {},
                        "collected_at": datetime.now(timezone.utc).isoformat(),
                    }
                ],
            )
        )
        if severity in (Severity.CRITICAL, Severity.HIGH):
            self._log.finding(severity.value, title, resource)

    def _count(self, kind: str) -> None:
        with self._mutex:
            self._resources[kind] = self._resources.get(kind, 0) + 1

    # -- S3 ----------------------------------------------------------------------

    def _check_s3(self, region: str) -> None:
        s3 = self.aws.get_client("s3")
        account: Optional[dict[str, bool]] = {}
        try:
            account = public_access_block(
                self.aws.get_client("s3control"), AccountId=self._account_id
            )
        except ClientError as e:
            self.add_error("s3", f"account public access block: {error_code(e)}", error_kind(e))
            account = None
        for bucket in self._buckets(s3):
            self._count("s3:bucket")
            name = bucket["Name"]
            self._guard("s3", None, self._check_bucket_access, s3, name, account)
            self._guard("s3", None, self._check_bucket_settings, s3, name)

    def _buckets(self, s3: Any) -> list[dict[str, Any]]:
        if s3.can_paginate("list_buckets") is True:  # needed above 10,000 buckets
            return list(self.aws.paginate(s3, "list_buckets", "Buckets"))
        return list(s3.list_buckets().get("Buckets", []))

    def _check_bucket_access(self, s3: Any, name: str, account: Optional[dict[str, bool]]) -> None:
        """``account`` holds the settings of the account, or None if they are unknown."""
        arn = f"arn:{self._partition}:s3:::{name}"
        kind = "AWS::S3::Bucket"
        own = public_access_block(s3, Bucket=name)
        active = active_blocks(account, own)
        missing = [f for f, on in active.items() if not on]
        if missing:
            self._report(
                "S3-PUBLIC-ACCESS-BLOCK" if own else "S3-NO-PUBLIC-ACCESS-BLOCK",
                Severity.HIGH,
                "S3 Public Access Block Not Fully Enabled",
                f"Bucket {name} is not protected by: {', '.join(missing)}"
                + ("" if account is not None else ". The setting of the account is unknown"),
                name,
                kind,
                "Enable all four public access block settings on the bucket or the account",
                arn,
                confidence=1.0 if account is not None else 0.5,
                observed={"bucket": own or None, "account": account},
            )

        statements = self._bucket_policy(s3, name)
        if not active["RestrictPublicBuckets"] and statements:
            if s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"].get("IsPublic"):
                self._report(
                    "S3-PUBLIC-POLICY",
                    Severity.CRITICAL,
                    "S3 Bucket Policy Is Public",
                    f"The policy of bucket {name} gives access to everyone",
                    name,
                    kind,
                    "Remove the public statement or limit it with conditions",
                    arn,
                )
        if not active["IgnorePublicAcls"]:
            public = public_grants(s3, name)
            if public:
                self._report(
                    "S3-PUBLIC-ACL",
                    Severity.CRITICAL,
                    "S3 Bucket ACL Is Public",
                    f"The ACL of bucket {name} grants {', '.join(public)} to everyone",
                    name,
                    kind,
                    "Set the bucket to 'Bucket owner enforced' to disable ACLs",
                    arn,
                )
        if not any(_denies_http(s, arn) for s in statements):
            self._report(
                "S3-NO-TLS-POLICY",
                Severity.LOW,
                "S3 Bucket Accepts Unencrypted Requests",
                f"Bucket {name} has no policy that denies plain HTTP",
                name,
                kind,
                "Add a Deny statement for requests where aws:SecureTransport is false",
                arn,
            )

    @staticmethod
    def _bucket_policy(s3: Any, name: str) -> list[dict[str, Any]]:
        try:
            policy = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
        except ClientError as e:
            if error_code(e) == "NoSuchBucketPolicy":
                return []
            raise
        return as_list(policy.get("Statement"))

    def _check_bucket_settings(self, s3: Any, name: str) -> None:
        arn = f"arn:{self._partition}:s3:::{name}"
        kind = "AWS::S3::Bucket"
        try:
            s3.get_bucket_encryption(Bucket=name)
        except ClientError as e:
            if error_code(e) != "ServerSideEncryptionConfigurationNotFoundError":
                raise
            self._report(
                "S3-NO-ENCRYPTION",
                Severity.MEDIUM,
                "S3 Bucket Without Default Encryption",
                f"Bucket {name} has no default encryption",
                name,
                kind,
                "Enable default encryption using SSE-S3 or SSE-KMS",
                arn,
            )
        if s3.get_bucket_versioning(Bucket=name).get("Status") != "Enabled":
            self._report(
                "S3-NO-VERSIONING",
                Severity.LOW,
                "S3 Bucket Versioning Not Enabled",
                f"Bucket {name} does not keep old object versions",
                name,
                kind,
                "Enable versioning to recover from deletion and ransomware",
                arn,
            )
        if not s3.get_bucket_logging(Bucket=name).get("LoggingEnabled"):
            self._report(
                "S3-NO-LOGGING",
                Severity.LOW,
                "S3 Bucket Access Logging Not Enabled",
                f"Bucket {name} has no server access logging",
                name,
                kind,
                "Enable access logging or CloudTrail data events",
                arn,
            )

    # -- EC2 ---------------------------------------------------------------------

    def _check_security_groups(self, region: str) -> None:
        ec2 = self.aws.get_client("ec2", region)
        groups = self.aws.paginate(ec2, "describe_security_groups", "SecurityGroups")

        def failed(e: Exception) -> None:
            self.add_error("ec2", f"prefix list: {error_code(e)}", error_kind(e), region)

        for group in resolve_prefix_lists(self.aws, ec2, groups, failed):
            self._count("ec2:security_group")
            group_id, name = group["GroupId"], group.get("GroupName", "")
            if name == "default" and (
                group.get("IpPermissions") or group.get("IpPermissionsEgress")
            ):
                self._report(
                    "EC2-DEFAULT-SG-RULES",
                    Severity.LOW,
                    "Default Security Group Allows Traffic",
                    f"Default security group {group_id} in {region} has rules",
                    group_id,
                    "AWS::EC2::SecurityGroup",
                    "Remove all rules from default security groups",
                    region=region,
                )
            for rule in group.get("IpPermissions", []):
                ranges = {r.get("CidrIp") for r in rule.get("IpRanges", [])}
                ranges |= {r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])}
                for source in sorted(r for r in ranges if r and is_internet(r)):
                    self._report_open_rule(group_id, name, rule, source, region)

    def _report_open_rule(
        self, group_id: str, name: str, rule: dict[str, Any], source: str, region: str
    ) -> None:
        protocol = str(rule.get("IpProtocol", "-1"))
        if protocol in ("icmp", "icmpv6", "1", "58"):
            return
        everything = protocol == "-1"
        udp = protocol in ("udp", "17")
        has_ports = everything or udp or protocol in ("tcp", "6")
        low = 0 if everything else int(rule.get("FromPort", 0))
        high = 65535 if everything else int(rule.get("ToPort", 65535))
        shown = (
            "all traffic"
            if everything
            else (
                f"IP protocol {protocol}"
                if not has_ports
                else f"{protocol} {low}-{high}" if low != high else f"{protocol} {low}"
            )
        )
        exposed = [
            label
            for port, label in SENSITIVE_PORTS.items()
            if has_ports and low <= port <= high and (not udp or port in UDP_PORTS)
        ]
        admin = any(low <= port <= high for port in ADMIN_PORTS) and protocol in ("-1", "tcp", "6")
        if admin:
            rule_id, severity = "EC2-SG-OPEN-SENSITIVE-PORT", Severity.CRITICAL
        elif exposed:
            rule_id, severity = "EC2-SG-OPEN-DATA-PORT", Severity.HIGH
        elif low == high and low in (80, 443):
            rule_id, severity = "EC2-SG-OPEN-WEB", Severity.INFO
        else:
            rule_id, severity = "EC2-SG-OPEN-TO-WORLD", Severity.MEDIUM
        if ":" in source and admin:
            rule_id += "-IPV6"
        detail = f" This includes {', '.join(exposed[:6])}." if exposed else ""
        self._report(
            rule_id,
            severity,
            "Security Group Open to the Internet",
            f"Security group {name} ({group_id}) in {region} allows {shown} from {source}.{detail}",
            group_id,
            "AWS::EC2::SecurityGroup",
            "Limit the source to known addresses, or use Session Manager for administration",
            region=region,
            port=shown,
            source=source,
            discriminator=f"{shown}|{source}",
            observed={
                "protocol": protocol,
                "from_port": rule.get("FromPort"),
                "to_port": rule.get("ToPort"),
                "source": source,
            },
        )

    def _check_ebs(self, region: str) -> None:
        ec2 = self.aws.get_client("ec2", region)
        if not ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
            self._report(
                "EC2-EBS-DEFAULT-ENCRYPTION",
                Severity.LOW,
                "EBS Default Encryption Is Off",
                f"New EBS volumes in {region} are not encrypted by default",
                region,
                "AWS::EC2::Region",
                "Turn on EBS encryption by default in this region",
                region=region,
            )
        for volume in self.aws.paginate(ec2, "describe_volumes", "Volumes"):
            self._count("ec2:volume")
            if not volume.get("Encrypted"):
                self._report(
                    "EC2-EBS-NOT-ENCRYPTED",
                    Severity.MEDIUM,
                    "EBS Volume Not Encrypted",
                    f"EBS volume {volume['VolumeId']} in {region} is not encrypted",
                    volume["VolumeId"],
                    "AWS::EC2::Volume",
                    "Copy the snapshot with encryption and replace the volume",
                    region=region,
                )

    def _check_instances(self, region: str) -> None:
        ec2 = self.aws.get_client("ec2", region)
        for reservation in self.aws.paginate(ec2, "describe_instances", "Reservations"):
            for instance in reservation.get("Instances", []):
                if instance.get("State", {}).get("Name") == "terminated":
                    continue
                self._count("ec2:instance")
                options = instance.get("MetadataOptions", {})
                if options.get("HttpEndpoint") == "disabled":
                    continue
                if options.get("HttpTokens") != "required":
                    self._report(
                        "EC2-IMDSV1-ENABLED",
                        Severity.MEDIUM,
                        "EC2 Instance Allows IMDSv1",
                        f"Instance {instance['InstanceId']} in {region} accepts metadata requests "
                        "without a token, which helps attackers turn SSRF into credentials",
                        instance["InstanceId"],
                        "AWS::EC2::Instance",
                        "Set HttpTokens to required (IMDSv2)",
                        region=region,
                    )

    def _check_public_images(self, region: str) -> None:
        ec2 = self.aws.get_client("ec2", region)
        for image in ec2.describe_images(Owners=["self"])["Images"]:
            self._count("ec2:image")
            if image.get("Public"):
                self._report(
                    "EC2-PUBLIC-AMI",
                    Severity.HIGH,
                    "AMI Is Public",
                    f"AMI {image['ImageId']} in {region} can be started by any AWS account",
                    image["ImageId"],
                    "AWS::EC2::Image",
                    "Make the AMI private",
                    region=region,
                )
        public = self.aws.paginate(
            ec2,
            "describe_snapshots",
            "Snapshots",
            OwnerIds=[self._account_id],
            RestorableByUserIds=["all"],
        )
        for snapshot in public:
            self._report(
                "EC2-PUBLIC-SNAPSHOT",
                Severity.CRITICAL,
                "EBS Snapshot Is Public",
                f"Snapshot {snapshot['SnapshotId']} in {region} can be copied by any AWS account",
                snapshot["SnapshotId"],
                "AWS::EC2::Snapshot",
                "Make the snapshot private",
                region=region,
            )

    # -- IAM ---------------------------------------------------------------------

    def _check_account(self, region: str) -> None:
        summary = self.aws.get_client("iam").get_account_summary()["SummaryMap"]
        root = f"arn:{self._partition}:iam::{self._account_id}:root"
        if summary.get("AccountAccessKeysPresent"):
            self._report(
                "IAM-ROOT-ACCESS-KEY",
                Severity.CRITICAL,
                "Root User Has Access Keys",
                "The root user has active access keys",
                "root",
                "AWS::IAM::User",
                "Delete the root access keys and use IAM roles",
                root,
            )
        if not summary.get("AccountMFAEnabled"):
            self._report(
                "IAM-ROOT-NO-MFA",
                Severity.CRITICAL,
                "Root User Without MFA",
                "Multi-factor authentication is not enabled for the root user",
                "root",
                "AWS::IAM::User",
                "Enable MFA for the root user, preferably a hardware key",
                root,
            )

    def _check_password_policy(self, region: str) -> None:
        iam = self.aws.get_client("iam")
        kind = "AWS::IAM::AccountPasswordPolicy"
        try:
            policy = iam.get_account_password_policy()["PasswordPolicy"]
        except ClientError as e:
            if error_code(e) != "NoSuchEntity":
                raise
            self._report(
                "IAM-NO-PASSWORD-POLICY",
                Severity.MEDIUM,
                "No IAM Password Policy Configured",
                "The account uses the AWS default password policy (8 characters)",
                "AccountPasswordPolicy",
                kind,
                "Require at least 14 characters and prevent the reuse of 24 passwords",
            )
            return
        if policy.get("MinimumPasswordLength", 0) < 14:
            self._report(
                "IAM-WEAK-PASSWORD-POLICY",
                Severity.MEDIUM,
                "IAM Password Policy Too Short",
                f"Passwords may have only {policy.get('MinimumPasswordLength')} characters",
                "AccountPasswordPolicy",
                kind,
                "Require at least 14 characters",
            )
        if policy.get("PasswordReusePrevention", 0) < 24:
            self._report(
                "IAM-PASSWORD-REUSE",
                Severity.LOW,
                "IAM Password Reuse Not Prevented",
                "Users can go back to one of their last 24 passwords",
                "AccountPasswordPolicy",
                kind,
                "Set password reuse prevention to 24",
            )

    def _check_users(self, region: str) -> None:
        iam = self.aws.get_client("iam")
        for user in self.aws.paginate(iam, "list_users", "Users"):
            self._count("iam:user")
            self._guard("iam", None, self._check_user, iam, user)

    def _check_user(self, iam: Any, user: dict[str, Any]) -> None:
        name, arn, kind = user["UserName"], user["Arn"], "AWS::IAM::User"
        now = datetime.now(timezone.utc)
        try:
            login = iam.get_login_profile(UserName=name)["LoginProfile"]
        except ClientError as e:
            if error_code(e) != "NoSuchEntity":
                raise
            login = None
        if login:
            self._count("iam:console_user")
            if not iam.list_mfa_devices(UserName=name)["MFADevices"]:
                self._report(
                    "IAM-USER-NO-MFA",
                    Severity.HIGH,
                    "IAM User Without MFA",
                    f"User {name} can sign in to the console without MFA",
                    name,
                    kind,
                    "Enable MFA, or move the user to IAM Identity Center",
                    arn,
                )
            last = user.get("PasswordLastUsed") or login["CreateDate"]
            if now - last > timedelta(days=45):
                self._report(
                    "IAM-UNUSED-CREDENTIAL",
                    Severity.MEDIUM,
                    "Unused Console Password",
                    f"User {name} has not used the console password for {(now - last).days} days",
                    name,
                    kind,
                    "Remove credentials that are not used for 45 days",
                    arn,
                    discriminator="password",
                )
        if (
            iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]
            or iam.list_user_policies(UserName=name)["PolicyNames"]
        ):
            self._report(
                "IAM-USER-DIRECT-POLICY",
                Severity.LOW,
                "Policy Attached Directly to User",
                f"User {name} gets permissions directly, not through a group or role",
                name,
                kind,
                "Attach policies to groups or roles",
                arn,
            )
        for key in self.aws.paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=name):
            if key["Status"] != "Active":
                continue
            self._count("iam:access_key")
            key_id, age = key["AccessKeyId"], (now - key["CreateDate"]).days
            if age > 90:
                self._report(
                    "IAM-ACCESS-KEY-OLD",
                    Severity.MEDIUM,
                    "IAM Access Key Not Rotated",
                    f"Access key {key_id} of user {name} is {age} days old",
                    key_id,
                    "AWS::IAM::AccessKey",
                    "Rotate access keys every 90 days, or use roles",
                    age_days=age,
                )
            used = iam.get_access_key_last_used(AccessKeyId=key_id)["AccessKeyLastUsed"]
            idle = (now - used.get("LastUsedDate", key["CreateDate"])).days
            if idle > 45:
                self._report(
                    "IAM-UNUSED-CREDENTIAL",
                    Severity.MEDIUM,
                    "Unused Access Key",
                    f"Access key {key_id} of user {name} has not been used for {idle} days",
                    key_id,
                    "AWS::IAM::AccessKey",
                    "Remove credentials that are not used for 45 days",
                    idle_days=idle,
                )

    # -- RDS ---------------------------------------------------------------------

    def _check_rds(self, region: str) -> None:
        rds = self.aws.get_client("rds", region)
        kind = "AWS::RDS::DBInstance"
        for db in self.aws.paginate(rds, "describe_db_instances", "DBInstances"):
            self._count("rds:instance")
            name, arn = db["DBInstanceIdentifier"], db.get("DBInstanceArn")
            if db.get("PubliclyAccessible"):
                self._report(
                    "RDS-PUBLIC-ACCESS",
                    Severity.CRITICAL,
                    "RDS Instance Publicly Accessible",
                    f"RDS instance {name} in {region} has a public address",
                    name,
                    kind,
                    "Turn off public access and connect through the VPC",
                    arn,
                    region=region,
                )
            if not db.get("StorageEncrypted"):
                self._report(
                    "RDS-NO-ENCRYPTION",
                    Severity.HIGH,
                    "RDS Instance Not Encrypted",
                    f"The storage of RDS instance {name} in {region} is not encrypted",
                    name,
                    kind,
                    "Restore an encrypted copy of a snapshot and switch to it",
                    arn,
                    region=region,
                )
            # Read replicas keep no backups of their own.
            days = db.get("BackupRetentionPeriod", 0)
            if days < 7 and not db.get("ReadReplicaSourceDBInstanceIdentifier"):
                self._report(
                    "RDS-LOW-BACKUP-RETENTION",
                    Severity.MEDIUM,
                    "RDS Backup Retention Too Short",
                    f"RDS instance {name} in {region} keeps backups for {days} days",
                    name,
                    kind,
                    "Keep backups for at least 7 days",
                    arn,
                    region=region,
                    retention_days=days,
                )
            if not db.get("AutoMinorVersionUpgrade"):
                self._report(
                    "RDS-NO-MINOR-UPGRADE",
                    Severity.LOW,
                    "RDS Automatic Minor Upgrades Are Off",
                    f"RDS instance {name} in {region} does not install minor updates",
                    name,
                    kind,
                    "Enable automatic minor version upgrades",
                    arn,
                    region=region,
                )

    # -- Lambda ------------------------------------------------------------------

    def _check_lambda(self, region: str) -> None:
        from src.scanners.secrets.patterns import get_all_patterns
        from src.scanners.secrets.scanner import load_rules

        client = self.aws.get_client("lambda", region)
        detector = SecretDetector(
            get_all_patterns(), load_rules(get_settings().secret_rules_path), None
        )
        detector.inline_ignores = False  # whoever can set a variable must not hide it
        for function in self.aws.paginate(client, "list_functions", "Functions"):
            self._count("lambda:function")
            self._guard("lambda", region, self._check_function, client, function, region, detector)

    def _check_function(
        self, client: Any, function: dict[str, Any], region: str, detector: SecretDetector
    ) -> None:
        name, arn, kind = function["FunctionName"], function["FunctionArn"], "AWS::Lambda::Function"
        runtime = function.get("Runtime", "")
        if runtime in DEPRECATED_RUNTIMES:
            self._report(
                "LAMBDA-OUTDATED-RUNTIME",
                Severity.MEDIUM,
                "Lambda Runtime Is Deprecated",
                f"Function {name} in {region} uses {runtime}, which gets no security updates",
                name,
                kind,
                "Move to a supported runtime",
                arn,
                region=region,
                runtime=runtime,
            )
        environment = function.get("Environment", {})
        if environment.get("Error"):  # for example, no permission to use the KMS key
            code = environment["Error"].get("ErrorCode", "unknown")
            self.add_error(
                "lambda",
                f"environment variables could not be decrypted: {code}",
                "access_denied" if "AccessDenied" in code else "error",
                region,
            )
        variables = environment.get("Variables", {})
        secrets = [
            (variable, hit)
            for variable, value in variables.items()
            for hit in detector.detect(f'{variable}="{value}"', "lambda.env")
        ]
        for variable, hit in secrets:
            self._report(
                "LAMBDA-ENV-SECRET",
                hit.severity,
                "Secret in Lambda Environment Variable",
                f"Function {name} in {region}: {hit.title} in an environment variable",
                name,
                kind,
                "Store the value in Secrets Manager or Parameter Store, then rotate it",
                arn,
                region=region,
                matched_value=hit.metadata["matched_value"],
                variable=variable,
                secret_check=hit.metadata["secret_check"],
                confidence=hit.confidence or 0.5,
                discriminator=hit.metadata["discriminator"],
            )
        try:
            policy = json.loads(client.get_policy(FunctionName=name)["Policy"])
        except ClientError as e:
            if error_code(e) != "ResourceNotFoundException":
                raise
            policy = {}
        public, url = function_access(as_list(policy.get("Statement")))
        if public == "yes":
            self._report(
                "LAMBDA-PUBLIC",
                Severity.HIGH,
                "Lambda Function Is Public",
                f"Anyone can invoke function {name} in {region}"
                + (" through its function URL" if url else ""),
                name,
                kind,
                "Restrict the resource policy, or set the function URL to AWS_IAM",
                arn,
                region=region,
                discriminator="url" if url else "policy",
            )

    # -- VPC, CloudTrail, KMS, GuardDuty -----------------------------------------

    def _check_vpc(self, region: str) -> None:
        ec2 = self.aws.get_client("ec2", region)
        logged = {
            log["ResourceId"]
            for log in self.aws.paginate(ec2, "describe_flow_logs", "FlowLogs")
            if log.get("FlowLogStatus", "ACTIVE") == "ACTIVE"
        }
        for vpc in self.aws.paginate(ec2, "describe_vpcs", "Vpcs"):
            self._count("vpc:vpc")
            if vpc["VpcId"] not in logged:
                self._report(
                    "VPC-NO-FLOW-LOGS",
                    Severity.MEDIUM,
                    "VPC Flow Logs Not Enabled",
                    f"VPC {vpc['VpcId']} in {region} has no flow logs",
                    vpc["VpcId"],
                    "AWS::EC2::VPC",
                    "Enable VPC Flow Logs, at least for rejected traffic",
                    region=region,
                )

    def _check_cloudtrail(self, region: str) -> None:
        client = self.aws.get_client("cloudtrail", region)
        kind = "AWS::CloudTrail::Trail"
        trails = client.describe_trails(includeShadowTrails=True)["trailList"]
        covered: list[Optional[bool]] = []
        for trail in trails:
            self._count("cloudtrail:trail")
            self._guard("cloudtrail", region, self._check_trail, client, trail, covered)
        if not trails:
            self._report(
                "CLOUDTRAIL-NOT-ENABLED",
                Severity.CRITICAL,
                "CloudTrail Not Enabled",
                f"No CloudTrail trail was found (checked in {region})",
                "CloudTrail",
                kind,
                "Create a multi-region trail",
            )
        elif not any(covered) and None not in covered:
            self._report(
                "CLOUDTRAIL-NOT-MULTIREGION",
                Severity.MEDIUM,
                "No Active Multi-Region Trail",
                "No running trail records all management events in all regions",
                "CloudTrail",
                kind,
                "Enable one multi-region trail with read and write management events",
            )

    def _check_trail(
        self, client: Any, trail: dict[str, Any], covered: list[Optional[bool]]
    ) -> None:
        """
        Append to ``covered`` whether the trail records all management events everywhere.

        None stays there if the answer is not known, because a check failed.
        """
        covered.append(None)
        name, arn, kind = trail["Name"], trail.get("TrailARN"), "AWS::CloudTrail::Trail"
        logging = client.get_trail_status(Name=arn or name).get("IsLogging", False)
        if not logging:
            self._report(
                "CLOUDTRAIL-NOT-LOGGING",
                Severity.HIGH,
                "CloudTrail Trail Is Stopped",
                f"Trail {name} exists but does not record events",
                name,
                kind,
                "Start logging and find out who stopped it",
                arn,
            )
        if logging and trail.get("IsMultiRegionTrail"):
            # Selectors can only be read in the home region of the trail.
            home = self.aws.get_client("cloudtrail", trail.get("HomeRegion") or self.aws.region)
            selectors = home.get_event_selectors(TrailName=arn or name)
            covered[-1] = _records_management_events(selectors)
        else:
            covered[-1] = False
        if not trail.get("LogFileValidationEnabled"):
            self._report(
                "CLOUDTRAIL-NO-LOG-VALIDATION",
                Severity.MEDIUM,
                "CloudTrail Log File Validation Not Enabled",
                f"Trail {name} does not create digest files",
                name,
                kind,
                "Enable log file validation to detect changed logs",
                arn,
            )
        if not trail.get("KmsKeyId"):
            self._report(
                "CLOUDTRAIL-NO-KMS",
                Severity.LOW,
                "CloudTrail Logs Not Encrypted With KMS",
                f"Trail {name} does not use a KMS key",
                name,
                kind,
                "Encrypt the trail with a customer managed KMS key",
                arn,
            )

    def _check_kms(self, region: str) -> None:
        kms = self.aws.get_client("kms", region)
        for item in self.aws.paginate(kms, "list_keys", "Keys"):
            self._guard("kms", region, self._check_key, kms, item["KeyId"], region)

    def _check_key(self, kms: Any, key_id: str, region: str) -> None:
        key = kms.describe_key(KeyId=key_id)["KeyMetadata"]
        if (
            key.get("KeyManager") != "CUSTOMER"
            or key.get("KeyState") != "Enabled"
            or key.get("KeySpec") != "SYMMETRIC_DEFAULT"
            or key.get("Origin") != "AWS_KMS"
        ):
            return  # rotation applies only to enabled symmetric customer keys
        self._count("kms:customer_key")
        if not kms.get_key_rotation_status(KeyId=key_id)["KeyRotationEnabled"]:
            self._report(
                "KMS-NO-ROTATION",
                Severity.LOW,
                "KMS Key Rotation Not Enabled",
                f"KMS key {key_id} in {region} is not rotated",
                key_id,
                "AWS::KMS::Key",
                "Enable automatic key rotation",
                key.get("Arn"),
                region=region,
            )

    def _check_guardduty(self, region: str) -> None:
        client = self.aws.get_client("guardduty", region)
        detectors = client.list_detectors()["DetectorIds"]
        if not any(client.get_detector(DetectorId=d)["Status"] == "ENABLED" for d in detectors):
            self._report(
                "GUARDDUTY-NOT-ENABLED",
                Severity.MEDIUM,
                "GuardDuty Not Enabled",
                f"GuardDuty is not active in {region}",
                region,
                "AWS::GuardDuty::Detector",
                "Enable GuardDuty in every region in use",
                region=region,
            )
