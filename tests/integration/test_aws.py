"""AWS scanners against moto, and against stubs for cases that moto does not model."""

import asyncio
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from src.config import get_settings
from src.core.compliance_mapper import assess
from src.core.exceptions import ConfigurationError
from src.scanners.aws_cloud.knowledge import RULES
from src.scanners.aws_cloud.scanner import AWSCloudScanner, _denies_http
from src.scanners.iam_analyzer.analyzer import IAMAnalyzer
from src.utils.aws_boto_helper import AWSClient
from tests.samples import aws_key_id

REGION = "us-east-1"


@pytest.fixture
def aws(aws_credentials):
    with mock_aws():
        yield


def scan(*services, regions=(REGION,)):
    scanner = AWSCloudScanner(
        regions=list(regions) if regions else None, services=list(services), show_progress=False
    )
    return asyncio.run(scanner.scan())


def hits(result, resource=None):
    return {
        f["rule_id"]: f["severity"]
        for f in result["findings"]
        if resource is None or f["resource_id"] == resource
    }


def test_unknown_service_is_rejected():
    with pytest.raises(ConfigurationError, match="Unknown service: s33"):
        AWSCloudScanner(services=["s33"])


def test_s3(aws):
    s3 = boto3.client("s3", REGION)
    for name in ("open-bucket", "good-bucket"):
        s3.create_bucket(Bucket=name)
    s3.delete_public_access_block(Bucket="open-bucket")
    s3.put_bucket_acl(Bucket="open-bucket", ACL="public-read")
    block = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    s3.put_public_access_block(
        Bucket="good-bucket", PublicAccessBlockConfiguration={k: True for k in block}
    )
    s3.put_bucket_versioning(Bucket="good-bucket", VersioningConfiguration={"Status": "Enabled"})
    # AWS encrypts new buckets by itself, moto does not
    rule = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
    s3.put_bucket_encryption(
        Bucket="good-bucket", ServerSideEncryptionConfiguration={"Rules": [rule]}
    )
    statement = {
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": "arn:aws:s3:::good-bucket/*",
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }
    s3.put_bucket_policy(
        Bucket="good-bucket",
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    result = scan("s3")
    assert result["errors"] == []
    bad = hits(result, "open-bucket")
    assert bad["S3-NO-PUBLIC-ACCESS-BLOCK"] == "high"
    assert bad["S3-PUBLIC-ACL"] == "critical"
    assert {"S3-NO-VERSIONING", "S3-NO-TLS-POLICY"} <= set(bad)
    assert set(hits(result, "good-bucket")) <= {"S3-NO-LOGGING"}


@pytest.mark.parametrize(
    "rule, rule_id, severity",
    [
        (("tcp", 22, 22, "0.0.0.0/0"), "EC2-SG-OPEN-SENSITIVE-PORT", "critical"),
        (("tcp", 0, 65535, "0.0.0.0/0"), "EC2-SG-OPEN-SENSITIVE-PORT", "critical"),
        (("-1", None, None, "0.0.0.0/0"), "EC2-SG-OPEN-SENSITIVE-PORT", "critical"),
        (("tcp", 3000, 4000, "::/0"), "EC2-SG-OPEN-SENSITIVE-PORT-IPV6", "critical"),
        (("tcp", 5432, 5432, "0.0.0.0/0"), "EC2-SG-OPEN-DATA-PORT", "high"),
        (("tcp", 8080, 8080, "0.0.0.0/0"), "EC2-SG-OPEN-TO-WORLD", "medium"),
        (("tcp", 443, 443, "0.0.0.0/0"), "EC2-SG-OPEN-WEB", "info"),
        (("tcp", 22, 22, "10.0.0.0/8"), None, None),
        (("tcp", 22, 22, "128.0.0.0/1"), "EC2-SG-OPEN-SENSITIVE-PORT", "critical"),
        (("udp", 22, 22, "0.0.0.0/0"), "EC2-SG-OPEN-TO-WORLD", "medium"),
        (("udp", 11211, 11211, "0.0.0.0/0"), "EC2-SG-OPEN-DATA-PORT", "high"),
    ],
)
def test_security_groups(aws, rule, rule_id, severity):
    ec2 = boto3.client("ec2", REGION)
    group = ec2.create_security_group(GroupName="g", Description="g")["GroupId"]
    protocol, low, high, source = rule
    permission = {"IpProtocol": protocol}
    if low is not None:
        permission |= {"FromPort": low, "ToPort": high}
    if ":" in source:
        permission["Ipv6Ranges"] = [{"CidrIpv6": source}]
    else:
        permission["IpRanges"] = [{"CidrIp": source}]
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[permission])
    result = scan("ec2")
    assert hits(result, group) == ({rule_id: severity} if rule_id else {})
    if protocol == "-1":
        finding = next(f for f in result["findings"] if f["resource_id"] == group)
        assert finding["metadata"]["port"] == "all traffic"


def test_ec2_volume_instance_and_regions(aws, monkeypatch):
    ec2 = boto3.client("ec2", "eu-west-1")
    volume = ec2.create_volume(AvailabilityZone="eu-west-1a", Size=1)["VolumeId"]
    image = ec2.register_image(Name="image")["ImageId"]
    old = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
    assert len(AWSClient().get_enabled_regions()) > 10
    monkeypatch.setattr(AWSClient, "get_enabled_regions", lambda self: [REGION, "eu-west-1"])
    result = scan("ec2", regions=None)
    assert result["metadata"]["regions"] == [REGION, "eu-west-1"]
    assert result["errors"] == []
    assert hits(result, volume) == {"EC2-EBS-NOT-ENCRYPTED": "medium"}
    assert hits(result, old) == {"EC2-IMDSV1-ENABLED": "medium"}


def test_iam_kms_vpc_cloudtrail(aws):
    iam = boto3.client("iam")
    iam.create_user(UserName="bob")
    iam.create_login_profile(UserName="bob", Password="x" * 20)
    boto3.client("kms", REGION).create_key()
    result = scan("iam", "kms", "vpc", "cloudtrail")
    assert result["errors"] == []
    found = hits(result)
    for rule in (
        "IAM-ROOT-NO-MFA",
        "IAM-NO-PASSWORD-POLICY",
        "IAM-USER-NO-MFA",
        "KMS-NO-ROTATION",
        "VPC-NO-FLOW-LOGS",
        "CLOUDTRAIL-NOT-ENABLED",
    ):
        assert rule in found
    controls = {c["control_id"]: c["status"] for c in assess(result, "cis-aws")["controls"]}
    assert controls["1.4"] == "FAIL"
    assert controls["1.3"] == "PASS"
    assert controls["2.1.4"] == "NOT_ASSESSED"  # S3 was not scanned


def test_iam_analyzer_end_to_end(aws):
    iam = boto3.client("iam")
    iam.create_user(UserName="eve")
    document = {"Statement": {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"}}
    document["Version"] = "2012-10-17"
    iam.put_user_policy(UserName="eve", PolicyName="p", PolicyDocument=json.dumps(document))
    result = asyncio.run(IAMAnalyzer().scan())
    assert hits(result, "eve") == {"IAM-ESCALATION-PATH": "critical"}
    assert result["metadata"]["users_analyzed"] == 1


class StubAWS:
    """Returns fixed answers. An exception as an answer is raised."""

    region = REGION

    def __init__(self, **answers):
        self.answers = answers

    def get_account_id(self):
        return "111122223333"

    def get_client(self, service, region=None):
        return self

    def paginate(self, client, operation, key, **kwargs):
        return iter(getattr(self, operation)()[key])

    def __getattr__(self, name):
        def call(**kwargs):
            answer = self.answers[name]
            if isinstance(answer, Exception):
                raise answer
            return answer

        return call


def client_error(code):
    return ClientError({"Error": {"Code": code, "Message": "secret-resource"}}, "Operation")


def stub_scan(service, **answers):
    scanner = AWSCloudScanner(
        regions=[REGION], services=[service], show_progress=False, aws=StubAWS(**answers)
    )
    return asyncio.run(scanner.scan())


def test_missing_permission_is_not_clean():
    result = stub_scan("rds", describe_db_instances=client_error("AccessDenied"))
    assert result["status"] == "partial"
    assert result["errors"] == [
        {
            "component": "rds",
            "message": "check_rds: AccessDenied",
            "count": 1,
            "kind": "access_denied",
            "regions": [REGION],
        }
    ]
    controls = assess(result, "cis-aws")["controls"]
    assert {c["status"] for c in controls} == {"NOT_ASSESSED", "ERROR"}


def test_rds():
    good = {
        "DBInstanceIdentifier": "good",
        "StorageEncrypted": True,
        "BackupRetentionPeriod": 7,
        "AutoMinorVersionUpgrade": True,
        "PubliclyAccessible": False,
    }
    bad = {"DBInstanceIdentifier": "bad", "PubliclyAccessible": True}
    result = stub_scan("rds", describe_db_instances={"DBInstances": [good, bad]})
    assert hits(result, "good") == {}
    assert set(hits(result, "bad")) == {
        "RDS-PUBLIC-ACCESS",
        "RDS-NO-ENCRYPTION",
        "RDS-LOW-BACKUP-RETENTION",
        "RDS-NO-MINOR-UPGRADE",
    }


def test_lambda():
    secret = aws_key_id()
    function = {
        "FunctionName": "f",
        "FunctionArn": "arn:f",
        "Runtime": "python3.8",
        "Environment": {"Variables": {"KEY": secret, "STAGE": "prod"}},
    }
    policy = {
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"}]
    }
    result = stub_scan(
        "lambda",
        list_functions={"Functions": [function]},
        get_policy={"Policy": json.dumps(policy)},
    )
    assert result["errors"] == []
    assert hits(result) == {
        "LAMBDA-OUTDATED-RUNTIME": "medium",
        "LAMBDA-ENV-SECRET": "critical",
        "LAMBDA-PUBLIC": "high",
    }
    assert secret not in json.dumps(result)

    function |= {"Runtime": "python3.13", "Environment": {}}
    clean = stub_scan(
        "lambda",
        list_functions={"Functions": [function]},
        get_policy=client_error("ResourceNotFoundException"),
    )
    assert clean["findings"] == [] and clean["errors"] == []


def test_cloudtrail_that_is_stopped():
    trail = {
        "Name": "t",
        "TrailARN": "arn:t",
        "IsMultiRegionTrail": True,
        "LogFileValidationEnabled": True,
        "KmsKeyId": "k",
    }
    stopped = stub_scan(
        "cloudtrail", describe_trails={"trailList": [trail]}, get_trail_status={"IsLogging": False}
    )
    assert set(hits(stopped)) == {"CLOUDTRAIL-NOT-LOGGING", "CLOUDTRAIL-NOT-MULTIREGION"}
    running = stub_scan(
        "cloudtrail",
        describe_trails={"trailList": [trail]},
        get_trail_status={"IsLogging": True},
        get_event_selectors={"EventSelectors": [{"IncludeManagementEvents": True}]},
    )
    assert hits(running) == {}
    unknown = stub_scan(
        "cloudtrail",
        describe_trails={"trailList": [trail]},
        get_trail_status={"IsLogging": True},
        get_event_selectors=client_error("AccessDenied"),
    )
    assert unknown["findings"] == [] and unknown["status"] == "partial"


@pytest.mark.parametrize(
    "selectors, complete",
    [
        ({"EventSelectors": [{"IncludeManagementEvents": False}]}, False),
        (
            {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "WriteOnly"}]},
            False,
        ),
        (
            {
                "AdvancedEventSelectors": [
                    {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}
                ]
            },
            True,
        ),
        (
            {
                "AdvancedEventSelectors": [
                    {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}
                ]
            },
            False,
        ),
    ],
)
def test_cloudtrail_without_management_events(selectors, complete):
    trail = {"Name": "t", "IsMultiRegionTrail": True, "LogFileValidationEnabled": True}
    result = stub_scan(
        "cloudtrail",
        describe_trails={"trailList": [{**trail, "KmsKeyId": "k"}]},
        get_trail_status={"IsLogging": True},
        get_event_selectors=selectors,
    )
    assert hits(result) == ({} if complete else {"CLOUDTRAIL-NOT-MULTIREGION": "medium"})


@pytest.mark.parametrize("status, expected", [("ENABLED", 0), ("DISABLED", 1)])
def test_guardduty(status, expected):
    result = stub_scan(
        "guardduty", list_detectors={"DetectorIds": ["d"]}, get_detector={"Status": status}
    )
    assert len(result["findings"]) == expected


def test_old_and_unused_access_key():
    now = datetime.now(timezone.utc)
    key = {"AccessKeyId": "KEY1", "Status": "Active", "CreateDate": now - timedelta(days=100)}
    result = stub_scan(
        "iam",
        get_account_summary={"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 1}},
        get_account_password_policy={
            "PasswordPolicy": {"MinimumPasswordLength": 14, "PasswordReusePrevention": 24}
        },
        list_users={"Users": [{"UserName": "u", "Arn": "arn:u"}]},
        get_login_profile=client_error("NoSuchEntity"),
        list_attached_user_policies={"AttachedPolicies": []},
        list_user_policies={"PolicyNames": []},
        list_access_keys={"AccessKeyMetadata": [key]},
        get_access_key_last_used={"AccessKeyLastUsed": {"LastUsedDate": now - timedelta(days=50)}},
    )
    assert result["errors"] == []
    assert set(hits(result)) == {
        "IAM-ROOT-ACCESS-KEY",
        "IAM-ACCESS-KEY-OLD",
        "IAM-UNUSED-CREDENTIAL",
    }


def test_every_rule_has_a_source_and_an_impact():
    """A rule without an entry in RULES would raise KeyError in a real scan."""
    used = set()
    for path in (Path(__file__).parents[2] / "src/scanners/aws_cloud").glob("scanner.py"):
        used |= set(
            re.findall(
                r'"((?:S3|EC2|IAM|RDS|LAMBDA|VPC|CLOUDTRAIL|KMS|GUARDDUTY)-[A-Z0-9-]+)"',
                path.read_text(),
            )
        )
    used.add("EC2-SG-OPEN-SENSITIVE-PORT-IPV6")  # put together at run time
    assert len(used) > 30
    assert used == set(RULES)


def test_findings_carry_evidence(aws):
    finding = next(f for f in scan("guardduty")["findings"])
    assert finding["region"] == REGION
    assert finding["account_id"] == "123456789012"
    assert finding["impact"]
    assert finding["evidence"][0]["source"] == "guardduty:ListDetectors"
    assert finding["evidence"][0]["collected_at"]


def test_lambda_variables_that_cannot_be_read():
    function = {"FunctionName": "f", "FunctionArn": "arn:f", "Runtime": "python3.13"}
    function["Environment"] = {"Error": {"ErrorCode": "KMSAccessDeniedException"}}
    result = stub_scan(
        "lambda",
        list_functions={"Functions": [function]},
        get_policy=client_error("ResourceNotFoundException"),
    )
    assert result["status"] == "partial"
    assert result["errors"][0]["kind"] == "access_denied"


@pytest.mark.parametrize(
    "code, kind",
    [
        ("AccessDeniedException", "access_denied"),
        ("UnauthorizedOperation", "access_denied"),
        ("ThrottlingException", "throttled"),
        ("InternalFailure", "error"),
    ],
)
def test_errors_say_why_and_where(code, kind):
    error = stub_scan("rds", describe_db_instances=client_error(code))["errors"][0]
    assert (error["kind"], error["regions"]) == (kind, [REGION])


def test_one_denied_key_does_not_hide_the_others():
    class Keys(StubAWS):
        def describe_key(self, KeyId):
            if KeyId == "denied":
                raise client_error("AccessDenied")
            return {
                "KeyMetadata": {
                    "KeyManager": "CUSTOMER",
                    "KeyState": "Enabled",
                    "KeySpec": "SYMMETRIC_DEFAULT",
                    "Origin": "AWS_KMS",
                }
            }

    stub = Keys(
        list_keys={"Keys": [{"KeyId": "denied"}, {"KeyId": "other"}]},
        get_key_rotation_status={"KeyRotationEnabled": False},
    )
    scanner = AWSCloudScanner(regions=[REGION], services=["kms"], show_progress=False, aws=stub)
    result = asyncio.run(scanner.scan())
    assert hits(result, "other") == {"KMS-NO-ROTATION": "low"}
    assert result["status"] == "partial"


BUCKET = "arn:aws:s3:::b"
TLS = {
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": [BUCKET, f"{BUCKET}/*"],
    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
}


@pytest.mark.parametrize(
    "change, enough",
    [
        ({}, True),
        ({"Principal": {"AWS": "*"}}, True),
        ({"Condition": {"BoolIfExists": {"aws:SecureTransport": "false"}}}, True),
        ({"Action": "s3:PutObject"}, False),
        ({"Resource": f"{BUCKET}/public/*"}, False),
        ({"Principal": {"AWS": "arn:aws:iam::111122223333:user/a"}}, False),
        ({"Condition": {"Bool": {"aws:SecureTransport": "true"}}}, False),
        (
            {
                "Condition": {
                    "Bool": {"aws:SecureTransport": "false"},
                    "StringEquals": {"aws:PrincipalAccount": "1"},
                }
            },
            False,
        ),
    ],
)
def test_s3_tls_policy(change, enough):
    assert _denies_http({**TLS, **change}, BUCKET) is enough


def test_s3_unknown_account_setting():
    """The account may protect the bucket. Nobody knows, so the finding is less certain."""
    off = dict.fromkeys(
        ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), False
    )

    class S3(StubAWS):
        def get_public_access_block(self, AccountId=None, Bucket=None):
            if AccountId:
                raise client_error("AccessDenied")
            return {"PublicAccessBlockConfiguration": off}

        def can_paginate(self, name):
            return False

    stub = S3(
        list_buckets={"Buckets": [{"Name": "b"}]},
        get_bucket_policy_status=client_error("NoSuchBucketPolicy"),
        get_bucket_policy=client_error("NoSuchBucketPolicy"),
        get_bucket_acl={"Grants": []},
        get_bucket_encryption={},
        get_bucket_versioning={"Status": "Enabled"},
        get_bucket_logging={"LoggingEnabled": {}},
    )
    scanner = AWSCloudScanner(regions=[REGION], services=["s3"], show_progress=False, aws=stub)
    result = asyncio.run(scanner.scan())
    finding = next(f for f in result["findings"] if "PUBLIC-ACCESS-BLOCK" in f["rule_id"])
    assert finding["confidence"] == 0.5
    assert "unknown" in finding["description"]
    assert result["status"] == "partial"


def test_assumed_role_is_refreshed(aws, monkeypatch):
    monkeypatch.setenv("FUFUFAFA_AWS_EXTERNAL_ID", "ticket-1")
    get_settings.cache_clear()
    client = AWSClient(assume_role_arn="arn:aws:iam::123456789012:role/audit")
    calls = []
    original = client._assume_role

    def assume():
        calls.append(client.external_id)
        answer = original()
        # Expires at once, so the next request needs new credentials
        answer["expiry_time"] = (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat()
        return answer

    monkeypatch.setattr(client, "_assume_role", assume)
    iam = client.get_client("iam")
    assert calls == []
    iam.list_users()
    first = len(calls)
    iam.list_users()
    assert first >= 1 and len(calls) > first
    assert set(calls) == {"ticket-1"}


def test_service_control_policies_are_read(aws):
    content = {
        "Version": "2012-10-17",
        "Statement": {"Effect": "Deny", "Action": "iam:*", "Resource": "*"},
    }

    class Organization(StubAWS):
        def list_parents(self, ChildId):
            return {"Parents": [{"Id": "r-root"}]}

    stub = Organization(
        describe_organization={"Organization": {"MasterAccountId": "999988887777"}},
        list_policies_for_target={"Policies": [{"Id": "p-1"}]},
        describe_policy={"Policy": {"Content": json.dumps(content)}},
    )
    stub.paginate = lambda client, operation, key, **kw: iter(stub.answers[operation][key])
    levels, status = IAMAnalyzer(aws=stub)._fetch_scps("111122223333")
    assert status == "evaluated" and len(levels) == 2
    for code, expected in (
        ("AWSOrganizationsNotInUseException", "not_in_an_organization"),
        ("AccessDeniedException", "not_readable"),
    ):
        analyzer = IAMAnalyzer(aws=StubAWS(describe_organization=client_error(code)))
        assert analyzer._fetch_scps("111122223333") == ([], expected)


def test_protocol_without_ports_is_no_open_port():
    """ESP (50) has no ports. moto cannot store such a rule."""
    rule = {"IpProtocol": "50", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    scanner = AWSCloudScanner(regions=[REGION], services=["ec2"], aws=StubAWS())
    scanner._report_open_rule("g", "g", rule, "0.0.0.0/0", REGION)
    (finding,) = scanner.get_findings()
    assert finding.rule_id == "EC2-SG-OPEN-TO-WORLD"
    assert "IP protocol 50" in finding.description


def test_throttled_service_control_policies_are_an_error():
    """A missing permission is normal here. A failure is not."""
    for code, count in (("AccessDeniedException", 0), ("ThrottlingException", 1)):
        analyzer = IAMAnalyzer(aws=StubAWS(describe_organization=client_error(code)))
        analyzer._fetch_scps("111122223333")
        errors = analyzer.create_result("", datetime.now(timezone.utc)).errors
        assert len(errors) == count


@pytest.mark.parametrize(
    "region, partition",
    [("us-gov-west-1", "aws-us-gov"), ("cn-north-1", "aws-cn"), ("eu-west-1", "aws")],
)
def test_s3_in_other_partitions(region, partition):
    arn = f"arn:{partition}:s3:::b"
    deny = {
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [arn, f"{arn}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }

    class Storage(StubAWS):
        def can_paginate(self, operation):
            return False

    stub = Storage(
        list_buckets={"Buckets": [{"Name": "b"}]},
        get_public_access_block=client_error("NoSuchPublicAccessBlockConfiguration"),
        get_bucket_policy={"Policy": json.dumps({"Statement": deny})},
        get_bucket_policy_status={"PolicyStatus": {"IsPublic": False}},
        get_bucket_acl={"Grants": []},
        get_bucket_encryption={},
        get_bucket_versioning={},
        get_bucket_logging={},
    )
    stub.region = region
    scanner = AWSCloudScanner(services=["s3"], show_progress=False, aws=stub)
    result = asyncio.run(scanner.scan())
    assert result["errors"] == []
    assert "S3-NO-TLS-POLICY" not in hits(result)
    assert {f["resource_arn"] for f in result["findings"]} == {arn}


def test_security_group_with_a_prefix_list():
    rule = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}
    rule["PrefixListIds"] = [{"PrefixListId": "pl-1"}]
    group = {"GroupId": "sg-1", "GroupName": "g", "IpPermissions": [rule]}
    answers = {
        "describe_security_groups": {"SecurityGroups": [group]},
        "get_managed_prefix_list_entries": {"Entries": [{"Cidr": "10.0.0.0/8"}]},
    }

    def check():
        scanner = AWSCloudScanner(regions=[REGION], services=["ec2"], aws=StubAWS(**answers))
        scanner._guard("ec2", REGION, scanner._check_security_groups, REGION)
        result = scanner.create_result("", datetime.now(timezone.utc)).to_dict()
        return set(hits(result)), [e["kind"] for e in result["errors"]]

    assert check() == (set(), [])
    answers["get_managed_prefix_list_entries"]["Entries"] += [{"Cidr": "0.0.0.0/0"}]
    assert check() == ({"EC2-SG-OPEN-SENSITIVE-PORT"}, [])
    answers["get_managed_prefix_list_entries"]["Entries"] = [{"Cidr": "::/0"}]
    assert check() == ({"EC2-SG-OPEN-SENSITIVE-PORT-IPV6"}, [])
    answers["get_managed_prefix_list_entries"] = client_error("UnauthorizedOperation")
    assert check() == (set(), ["access_denied"])


def test_lambda_variables_cannot_hide_themselves():
    function = {
        "FunctionName": "f",
        "FunctionArn": "arn:f",
        "Environment": {"Variables": {"A": "x\ny", "KEY": f"{aws_key_id()} fufufafa:ignore"}},
    }
    result = stub_scan(
        "lambda",
        list_functions={"Functions": [function]},
        get_policy=client_error("ResourceNotFoundException"),
    )
    (finding,) = result["findings"]
    assert finding["rule_id"] == "LAMBDA-ENV-SECRET"
    assert finding["metadata"]["variable"] == "KEY"


@pytest.mark.parametrize(
    "condition, public",
    [
        ({"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}}, True),
        ({"StringEquals": {"lambda:FunctionUrlAuthType": "AWS_IAM"}}, True),
        (
            {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE", "aws:PrincipalOrgID": "o-1"}},
            False,
        ),
        ({"StringEquals": {"aws:SourceAccount": "111122223333"}}, False),
    ],
)
def test_public_function_url(condition, public):
    statement = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "lambda:InvokeFunctionUrl",
        "Condition": condition,
    }
    result = stub_scan(
        "lambda",
        list_functions={"Functions": [{"FunctionName": "f", "FunctionArn": "arn:f"}]},
        get_policy={"Policy": json.dumps({"Statement": [statement]})},
    )
    assert ("LAMBDA-PUBLIC" in hits(result)) is public


def test_findings_before_a_failed_page_are_kept():
    rule = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "::/0"}]}

    class Throttled(StubAWS):
        def paginate(self, client, operation, key, **kwargs):
            yield {"GroupId": "sg-1", "GroupName": "g", "IpPermissions": [rule]}
            raise client_error("RequestLimitExceeded")

    scanner = AWSCloudScanner(regions=[REGION], services=["ec2"], aws=Throttled())
    scanner._guard("ec2", REGION, scanner._check_security_groups, REGION)
    result = scanner.create_result("", datetime.now(timezone.utc)).to_dict()
    assert len(result["findings"]) == 1
    assert (result["status"], result["errors"][0]["kind"]) == ("partial", "throttled")
