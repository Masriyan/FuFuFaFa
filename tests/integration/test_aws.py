"""AWS scanners against moto, and against stubs for cases that moto does not model."""

import asyncio
import json
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from src.core.compliance_mapper import assess
from src.core.exceptions import ConfigurationError
from src.scanners.aws_cloud.scanner import AWSCloudScanner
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
    assert controls["2.1.4"] == "NOT ASSESSED"  # S3 was not scanned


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
        {"component": "rds", "message": "check_rds: AccessDenied", "count": 1}
    ]
    controls = assess(result, "cis-aws")["controls"]
    assert {c["status"] for c in controls} == {"NOT ASSESSED"}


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
        "cloudtrail", describe_trails={"trailList": [trail]}, get_trail_status={"IsLogging": True}
    )
    assert hits(running) == {}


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
