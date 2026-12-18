"""Attack paths across services, on a small invented account."""

import asyncio
import json
from datetime import datetime, timezone

import pytest
from botocore.exceptions import ClientError

from src.scanners.attack_path import AttackPathScanner
from src.scanners.attack_path.model import INTERNET, Node, Relation, ResourceGraph

ACCOUNT = "111122223333"
REGION = "eu-west-1"


def arn(kind, name):
    return f"arn:aws:iam::{ACCOUNT}:{kind}/{name}"


def allow(action, resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def role(name, *statements, service="ec2.amazonaws.com", trust=None):
    trust = trust or {
        "Effect": "Allow",
        "Action": "sts:AssumeRole",
        "Principal": {"Service": service},
    }
    return {
        "RoleName": name,
        "Arn": arn("role", name),
        "Path": "/",
        "CreateDate": datetime(2020, 1, 1, tzinfo=timezone.utc),
        "AssumeRolePolicyDocument": {"Statement": trust},
        "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": {"Statement": list(statements)}}],
        "InstanceProfileList": [{"Arn": arn("instance-profile", name)}],
    }


def denied(code="AccessDenied"):
    return ClientError({"Error": {"Code": code}}, "Operation")


class Account:
    """An AWS client with one web server. Keyword arguments change the account."""

    region = REGION

    def __init__(self, **changes):
        self.users, self.roles = [], [role("web", allow("s3:ListBucket"))]
        self.cidr, self.port, self.address = "0.0.0.0/0", 443, "203.0.113.5"
        self.gateway, self.tokens, self.state = "igw-1", "required", "running"
        self.buckets = {}  # name -> (tags, policy statements, public)
        self.databases, self.functions, self.function_policy = [], [], None
        self.simulator = {}
        self.fail = set()
        self.__dict__.update(changes)

    def get_account_id(self):
        return ACCOUNT

    def get_enabled_regions(self):
        return [REGION]

    def get_client(self, service, region=None):
        return self

    def get_paginator(self, operation):
        return self

    def paginate(self, client=None, operation="iam", key=None, **kwargs):
        if operation in self.fail:
            raise denied()
        if operation == "iam":
            return [{"UserDetailList": self.users, "RoleDetailList": self.roles}]
        return {
            "describe_security_groups": [
                {
                    "GroupId": "sg-1",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": self.port,
                            "ToPort": self.port,
                            "IpRanges": [{"CidrIp": self.cidr}],
                        }
                    ],
                }
            ],
            "describe_route_tables": [
                {
                    "VpcId": "vpc-1",
                    "Associations": [{"Main": True}],
                    "Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": self.gateway}],
                }
            ],
            "describe_instances": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-1",
                            "State": {"Name": self.state},
                            "SubnetId": "subnet-1",
                            "VpcId": "vpc-1",
                            "PublicIpAddress": self.address,
                            "SecurityGroups": [{"GroupId": "sg-1"}],
                            "IamInstanceProfile": {"Arn": arn("instance-profile", "web")},
                            "MetadataOptions": {"HttpTokens": self.tokens},
                        }
                    ]
                }
            ],
            "list_functions": self.functions,
            "describe_db_instances": self.databases,
        }[operation]

    def describe_organization(self):
        raise denied("AWSOrganizationsNotInUseException")

    def list_buckets(self):
        return {"Buckets": [{"Name": n} for n in self.buckets]}

    def get_bucket_tagging(self, Bucket):
        tags = self.buckets[Bucket][0]
        if tags is None:
            raise denied("NoSuchTagSet")
        return {"TagSet": [{"Key": k, "Value": v} for k, v in tags.items()]}

    def get_bucket_policy(self, Bucket):
        if not self.buckets[Bucket][1]:
            raise denied("NoSuchBucketPolicy")
        return {"Policy": json.dumps({"Statement": self.buckets[Bucket][1]})}

    def get_bucket_policy_status(self, Bucket):
        return {"PolicyStatus": {"IsPublic": self.buckets[Bucket][2]}}

    def get_policy(self, FunctionName):
        if self.function_policy is None:
            raise denied("ResourceNotFoundException")
        return {"Policy": json.dumps({"Statement": self.function_policy})}

    def simulate_principal_policy(self, ActionNames, **kwargs):
        decision = self.simulator.get(ActionNames[0], "allowed")
        return {"EvaluationResults": [{"EvalDecision": decision}]}


def analyze(validate=False, **changes):
    scanner = AttackPathScanner(aws=Account(**changes), validate=validate)
    return asyncio.run(scanner.scan()), scanner


def found(**changes):
    return {f["rule_id"]: f for f in analyze(**changes)[0]["findings"]}


ADMIN = [role("web", allow("*"))]
READER = [role("web", allow("s3:GetObject", "arn:aws:s3:::data/*"))]
SENSITIVE = {"data": ({"DataClassification": "confidential"}, [], False)}


class TestInternetToAdmin:
    def test_path_with_evidence(self):
        finding = found(roles=ADMIN)["ATTACK-PATH-ADMIN"]
        assert finding["resource_id"] == "i-1"
        assert [s["relation"] for s in finding["evidence"]] == [
            "can reach",
            "has the credentials of",
            "is",
        ]
        for step in finding["evidence"]:
            assert step["source"] and step["collected_at"] and step["validation"]
        assert finding["evidence"][0]["validation"] == "inferred"
        assert finding["metadata"]["validation"] == "potential"
        assert "vulnerability" in finding["description"]
        assert "network ACLs of the subnet" in finding["metadata"]["missing_evidence"]

    @pytest.mark.parametrize(
        "change",
        [
            {"cidr": "10.0.0.0/8"},
            {"address": None},
            {"gateway": "nat-1"},
            {"state": "stopped"},
            {"roles": [role("web", allow("s3:ListBucket"))]},
        ],
        ids=["internal", "no address", "private subnet", "stopped", "no admin"],
    )
    def test_one_missing_link_breaks_the_path(self, change):
        result, _ = analyze(**{"roles": ADMIN, **change})
        assert result["findings"] == []
        assert result["errors"] == []

    def test_imdsv1_raises_the_risk(self):
        safe = found(roles=ADMIN)["ATTACK-PATH-ADMIN"]["metadata"]["risk_score"]
        unsafe = found(roles=ADMIN, tokens="optional")["ATTACK-PATH-ADMIN"]["metadata"]
        assert unsafe["risk_score"] > safe
        assert any("IMDSv1" in factor for factor in unsafe["risk_factors"])

    def test_escalation_continues_the_chain(self):
        roles = [role("web", allow("iam:PutRolePolicy", arn("role", "web")))]
        assert "iam:PutRolePolicy" in found(roles=roles)["ATTACK-PATH-ADMIN"]["description"]

    def test_role_that_everybody_can_assume(self):
        trust = {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}
        roles = [role("open", allow("*"), trust=trust)]
        assert found(roles=roles)["ATTACK-PATH-ADMIN"]["severity"] == "critical"
        limited = {**trust, "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}
        assert found(roles=[role("open", allow("*"), trust=limited)]) == {}

    @pytest.mark.parametrize(
        "condition, public",
        [
            (None, True),
            ({"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}}, True),
            ({"StringEquals": {"aws:SourceAccount": ACCOUNT}}, False),
        ],
    )
    def test_public_function(self, condition, public):
        statement = {"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"}
        if condition:
            statement["Condition"] = condition
        function = {
            "FunctionName": "f",
            "FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:f",
            "Role": arn("role", "fn"),
        }
        result = found(
            roles=[role("fn", allow("*"), service="lambda.amazonaws.com")],
            functions=[function],
            function_policy=[statement],
        )
        assert bool(result) is public


class TestInternetToData:
    def test_classified_and_unclassified_data(self):
        assert found(roles=READER, buckets=SENSITIVE).keys() == {"ATTACK-PATH-SENSITIVE-DATA"}
        unknown = found(roles=READER, buckets={"data": (None, [], False)})["ATTACK-PATH-DATA"]
        missing = unknown["metadata"]["missing_evidence"]
        assert "data classification tag of the resource" in missing
        public = {"data": ({"classification": "public"}, [], False)}
        assert found(roles=READER, buckets=public) == {}

    def test_other_buckets_are_not_reached(self):
        buckets = {"other": SENSITIVE["data"]}
        assert found(roles=READER, buckets=buckets) == {}

    def test_deny_in_the_bucket_policy(self):
        deny = {
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::data/*",
        }
        tags = SENSITIVE["data"][0]
        assert found(roles=READER, buckets={"data": (tags, [deny], False)}) == {}

    def test_public_bucket(self):
        statement = {**allow("s3:GetObject", "arn:aws:s3:::data/*"), "Principal": "*"}
        tags = SENSITIVE["data"][0]
        finding = found(buckets={"data": (tags, [statement], True)})["ATTACK-PATH-SENSITIVE-DATA"]
        assert finding["severity"] == "critical"
        assert finding["metadata"]["validation"] == "all_steps_observed_or_validated"

    def test_public_database(self):
        database = {
            "DBInstanceArn": f"arn:aws:rds:{REGION}:{ACCOUNT}:db:d",
            "DBInstanceIdentifier": "d",
            "PubliclyAccessible": True,
            "Endpoint": {"Port": 5432},
            "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-1"}],
            "TagList": [{"Key": "Sensitivity", "Value": "high"}],
        }
        assert "ATTACK-PATH-SENSITIVE-DATA" in found(databases=[database], port=5432)
        assert found(databases=[database], port=443) == {}


class TestInsideTheAccount:
    EVE = {
        "UserName": "eve",
        "Arn": arn("user", "eve"),
        "UserPolicyList": [
            {"PolicyName": "p", "PolicyDocument": {"Statement": allow("ssm:SendCommand")}}
        ],
    }

    def test_commands_on_an_instance_with_an_admin_role(self):
        finding = found(users=[self.EVE], roles=ADMIN, address=None)["ATTACK-PATH-ADMIN"]
        assert finding["resource_id"] == "eve"
        assert "SSM agent" in finding["description"]
        assert found(users=[self.EVE], address=None) == {}

    def test_simulator(self):
        options = {"users": [self.EVE], "roles": ADMIN, "address": None, "validate": True}
        (finding,) = found(**options).values()
        assert finding["evidence"][0]["validation"] == "validated"
        assert found(**options, simulator={"ssm:SendCommand": "explicitDeny"}) == {}


def test_missing_permission_is_not_clean():
    result, _ = analyze(fail={"describe_instances"})
    assert result["status"] == "partial"
    assert result["errors"][0]["kind"] == "access_denied"


def test_result_names_its_limits():
    result, _ = analyze()
    assert any("not tested attacks" in text for text in result["metadata"]["limitations"])


def test_path_identity_is_stable():
    """Another step in the middle is the same problem, so a baseline still knows it."""
    ids = {
        found(roles=ADMIN, tokens=t)["ATTACK-PATH-ADMIN"]["fingerprint"] for t in ("a", "required")
    }
    assert len(ids) == 1


def test_graph():
    _, scanner = analyze(roles=ADMIN)
    data = json.loads(scanner.graph.export("json"))
    for relation in data["relations"]:
        assert relation["validation"] in ("observed", "inferred", "validated")
        assert 0 < relation["confidence"] <= 1
    assert "can reach" in scanner.graph.export("mmd")
    graph = ResourceGraph()
    graph.add(Node(INTERNET, "internet", 'a"b'))
    with pytest.raises(KeyError):
        graph.relate(Relation(INTERNET, "x", "r", "e", "t", 1.0, "observed"))
