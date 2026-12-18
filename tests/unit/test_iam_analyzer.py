"""IAM analyzer and privilege graph, on hand-written account details."""

import json
from datetime import datetime, timezone

import pytest

from src.scanners.iam_analyzer.analyzer import IAMAnalyzer
from src.scanners.iam_analyzer.graph import action_matches, resource_matches

ACCOUNT = "111122223333"
OLD = datetime(2020, 1, 1, tzinfo=timezone.utc)


def arn(kind, name):
    return f"arn:aws:iam::{ACCOUNT}:{kind}/{name}"


def allow(action, resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action, resource="*", **extra):
    return {**allow(action, resource, **extra), "Effect": "Deny"}


def inline(*statements):
    return [{"PolicyName": "inline", "PolicyDocument": {"Statement": list(statements)}}]


def user(name, *statements, **extra):
    policies = inline(*statements) if statements else []
    return {"UserName": name, "Arn": arn("user", name), "UserPolicyList": policies, **extra}


def role(name, trust, *statements, **extra):
    return {
        "RoleName": name,
        "Arn": arn("role", name),
        "Path": "/",
        "CreateDate": OLD,
        "AssumeRolePolicyDocument": {"Statement": trust},
        "RolePolicyList": inline(*statements) if statements else [],
        **extra,
    }


def trusts(principal, action="sts:AssumeRole", **extra):
    return {"Effect": "Allow", "Principal": principal, "Action": action, **extra}


ADMIN_ROLE = role("admin", trusts({"Service": "lambda.amazonaws.com"}), allow("*"))


def analyze(users=(), roles=(), groups=(), policies=(), **options):
    analyzer = IAMAnalyzer(**{"check_unused": False, **options})
    stats = analyzer.analyze_details(
        {
            "UserDetailList": list(users),
            "RoleDetailList": list(roles),
            "GroupDetailList": list(groups),
            "Policies": list(policies),
        },
        ACCOUNT,
    )
    return analyzer, stats


def paths(*args, **kwargs):
    """Start -> (severity, methods) for every escalation path."""
    analyzer, _ = analyze(*args, **kwargs)
    return {
        f.resource_id: (f.severity.value, [s["method"] for s in f.metadata["path"]])
        for f in analyzer.get_findings()
        if f.rule_id == "IAM-ESCALATION-PATH"
    }


def rules(*args, **kwargs):
    return {(f.rule_id, f.severity.value) for f in analyze(*args, **kwargs)[0].get_findings()}


class TestMatching:
    def test_actions_ignore_case_and_resources_do_not(self):
        assert action_matches("IAM:Create*", "iam:createuser")
        assert not action_matches("iam:Create", "iam:CreateUser")
        assert resource_matches("arn:aws:s3:::a?/*", "arn:aws:s3:::ab/x/y")
        assert not resource_matches("arn:aws:s3:::A*", "arn:aws:s3:::abc")

    def test_brackets_are_literal(self):
        assert not resource_matches("a[bc]", "ab")


class TestEscalation:
    @pytest.mark.parametrize("action", ["iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:*"])
    def test_user_changes_its_own_permissions(self, action):
        assert paths([user("eve", allow(action))])["eve"][0] == "critical"

    def test_takeover_of_an_admin_user(self):
        users = [
            user("root-ish", allow("*")),
            user("eve", allow("iam:CreateAccessKey", arn("user", "root-ish"))),
            user("bob", allow("iam:CreateAccessKey", arn("user", "bob"))),
        ]
        assert set(paths(users)) == {"eve"}

    def test_pass_role_needs_every_step(self):
        steps = ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]
        complete = paths([user("eve", allow(steps))], [ADMIN_ROLE])
        assert "iam:PassRole" in complete["eve"][1][0]
        for missing in steps:
            rest = [s for s in steps if s != missing]
            assert paths([user("eve", allow(rest))], [ADMIN_ROLE]) == {}
        # A role that trusts another service cannot be used with Lambda
        other = role("admin", trusts({"Service": "ec2.amazonaws.com"}), allow("*"))
        assert paths([user("eve", allow(steps))], [other]) == {}

    def test_chain_of_roles(self):
        roles = [
            role("admin", trusts({"AWS": arn("role", "middle")}), allow("*")),
            role("middle", trusts({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}), allow("s3:ListBucket")),
        ]
        users = [user("eve", allow("sts:AssumeRole", arn("role", "middle"))), user("bob")]
        found = paths(users, roles)
        assert found["eve"] == ("critical", ["sts:AssumeRole", "sts:AssumeRole"])
        assert "bob" not in found

    def test_deny_and_boundary_stop_a_path(self):
        assert paths([user("eve", allow("iam:*"), deny("iam:*"))]) == {}
        boundary = {
            "Arn": arn("policy", "limit"),
            "PolicyVersionList": [
                {"IsDefaultVersion": True, "Document": {"Statement": allow("s3:*")}}
            ],
        }
        limited = user(
            "eve",
            allow("iam:*"),
            PermissionsBoundary={"PermissionsBoundaryArn": boundary["Arn"]},
        )
        assert paths([limited], policies=[boundary]) == {}

    def test_conditions_lower_the_severity(self):
        condition = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
        assert paths([user("eve", allow("iam:*", Condition=condition))])["eve"][0] == "high"
        # A deny with a condition may not apply, so the path stays
        assert "eve" in paths([user("eve", allow("iam:*"), deny("iam:*", Condition=condition))])

    def test_permissions_from_groups(self):
        group = {
            "GroupName": "ops",
            "Arn": arn("group", "ops"),
            "GroupPolicyList": inline(allow("iam:PutGroupPolicy", arn("group", "ops"))),
        }
        assert "eve" in paths([user("eve", GroupList=["ops"])], groups=[group])

    def test_can_be_switched_off(self):
        assert paths([user("eve", allow("iam:*"))], check_escalation=False) == {}


class TestTrust:
    def test_wildcard_principals(self):
        for principal in ("*", {"AWS": "*"}, {"AWS": ["*"]}):
            found = rules(roles=[role("r", trusts(principal))])
            assert ("IAM-TRUST-WILDCARD", "critical") in found
        limited = trusts("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}})
        assert ("IAM-TRUST-WILDCARD", "medium") in rules(roles=[role("r", limited)])

    def test_only_foreign_accounts_are_cross_account(self):
        own = role("r", trusts({"AWS": [ACCOUNT, f"arn:aws:iam::{ACCOUNT}:root"]}))
        assert rules(roles=[own]) == set()
        for foreign in ("999988887777", "arn:aws:iam::999988887777:root"):
            found = rules(roles=[role("r", trusts({"AWS": foreign}))])
            assert found == {("IAM-CROSS-ACCOUNT-NO-CONDITION", "medium")}
        with_id = trusts(
            {"AWS": "999988887777"}, Condition={"StringEquals": {"sts:ExternalId": "x"}}
        )
        assert rules(roles=[role("r", with_id)]) == set()

    def test_github_oidc_needs_a_subject(self):
        host = "token.actions.githubusercontent.com"
        principal = {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/{host}"}

        def check(condition):
            statement = trusts(principal, "sts:AssumeRoleWithWebIdentity", Condition=condition)
            return rules(roles=[role("ci", statement)])

        audience = {"StringEquals": {f"{host}:aud": "sts.amazonaws.com"}}
        assert check(audience) == {("IAM-TRUST-GITHUB-OIDC", "critical")}
        assert check({**audience, "StringLike": {f"{host}:sub": "repo:org/app:*"}}) == set()


class TestPolicies:
    def test_admin_policy(self):
        assert ("IAM-ADMIN-POLICY", "high") in rules([user("a", allow("*"))])
        assert rules([user("a", allow("*", "arn:aws:s3:::b"))]) == set()

    def test_broad_service_access(self):
        assert ("IAM-OVERLY-PERMISSIVE", "medium") in rules([user("a", allow(["s3:*"]))])
        assert rules([user("a", allow("s3:GetObject"))]) == set()

    def test_managed_policy_is_reported_once(self):
        policy = {
            "Arn": arn("policy", "p"),
            "PolicyVersionList": [
                {"IsDefaultVersion": True, "Document": {"Statement": allow("*")}}
            ],
        }
        attached = [{"PolicyArn": policy["Arn"], "PolicyName": "p"}]
        users = [user(n, AttachedManagedPolicies=attached) for n in ("a", "b")]
        findings = analyze(users, policies=[policy])[0].get_findings()
        assert [f.rule_id for f in findings] == ["IAM-ADMIN-POLICY"]
        assert findings[0].metadata["used_by"] == ["user a", "user b"]

    def test_unused_role(self):
        assert ("IAM-UNUSED-ROLE", "low") in rules(
            roles=[role("r", trusts({"AWS": ACCOUNT}))], check_unused=True
        )


@pytest.mark.parametrize("fmt", ["json", "dot", "mmd", "cypher"])
def test_graph_export(fmt):
    name = 'e"ve'
    text = analyze([user(name, allow("iam:AttachUserPolicy"))])[0].graph.export(fmt)
    assert "iam:AttachUserPolicy" in text
    if fmt == "json":
        assert json.loads(text)["edges"][0]["target"] == "ADMIN"
    elif fmt == "mmd":
        assert name not in text
    else:
        assert 'e\\"ve' in text
