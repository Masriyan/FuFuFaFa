"""IAM analyzer and privilege graph, on hand-written account details."""

import json
import urllib.parse
from datetime import datetime, timezone

import pytest
from botocore.exceptions import ClientError

from src.scanners.iam_analyzer.analyzer import IAMAnalyzer
from src.scanners.iam_analyzer.conditions import evaluate
from src.scanners.iam_analyzer.graph import action_matches, resource_matches
from src.scanners.iam_analyzer.public import OUTSIDER, access, function_access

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


def analyze(users=(), roles=(), groups=(), policies=(), scps=None, **options):
    analyzer = IAMAnalyzer(**{"check_unused": False, **options})
    stats = analyzer.analyze_details(
        {
            "UserDetailList": list(users),
            "RoleDetailList": list(roles),
            "GroupDetailList": list(groups),
            "Policies": list(policies),
        },
        ACCOUNT,
        scps,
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


class TestConditionOperators:
    """A wrong direction of one operator turns a deny into an allow."""

    @pytest.mark.parametrize(
        "operator, value, expected",
        [
            ("StringEquals", "Eve", True),
            ("StringEquals", "eve", False),
            ("StringEquals", "E*", False),
            ("StringNotEquals", "Eve", False),
            ("StringNotEquals", "Bob", True),
            ("StringEqualsIgnoreCase", "eVE", True),
            ("StringNotEqualsIgnoreCase", "eVE", False),
            ("StringLike", "E?e", True),
            ("StringNotLike", "E*", False),
            ("StringNotLike", "B*", True),
            ("ArnEquals", "E*", True),
            ("ArnLike", "B*", False),
            ("ArnNotEquals", "E*", False),
            ("ArnNotLike", "B*", True),
            ("Bool", "eve", True),
            ("StringEqualsIfExists", "Bob", False),
            ("ForAnyValue:StringEquals", ["Bob", "Eve"], True),
            ("ForAllValues:StringLike", "B*", False),
            ("Null", "false", True),
            ("Null", "true", False),
            ("NumericEquals", "1", None),
            ("StringEquals", "${aws:userid}", False),
            ("StringLike", "${aws:userid}", None),
            ("StringLike", "${aws:username}", True),
        ],
    )
    def test_known_value(self, operator, value, expected):
        context = {"aws:username": "Eve"}
        if operator == "StringEquals" and value == "${aws:userid}":
            expected = None
        assert evaluate({operator: {"aws:UserName": value}}, context) is expected

    def test_unknown_key_and_broken_condition(self):
        assert evaluate({"Null": {"aws:MultiFactorAuthAge": "true"}}, {}) is None
        assert evaluate({"StringNotEquals": {"aws:SourceIp": "x"}}, {}) is None
        assert evaluate("text", {}) is None
        assert evaluate({"Bool": "text"}, {}) is None
        assert evaluate(None, {}) is True

    def test_not_action_and_not_resource(self):
        attach = "iam:AttachUserPolicy"
        for statement, possible in (
            ({"NotAction": "iam:CreatePolicyVersion", "Resource": "*"}, True),
            ({"NotAction": ["s3:*", "IAM:*"], "Resource": "*"}, False),
            ({"Action": attach, "NotResource": arn("user", "other")}, True),
            ({"Action": attach, "NotResource": arn("user", "ev*")}, False),
        ):
            assert bool(paths([user("eve", {"Effect": "Allow", **statement})])) is possible
        only_me = deny(attach)
        del only_me["Resource"]
        only_me["NotResource"] = arn("user", "eve")
        assert paths([user("eve", allow(attach), only_me)])
        only_me["NotResource"] = arn("user", "other")
        assert not paths([user("eve", allow(attach), only_me)])


class TestTrust:
    def test_wildcard_principals(self):
        for principal in ("*", {"AWS": "*"}, {"AWS": ["*"]}):
            found = rules(roles=[role("r", trusts(principal))])
            assert ("IAM-TRUST-WILDCARD", "critical") in found
        limited = trusts("*", Condition={"StringEquals": {"sts:ExternalId": "x"}})
        assert ("IAM-TRUST-WILDCARD", "medium") in rules(roles=[role("r", limited)])

    @pytest.mark.parametrize(
        "effect, condition, severity",
        [
            ("Allow", {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}, None),
            ("Allow", {"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-1/*"}}, None),
            ("Allow", {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}}, None),
            ("Allow", {"Bool": {"aws:SecureTransport": "true"}}, "critical"),
            # An attacker can give a role this name
            ("Allow", {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/ci"}}, "medium"),
            ("Deny", {"StringNotEquals": {"aws:PrincipalOrgID": "o-1"}}, None),
            ("Deny", {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-1"}}, None),
            ("Deny", {"Bool": {"aws:SecureTransport": "false"}}, "critical"),
            ("Deny", {"NotIpAddress": {"aws:SourceIp": "192.0.2.0/24"}}, "medium"),
        ],
    )
    def test_who_is_really_everyone(self, effect, condition, severity):
        statement = {**trusts("*", Condition=condition), "Effect": effect}
        trust = [statement] if effect == "Allow" else [trusts("*"), statement]
        found = dict(rules(roles=[role("r", trust)]))
        assert found.get("IAM-TRUST-WILDCARD") == severity

    @pytest.mark.parametrize(
        "condition, reported",
        [
            ({"Bool": {"aws:SecureTransport": "true"}}, True),
            ({"StringEquals": {"aws:PrincipalAccount": "999988887777"}}, True),
            ({"StringEquals": {"aws:PrincipalOrgID": "o-1"}}, False),
            ({"Bool": {"aws:MultiFactorAuthPresent": "true"}}, False),
            ({"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::999988887777:role/ci"}}, False),
        ],
    )
    def test_condition_must_limit_the_foreign_account(self, condition, reported):
        trust = trusts({"AWS": "arn:aws:iam::999988887777:root"}, Condition=condition)
        assert bool(rules(roles=[role("r", trust)])) is reported

    def test_deny_for_a_foreign_account(self):
        foreign = "arn:aws:iam::999988887777:root"
        outside = {"StringNotEquals": {"aws:PrincipalOrgID": "o-1"}}
        deny = {**trusts("*", Condition=outside), "Effect": "Deny"}
        assert rules(roles=[role("r", [trusts({"AWS": foreign}), deny])]) == set()
        other = {**trusts({"AWS": "arn:aws:iam::222222222222:root"}), "Effect": "Deny"}
        assert rules(roles=[role("r", [trusts({"AWS": foreign}), other])])

    @pytest.mark.parametrize(
        "host, reported",
        [
            ("token.actions.githubusercontent.com", True),
            ("token.actions.githubusercontent.com/my-enterprise", True),
            ("token.actions.githubusercontent.com.evil.test", False),
            ("mytoken.actions.githubusercontent.com", False),
            ("evil.test/token.actions.githubusercontent.com", False),
        ],
    )
    def test_github_provider_is_compared_as_a_host(self, host, reported):
        for partition in ("aws", "aws-us-gov"):
            principal = {"Federated": f"arn:{partition}:iam::{ACCOUNT}:oidc-provider/{host}"}
            found = rules(roles=[role("r", trusts(principal, "sts:AssumeRoleWithWebIdentity"))])
            assert bool(found) is reported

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

    def test_everyone_except_somebody_is_everyone(self):
        statement = {"Effect": "Allow", "NotPrincipal": {"AWS": arn("user", "x")}}
        statement["Action"] = "sts:AssumeRole"
        assert ("IAM-TRUST-WILDCARD", "critical") in rules(roles=[role("r", statement)])

    @pytest.mark.parametrize(
        "operator, subject, safe",
        [
            ("StringLike", "repo:org/*", True),
            ("StringEquals", "repo:org/app:ref:refs/heads/main", True),
            ("ForAnyValue:StringLike", ["repo:org/a:*", "repo:org/b:*"], True),
            ("StringLike", "repo:*/*:*", False),
            ("StringLike", "repo:my*", False),
            ("StringLike", ["repo:org/a:*", "*"], False),
            ("StringNotLike", "repo:evil/*", False),
            ("StringLikeIfExists", "repo:org/*", False),
        ],
    )
    def test_github_subjects(self, operator, subject, safe):
        host = "token.actions.githubusercontent.com"
        principal = {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/{host}"}
        condition = {operator: {f"{host}:sub": subject}}
        statement = trusts(principal, "sts:AssumeRoleWithWebIdentity", Condition=condition)
        found = rules(roles=[role("ci", statement)])
        assert found == (set() if safe else {("IAM-TRUST-GITHUB-OIDC", "critical")})


def group(name, *statements):
    return {"GroupName": name, "Arn": arn("group", name), "GroupPolicyList": inline(*statements)}


def policy(name, *versions):
    """The first version is the active one."""
    return {
        "Arn": arn("policy", name),
        "PolicyVersionList": [
            {"IsDefaultVersion": i == 0, "Document": {"Statement": v}}
            for i, v in enumerate(versions)
        ],
    }


def attached(name):
    return {"AttachedManagedPolicies": [{"PolicyArn": arn("policy", name), "PolicyName": name}]}


ROOT = {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}


class TestEscalationMethods:
    """Each method is tested with the permission that gives the path, and without it."""

    def test_join_an_administrator_group(self):
        groups = [group("admins", allow("*")), group("readers", allow("s3:Get*"))]
        eve = user("eve", allow("iam:AddUserToGroup", arn("group", "admins")))
        assert "join the group admins" in paths([eve], groups=groups)["eve"][1][0]
        eve = user("eve", allow("iam:AddUserToGroup", arn("group", "readers")))
        assert paths([eve], groups=groups) == {}

    @pytest.mark.parametrize("action", ["iam:PutRolePolicy", "iam:AttachRolePolicy"])
    def test_extend_a_role_that_it_can_assume(self, action):
        worker = role("worker", trusts(ROOT), allow("s3:ListBucket"))
        steps = [
            allow("sts:AssumeRole", arn("role", "worker")),
            allow(action, arn("role", "worker")),
        ]
        assert action in paths([user("eve", *steps)], [worker])["eve"][1][0]
        assert paths([user("eve", steps[1])], [worker]) == {}
        assert paths([user("eve", steps[0])], [worker]) == {}

    def test_activate_an_old_policy_version(self):
        eve = user("eve", allow("iam:SetDefaultPolicyVersion", arn("policy", "p")), **attached("p"))
        assert "eve" in paths([eve], policies=[policy("p", allow("s3:Get*"), allow("*"))])
        harmless = policy("p", allow("s3:Get*"), allow("s3:List*"))
        assert paths([eve], policies=[harmless]) == {}

    def test_policy_variables(self):
        own = f"arn:aws:iam::{ACCOUNT}:user/${{aws:username}}"
        assert "eve" in paths([user("eve", allow("iam:PutUserPolicy", own))])
        users = [user("root-ish", allow("*")), user("eve", allow("iam:CreateAccessKey", own))]
        assert paths(users) == {}  # only its own key

    def test_other_partitions(self):
        def move(entity):
            return json.loads(
                json.dumps(entity, default=str).replace("arn:aws:", "arn:aws-us-gov:")
            )

        admin = move(role("admin", trusts(ROOT), allow("*")))
        eve = move(user("eve", allow("sts:AssumeRole", arn("role", "admin"))))
        assert "eve" in paths([eve], [admin])


class TestConditions:
    def test_passed_to_service(self):
        actions = ["lambda:CreateFunction", "lambda:InvokeFunction"]

        def check(service):
            condition = {"StringEquals": {"iam:PassedToService": service}}
            eve = user("eve", allow(actions), allow("iam:PassRole", Condition=condition))
            return paths([eve], [ADMIN_ROLE])

        assert check("lambda.amazonaws.com")["eve"][0] == "critical"
        assert check("ec2.amazonaws.com") == {}

    def test_deny_that_depends_on_the_request(self):
        no_mfa = {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
        found = paths([user("eve", allow("iam:*"), deny("*", Condition=no_mfa))])
        assert found["eve"][0] == "high"

    def test_trust_policy_deny(self):
        statements = [trusts(ROOT), {**trusts({"AWS": arn("user", "eve")}), "Effect": "Deny"}]
        admin = role("admin", statements, allow("*"))
        users = [user(n, allow("sts:AssumeRole")) for n in ("eve", "bob")]
        assert set(paths(users, [admin])) == {"bob"}

    def test_condition_for_another_principal(self):
        condition = {"ArnEquals": {"aws:PrincipalArn": arn("user", "bob")}}
        admin = role("admin", trusts(ROOT, Condition=condition), allow("*"))
        users = [user(n, allow("sts:AssumeRole")) for n in ("eve", "bob")]
        assert paths(users, [admin]) == {"bob": ("critical", ["sts:AssumeRole"])}


class TestBoundary:
    LIMIT = {"PermissionsBoundary": {"PermissionsBoundaryArn": arn("policy", "limit")}}

    def test_boundary_limits_what_a_new_policy_can_give(self):
        limit = policy("limit", allow(["s3:*", "iam:PutUserPolicy"]))
        eve = user("eve", allow("iam:PutUserPolicy"), **self.LIMIT)
        assert paths([eve], policies=[limit]) == {}

    def test_boundary_that_can_be_deleted(self):
        actions = ["iam:PutUserPolicy", "iam:DeleteUserPermissionsBoundary"]
        eve = user("eve", allow(actions), **self.LIMIT)
        found = paths([eve], policies=[policy("limit", allow(["s3:*", *actions]))])
        assert "iam:DeleteUserPermissionsBoundary" in found["eve"][1][0]


class TestServiceControlPolicies:
    EVE = user("eve", allow("iam:PutUserPolicy"))

    def test_every_level_must_allow(self):
        assert "eve" in paths([self.EVE], scps=[[allow("*")], [allow("*")]])
        assert paths([self.EVE], scps=[[allow("*")], [allow("s3:*")]]) == {}
        assert paths([self.EVE], scps=[[allow("*"), deny("iam:Put*")]]) == {}


class Simulator:
    """Answers like iam:SimulatePrincipalPolicy."""

    def __init__(self, denied=(), missing=(), error=None):
        self.denied, self.missing, self.error = denied, missing, error

    def get_client(self, service, region=None):
        return self

    def simulate_principal_policy(self, ActionNames, **kwargs):
        if self.error:
            raise ClientError({"Error": {"Code": self.error}}, "SimulatePrincipalPolicy")
        action = ActionNames[0]
        decision = "implicitDeny" if action in self.denied else "allowed"
        missing = ["aws:SourceIp"] if action in self.missing else []
        return {"EvaluationResults": [{"EvalDecision": decision, "MissingContextValues": missing}]}


class TestSimulator:
    EVE = user("eve", allow(["iam:PutUserPolicy", "iam:AttachUserPolicy"]))

    def findings(self, **answers):
        analyzer, _ = analyze([self.EVE], validate=True, aws=Simulator(**answers))
        found = [f for f in analyzer.get_findings() if f.rule_id == "IAM-ESCALATION-PATH"]
        return found, analyzer

    def test_allowed(self):
        (finding,), _ = self.findings()
        assert finding.metadata["validation"] == "confirmed_by_simulator"
        assert finding.confidence == 0.95
        assert finding.evidence[0]["simulator"] == "allowed"

    def test_denied_step_is_replaced_by_another_one(self):
        (finding,), _ = self.findings(denied=["iam:AttachUserPolicy"])
        assert "iam:PutUserPolicy" in finding.description
        assert self.findings(denied=["iam:AttachUserPolicy", "iam:PutUserPolicy"])[0] == []

    def test_missing_context_and_errors_prove_nothing(self):
        actions = ["iam:AttachUserPolicy", "iam:PutUserPolicy"]
        (finding,), _ = self.findings(denied=actions, missing=actions)
        assert finding.metadata["validation"] == "potential"
        (finding,), analyzer = self.findings(error="AccessDenied")
        assert finding.metadata["validation"] == "potential"
        assert analyzer.create_result("", OLD).errors


def test_policy_documents_as_text():
    """boto3 decodes them. Other sources, such as saved files, may not."""
    document = {"Statement": allow("iam:AttachUserPolicy")}
    for text in (json.dumps(document), urllib.parse.quote(json.dumps(document))):
        eve = {**user("eve"), "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": text}]}
        assert paths([eve])


def test_missing_group_is_an_error():
    analyzer, _ = analyze([user("eve", GroupList=["gone"])])
    assert analyzer.create_result("", OLD).errors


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


class TestAccess:
    """The answer for somebody outside of the account."""

    UNKNOWN = {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}

    def access(self, *statements, actions=("s3:GetObject",)):
        return access([{"Principal": "*", **s} for s in statements], actions, OUTSIDER)

    def test_allow_and_deny(self):
        read, maybe = allow("s3:Get*"), allow("s3:GetObject", Condition=self.UNKNOWN)
        assert self.access(read) == "yes"
        assert self.access(allow("s3:PutObject")) is None
        assert self.access(maybe) == "conditional"
        # The order of the statements has no meaning
        assert self.access(read, maybe) == self.access(maybe, read) == "yes"
        for other in (deny("s3:*"), deny("s3:GetObject")):
            assert self.access(read, other) is None and self.access(other, read) is None
        assert self.access(read, deny("s3:PutObject")) == "yes"
        unsure = deny("s3:*", Condition=self.UNKNOWN)
        assert self.access(read, unsure) == self.access(unsure, read) == "conditional"
        assert self.access({**read, "Principal": {"AWS": ACCOUNT}}) is None

    def test_best_of_several_actions(self):
        both = ("s3:GetObject", "s3:ListBucket")
        maybe = allow("s3:GetObject", Condition=self.UNKNOWN)
        assert self.access(maybe, allow("s3:ListBucket"), actions=both) == "yes"
        assert self.access(allow("s3:*"), deny("s3:GetObject"), actions=both) == "yes"

    def test_function(self):
        everyone = {"Principal": "*"}
        call = {**allow("lambda:InvokeFunction"), **everyone}
        kind = {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}}
        url = {**allow("lambda:InvokeFunctionUrl", Condition=kind), **everyone}
        assert function_access([call]) == ("yes", False)
        assert function_access([url]) == ("yes", True)
        assert function_access([call, url]) == ("yes", False)
        assert function_access([{**call, "Condition": self.UNKNOWN}]) == ("conditional", False)
        assert function_access([]) == (None, False)


def test_policies_of_aws_cannot_be_changed():
    """In GovCloud and China their ARN starts differently."""
    for partition in ("aws", "aws-us-gov", "aws-cn"):
        for owner, possible in (("aws", False), (ACCOUNT, True)):
            policy_arn = f"arn:{partition}:iam::{owner}:policy/p"
            change = allow("iam:CreatePolicyVersion", f"arn:{partition}:iam::*:policy/*")
            eve = user(
                "eve",
                change,
                AttachedManagedPolicies=[{"PolicyName": "p", "PolicyArn": policy_arn}],
            )
            version = {"IsDefaultVersion": True, "Document": {"Statement": []}}
            policy = {"PolicyName": "p", "Arn": policy_arn, "PolicyVersionList": [version]}
            assert bool(paths([eve], policies=[policy])) is possible, policy_arn


def test_documents_that_are_missing_are_errors():
    missing = arn("policy", "gone")
    attached = [{"PolicyName": "gone", "PolicyArn": missing}]
    limit = {"PermissionsBoundaryArn": missing}
    for extra in ({"AttachedManagedPolicies": attached}, {"PermissionsBoundary": limit}):
        analyzer, _ = analyze([user("eve", allow("s3:*"), **extra)])
        result = analyzer.create_result("", OLD)
        assert "could not be read" in result.errors[0]["message"]


def test_trust_in_a_session_of_a_role():
    hop = allow("sts:AssumeRole")
    for who, possible in (("dev", True), ("other", False), ("de", False)):
        session = f"arn:aws:sts::{ACCOUNT}:assumed-role/{who}/build"
        admin = role("admin", trusts({"AWS": session}), allow("*"))
        dev = role("dev", trusts({"Service": "ec2.amazonaws.com"}), hop)
        assert ("dev" in paths(roles=[dev, admin])) is possible


def test_trust_deny_that_may_apply_makes_a_step_conditional():
    unknown = {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}
    trust = trusts({"AWS": ACCOUNT})
    maybe = {**trusts("*", Condition=unknown), "Effect": "Deny"}
    eve = user("eve", allow("sts:AssumeRole", arn("role", "admin")))
    certain = paths([eve], [role("admin", trust, allow("*"))])["eve"]
    unsure = paths([eve], [role("admin", [trust, maybe], allow("*"))])["eve"]
    assert certain[1] == unsure[1] and certain[0] != unsure[0]
