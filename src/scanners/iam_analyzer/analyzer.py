"""
IAM permission analyzer.

Reads all users, groups, roles and policies in one paginated call, then looks for
overly broad policies, risky trust relationships, escalation paths and unused roles.

An escalation path is "potential" when only this model has found it. With
``validate=True`` each step is also checked with the IAM policy simulator, which is
read-only: steps that it denies are dropped, and the others are marked as confirmed.
"""

import asyncio
import json
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Optional

from botocore.exceptions import BotoCoreError, ClientError

from src.core.exceptions import AWSError, FuFuFaFaError, IAMAnalysisError
from src.core.logger import ScanLogger
from src.scanners.base import BaseScanner, Finding, Severity
from src.scanners.iam_analyzer.conditions import as_list
from src.scanners.iam_analyzer.graph import (
    ADMIN,
    Check,
    Edge,
    IAMGraph,
    Principal,
    action_matches,
)
from src.scanners.iam_analyzer.public import ASSUME_ROLE, OUTSIDER, access, names_everyone
from src.utils.aws_boto_helper import AWSClient, error_code, error_kind

UNUSED_DAYS = 90

# Actions that let an identity gain permissions it was not given directly.
ESCALATION_ACTIONS = (
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    "iam:UpdateAssumeRolePolicy",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PutGroupPolicy",
    "iam:AddUserToGroup",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:PassRole",
    "lambda:UpdateFunctionCode",
    "ssm:SendCommand",
    "ssm:StartSession",
)

BROAD_SERVICES = ("iam", "sts", "s3", "ec2", "lambda", "kms", "secretsmanager", "organizations")


class IAMAnalyzer(BaseScanner):
    """Analyzes IAM entities and policies."""

    scanner_type = "iam"
    category = "identity"

    def __init__(
        self,
        profile: Optional[str] = None,
        check_escalation: bool = True,
        check_unused: bool = True,
        aws: Optional[AWSClient] = None,
        validate: bool = False,
    ):
        """
        Initialize the IAM analyzer.

        Args:
            profile: AWS profile name
            check_escalation: Search for privilege escalation paths
            check_unused: Report roles that were not used for 90 days
            aws: Client to use instead of a new one
            validate: Check each escalation step with the IAM policy simulator
        """
        super().__init__()
        self.validate = validate
        self.limitations: list[str] = []
        self._account_id = ""
        self._simulated: dict[Check, Optional[bool]] = {}
        self.profile = profile
        self.check_escalation = check_escalation
        self.check_unused = check_unused
        self.graph: Optional[IAMGraph] = None
        self._aws = aws
        self._log = ScanLogger("iam", "")

    @property
    def aws(self) -> AWSClient:
        """AWS client, created on first use."""
        if self._aws is None:
            self._aws = AWSClient(profile=self.profile)
        return self._aws

    async def scan(self, target: str = "") -> dict[str, Any]:
        """Analyze the account behind the configured credentials. ``target`` is not used."""
        return await asyncio.to_thread(self._analyze)

    async def analyze(self) -> dict[str, Any]:
        """Same as ``scan``."""
        return await self.scan()

    def _analyze(self) -> dict[str, Any]:
        started_at = datetime.now(timezone.utc)
        self.clear_findings()
        self._log = ScanLogger("iam", f"AWS IAM (profile: {self.profile or 'default'})")
        self._log.start()
        try:
            account_id = self.aws.get_account_id()
            details = self._fetch()
            scps, scp_status = self._fetch_scps(account_id)
            stats = self.analyze_details(details, account_id, scps)
            if scp_status == "not_readable":
                self.limitations.append(
                    "Service control policies could not be read. They can only remove "
                    "permissions, so some findings may not be possible in practice"
                )
        except FuFuFaFaError:
            raise
        except (ClientError, BotoCoreError) as e:
            raise AWSError(f"Cannot read IAM: {e}", service="iam") from e
        except Exception as e:
            raise IAMAnalysisError(f"IAM analysis failed: {type(e).__name__}: {e}") from e
        result = self.create_result(
            target=f"AWS IAM {account_id}",
            started_at=started_at,
            metadata={
                "account_id": account_id,
                **stats,
                "checks": [
                    "policies",
                    *(["escalation"] if self.check_escalation else []),
                    *(["unused"] if self.check_unused else []),
                ],
                "service_control_policies": scp_status,
                "limitations": self.limitations,
            },
        )
        self._log.end(result.total_findings, len(result.errors))
        return result.to_dict()

    def _fetch(self) -> dict[str, list[dict[str, Any]]]:
        iam = self.aws.get_client("iam")
        keys = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")
        details: dict[str, list[dict[str, Any]]] = {k: [] for k in keys}
        for page in iam.get_paginator("get_account_authorization_details").paginate():
            for key in keys:
                details[key].extend(page.get(key, []))
        return details

    def _fetch_scps(self, account_id: str) -> tuple[list[list[dict[str, Any]]], str]:
        """
        Service control policies from the account up to the root of the organization.

        Only the management account and delegated administrators may read them.
        Returns one list of statements per level, and a status for the report.
        """
        client = self.aws.get_client("organizations")
        try:
            organization = client.describe_organization()["Organization"]
            if organization.get("MasterAccountId") == account_id:
                return [], "not_applicable_to_management_account"
            levels, target = [], account_id
            while True:
                statements: list[dict[str, Any]] = []
                for item in self.aws.paginate(
                    client,
                    "list_policies_for_target",
                    "Policies",
                    TargetId=target,
                    Filter="SERVICE_CONTROL_POLICY",
                ):
                    policy = client.describe_policy(PolicyId=item["Id"])["Policy"]
                    statements += _statements(json.loads(policy["Content"]))
                if statements:  # none at all means that SCPs are switched off
                    levels.append(statements)
                if target.startswith("r-"):
                    return levels, "evaluated"
                target = client.list_parents(ChildId=target)["Parents"][0]["Id"]
        except (ClientError, BotoCoreError, KeyError, IndexError, ValueError) as e:
            if error_code(e) == "AWSOrganizationsNotInUseException":
                return [], "not_in_an_organization"
            # Most accounts are not allowed to read them. Anything else may work next time.
            if error_kind(e) != "access_denied":
                self.add_error("iam", f"service control policies: {error_code(e)}", error_kind(e))
            return [], "not_readable"

    def analyze_details(
        self,
        details: dict[str, list[dict[str, Any]]],
        account_id: str,
        scps: Optional[list[list[dict[str, Any]]]] = None,
    ) -> dict[str, int]:
        """
        Analyze the output of get_account_authorization_details.

        No network access, unless ``validate`` is set.
        """
        self._account_id = account_id
        self.limitations = []
        managed: dict[str, list[dict[str, Any]]] = {}
        other_versions: dict[str, list[list[dict[str, Any]]]] = {}
        for policy in details["Policies"]:
            for version in policy.get("PolicyVersionList", []):
                if version.get("IsDefaultVersion"):
                    managed[policy["Arn"]] = _statements(version.get("Document"))
                else:
                    other_versions.setdefault(policy["Arn"], []).append(
                        _statements(version.get("Document"))
                    )

        attached_to: dict[str, list[str]] = {}
        policies: dict[str, tuple[str, list[dict[str, Any]]]] = {}

        def collect(entity: dict[str, Any], inline_key: str, name: str) -> list[dict[str, Any]]:
            """Register the policies of an entity and return all their statements."""
            result = []
            for item in entity.get("AttachedManagedPolicies", []):
                arn = item["PolicyArn"]
                if arn not in managed:
                    self.add_error("iam", "A managed policy document could not be read")
                    continue
                policies[arn] = (item["PolicyName"], managed[arn])
                attached_to.setdefault(arn, []).append(name)
                result += managed[arn]
            for item in entity.get(inline_key, []):
                key = f"{entity['Arn']}#{item['PolicyName']}"
                policies[key] = (item["PolicyName"], _statements(item["PolicyDocument"]))
                attached_to.setdefault(key, []).append(name)
                result += policies[key][1]
            return result

        groups = {}
        for group in details["GroupDetailList"]:
            statements = collect(group, "GroupPolicyList", f"group {group['GroupName']}")
            groups[group["GroupName"]] = (group, statements)

        principals = []
        for user in details["UserDetailList"]:
            principal = Principal(
                user["Arn"],
                user["UserName"],
                "user",
                collect(user, "UserPolicyList", f"user {user['UserName']}"),
                self._boundary(user, managed),
                managed_policies=_customer_managed(user),
                scps=scps or [],
            )
            for name in user.get("GroupList", []):
                if name not in groups:
                    self.add_error("iam", "A group of a user could not be read")
                    continue
                group, statements = groups[name]
                principal.statements = principal.statements + statements
                principal.groups.append(group["Arn"])
                principal.managed_policies += _customer_managed(group)
            principals.append(principal)

        roles = [
            r
            for r in details["RoleDetailList"]
            if not r.get("Path", "").startswith("/aws-service-role/")
        ]
        for role in roles:
            trust = _statements(role.get("AssumeRolePolicyDocument"))
            principals.append(
                Principal(
                    role["Arn"],
                    role["RoleName"],
                    "role",
                    collect(role, "RolePolicyList", f"role {role['RoleName']}"),
                    self._boundary(role, managed),
                    trust,
                    managed_policies=_customer_managed(role),
                    scps=scps or [],
                )
            )
            self._check_trust(role, trust, account_id)
            if self.check_unused:
                self._check_unused_role(role)

        for key, (name, statements) in policies.items():
            self._check_policy(key, name, statements, attached_to[key])

        paths = 0
        self.graph = IAMGraph(
            principals,
            account_id,
            {group["Arn"]: statements for group, statements in groups.values()},
            other_versions,
        )
        unresolved = sorted(self.graph.unresolved())
        if unresolved:
            self.limitations.append(
                "Conditions on these keys depend on the request and were not decided: "
                + ", ".join(unresolved)
            )
        if self.check_escalation:
            paths = self._report_paths(self.graph)
        return {
            "users_analyzed": len(details["UserDetailList"]),
            "groups_analyzed": len(groups),
            "roles_analyzed": len(roles),
            "policies_analyzed": len(policies),
            "administrators": len(self.graph.admins),
            "escalation_paths": paths,
        }

    def _boundary(
        self, entity: dict[str, Any], managed: dict[str, list[dict[str, Any]]]
    ) -> Optional[list[dict[str, Any]]]:
        arn = entity.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
        if not arn:
            return None
        if arn not in managed:
            self.add_error("iam", "A permissions boundary could not be read and was ignored")
            return None
        return managed[arn]

    def _add(
        self,
        rule_id: str,
        severity: Severity,
        title: str,
        description: str,
        resource: str,
        kind: str,
        arn: str,
        suggestion: str,
        confidence: float = 1.0,
        evidence: Optional[list[dict[str, Any]]] = None,
        **metadata: Any,
    ) -> None:
        self.add_finding(
            Finding(
                rule_id=rule_id,
                severity=severity,
                title=title,
                description=description,
                resource_id=resource,
                resource_type=kind,
                resource_arn=arn,
                suggestion=suggestion,
                metadata=metadata,
                confidence=confidence,
                account_id=self._account_id,
                evidence=evidence
                or [{"source": "iam:GetAccountAuthorizationDetails", "resource": arn}],
            )
        )
        if severity in (Severity.CRITICAL, Severity.HIGH):
            self._log.finding(severity.value, title, resource)

    # -- policies ------------------------------------------------------------------

    def _check_policy(
        self, key: str, name: str, statements: list[dict[str, Any]], used_by: list[str]
    ) -> None:
        kind = "AWS::IAM::Policy"
        users = f"Used by {', '.join(used_by[:5])}" + (
            f" and {len(used_by) - 5} more" if len(used_by) > 5 else ""
        )
        risky: set[str] = set()
        for statement in statements:
            if statement.get("Effect") != "Allow":
                continue
            everywhere = "*" in as_list(statement.get("Resource"))
            actions = [str(a) for a in as_list(statement.get("Action"))]
            limited = bool(statement.get("Condition"))
            if "NotAction" in statement or "NotResource" in statement:
                self._add(
                    "IAM-NOT-ACTION-USED",
                    Severity.MEDIUM,
                    "Policy Allows Everything Except a List",
                    f"Policy {name} combines Allow with NotAction or NotResource. {users}",
                    name,
                    kind,
                    key,
                    "List the allowed actions and resources instead",
                )
            if everywhere and any(a in ("*", "*:*") for a in actions):
                self._add(
                    "IAM-ADMIN-POLICY",
                    Severity.MEDIUM if limited else Severity.HIGH,
                    "Policy Gives Full Administrator Access",
                    f"Policy {name} allows all actions on all resources. {users}",
                    name,
                    kind,
                    key,
                    "Grant only the actions that are needed",
                    used_by=used_by,
                )
                continue  # everything below is included in this
            broad = [s for s in BROAD_SERVICES if f"{s}:*" in [a.lower() for a in actions]]
            if everywhere and broad:
                self._add(
                    "IAM-OVERLY-PERMISSIVE",
                    Severity.HIGH if "iam" in broad else Severity.MEDIUM,
                    "Overly Permissive IAM Policy",
                    f"Policy {name} allows every action of {', '.join(broad)} on all resources. "
                    f"{users}",
                    name,
                    kind,
                    key,
                    "Grant only the actions and resources needed",
                    services=broad,
                    discriminator=",".join(broad),
                )
            if everywhere and not limited:
                risky |= {
                    e for e in ESCALATION_ACTIONS if any(action_matches(a, e) for a in actions)
                }
        if risky:
            self._add(
                "IAM-ESCALATION-RISK",
                Severity.MEDIUM,
                "Policy Allows Privilege Escalation Actions",
                f"Policy {name} allows on all resources: {', '.join(sorted(risky))}. {users}",
                name,
                kind,
                key,
                "Limit these actions to named resources, or add conditions",
                actions=sorted(risky),
            )

    # -- trust policies --------------------------------------------------------------

    def _check_trust(
        self, role: dict[str, Any], statements: list[dict[str, Any]], account_id: str
    ) -> None:
        name, arn, kind = role["RoleName"], role["Arn"], "AWS::IAM::Role"
        public = access(statements, ASSUME_ROLE, OUTSIDER)
        if public:
            self._add(
                "IAM-TRUST-WILDCARD",
                Severity.CRITICAL if public == "yes" else Severity.MEDIUM,
                "Role Trusts Every AWS Account",
                f"Any AWS principal can assume role {name}"
                + (" if a condition is met" if public == "conditional" else ""),
                name,
                kind,
                arn,
                "Name the trusted accounts or roles in the trust policy",
            )
        foreign = sorted(_unlimited_accounts(statements) - {account_id})
        if foreign:
            self._add(
                "IAM-CROSS-ACCOUNT-NO-CONDITION",
                Severity.MEDIUM,
                "Cross-Account Trust Without Conditions",
                f"Role {name} trusts account {', '.join(foreign)} without a condition "
                "that limits the caller",
                name,
                kind,
                arn,
                "Require an ExternalId or an organization ID",
                external_accounts=foreign,
            )
        for statement in statements:
            principal = statement.get("Principal")
            if statement.get("Effect") != "Allow" or not isinstance(principal, dict):
                continue
            providers = [str(p) for p in as_list(principal.get("Federated"))]
            if any(map(_is_github, providers)) and not _limits_github(statement.get("Condition")):
                self._add(
                    "IAM-TRUST-GITHUB-OIDC",
                    Severity.CRITICAL,
                    "Role Trusts Every GitHub Repository",
                    f"Role {name} trusts GitHub Actions without limiting the repository",
                    name,
                    kind,
                    arn,
                    "Add a condition on the sub claim, such as repo:ORG/REPO:*",
                )

    def _check_unused_role(self, role: dict[str, Any]) -> None:
        last = role.get("RoleLastUsed", {}).get("LastUsedDate")
        days = (datetime.now(timezone.utc) - (last or role["CreateDate"])).days
        if days > UNUSED_DAYS:
            name = role["RoleName"]
            self._add(
                "IAM-UNUSED-ROLE",
                Severity.LOW,
                "IAM Role Not Used",
                f"Role {name} "
                + (
                    f"was last used {days} days ago"
                    if last
                    else f"was created {days} days ago and has no recorded use"
                ),
                name,
                "AWS::IAM::Role",
                role["Arn"],
                "Delete the role if nobody needs it",
                idle_days=days,
            )

    # -- escalation --------------------------------------------------------------------

    def _report_paths(self, graph: IAMGraph) -> int:
        count = 0
        for start_arn in graph.edges:
            path = graph.find_path(start_arn)
            while path and self.validate:
                denied = [e for e in path if self._confirmed(e) is False]
                if not denied:
                    break
                graph.rejected.update(denied)
                path = graph.find_path(start_arn)
            if path:
                count += 1
                self._report_path(graph, path)
        return count

    def _report_path(self, graph: IAMGraph, path: list[Edge]) -> None:
        start = graph.principals[path[0].source]
        conditional = any(e.conditional for e in path)
        confirmed = self.validate and all(self._confirmed(e) for e in path)
        steps = [start.name]
        for edge in path:
            target = (
                "administrator access"
                if edge.target == ADMIN
                else graph.principals[edge.target].name
            )
            steps.append(f"{target} ({edge.method})")
        note = ""
        if conditional:
            note = ". One step depends on a condition that was not evaluated"
        elif confirmed:
            note = ". The IAM policy simulator allows every step"
        self._add(
            "IAM-ESCALATION-PATH",
            Severity.HIGH if conditional else Severity.CRITICAL,
            "Privilege Escalation Path to Administrator",
            " -> ".join(steps) + note,
            start.name,
            f"AWS::IAM::{start.kind.title()}",
            start.arn,
            "Remove or restrict the permission used in the first step",
            confidence=0.95 if confirmed else 0.5 if conditional else 0.8,
            evidence=[
                {
                    "source": f"iam:GetAccountAuthorizationDetails, {check.basis}",
                    "identity": check.principal,
                    "action": check.action,
                    "resource": check.resource,
                    "allowed": check.answer,
                    "simulator": {True: "allowed", False: "denied", None: "not confirmed"}[
                        self._simulated.get(check)
                    ],
                }
                for edge in path
                for check in edge.checks
            ],
            path=[{"from": e.source, "to": e.target, "method": e.method} for e in path],
            validation="confirmed_by_simulator" if confirmed else "potential",
        )

    def _confirmed(self, edge: Edge) -> Optional[bool]:
        """True, False, or None when the simulator cannot tell."""
        # Trust policies are evaluated by the graph only: the simulator does not read them.
        answers = [self._simulate(c) for c in edge.checks if c.basis == "identity policy"]
        if False in answers:
            return False
        return None if None in answers else True

    def _simulate(self, check: Check) -> Optional[bool]:
        if check in self._simulated:
            return self._simulated[check]
        answer: Optional[bool] = None
        try:
            result = self.aws.get_client("iam").simulate_principal_policy(
                PolicySourceArn=check.principal,
                ActionNames=[check.action],
                ResourceArns=[check.resource],
                ContextEntries=[
                    {"ContextKeyName": k, "ContextKeyValues": [v], "ContextKeyType": "string"}
                    for k, v in check.context
                ],
            )["EvaluationResults"][0]
            allowed = result["EvalDecision"] == "allowed"
            # Without the context values a condition fails, which proves nothing.
            answer = None if not allowed and result.get("MissingContextValues") else allowed
        except (ClientError, BotoCoreError) as e:
            code = (
                e.response.get("Error", {}).get("Code", "ClientError")
                if isinstance(e, ClientError)
                else type(e).__name__
            )
            self.add_error("iam", f"policy simulator: {code}")
        self._simulated[check] = answer
        return answer


def _statements(document: Any) -> list[dict[str, Any]]:
    """Statements of a policy document. boto3 decodes it, other sources may not."""
    if isinstance(document, str):
        document = json.loads(urllib.parse.unquote(document))
    if not isinstance(document, dict):
        return []
    return [s for s in as_list(document.get("Statement")) if isinstance(s, dict)]


def _customer_managed(entity: dict[str, Any]) -> list[str]:
    arns = [p["PolicyArn"] for p in entity.get("AttachedManagedPolicies", [])]
    return [a for a in arns if ":iam::aws:" not in a]  # every partition


def _account_of(principal: str) -> str:
    """The account in a principal of a trust policy, or an empty string."""
    account = principal.split(":")[4] if principal.count(":") >= 5 else principal
    return account if account.isdigit() else ""


def _unlimited_accounts(statements: list[dict[str, Any]]) -> set[str]:
    """Accounts that may assume a role without a condition that limits the caller."""
    result = set()
    for statement in statements:
        principal = statement.get("Principal")
        if statement.get("Effect") != "Allow" or not isinstance(principal, dict):
            continue
        for named in map(str, as_list(principal.get("AWS"))):
            account = _account_of(named)
            if not account:
                continue
            context = {
                "aws:principalaccount": account,
                "aws:principalisawsservice": "false",
                "aws:securetransport": "true",
            }
            if named.startswith("arn:") and not named.endswith(":root"):
                context["aws:principalarn"] = named

            def concerns(other: dict[str, Any], named: str = named, account: str = account) -> bool:
                names = other.get("Principal")
                listed = as_list(names.get("AWS")) if isinstance(names, dict) else []
                whole = [
                    n for n in listed if str(n) == account or str(n).endswith(f"{account}:root")
                ]
                return named in listed or bool(whole) or names_everyone(other)

            if access(statements, ASSUME_ROLE, context, concerns) == "yes":
                result.add(account)
    return result


def _is_github(provider: str) -> bool:
    """The provider of GitHub Actions, not one whose name only contains that name."""
    host = provider.partition("oidc-provider/")[2].split("/")[0]
    return host.lower() == "token.actions.githubusercontent.com"


_GITHUB = "token.actions.githubusercontent.com:"


def _limits_github(condition: Any) -> bool:
    """
    Does the condition limit GitHub Actions to known repositories or owners?

    "repo:my*" does not: anyone can register an owner whose name starts like that.
    """
    if not isinstance(condition, dict):
        return False
    for operator, block in condition.items():
        kind = str(operator).lower().removeprefix("foranyvalue:")
        # With IfExists, ForAllValues or a negation, a token without the value passes.
        if kind not in ("stringequals", "stringlike", "stringequalsignorecase"):
            continue
        for key, values in block.items() if isinstance(block, dict) else ():
            name = str(key).lower()
            texts = [str(v) for v in as_list(values)]
            if kind != "stringlike" and not any(c in t for t in texts for c in "*?"):
                fixed = True
            else:
                owners = [t.removeprefix("repo:").split("/")[0] for t in texts]
                fixed = all(
                    "/" in t and not any(c in o for c in "*?") for t, o in zip(texts, owners)
                )
            if texts and fixed and name.startswith(_GITHUB):
                claim = name.removeprefix(_GITHUB)
                if claim == "sub" or claim.startswith("repository"):
                    return True
    return False
