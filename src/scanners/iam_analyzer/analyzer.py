"""
IAM permission analyzer.

Reads all users, groups, roles and policies in one paginated call, then looks for
overly broad policies, risky trust relationships, escalation paths and unused roles.
"""

import asyncio
from datetime import datetime, timezone
from typing import Any, Optional

from botocore.exceptions import BotoCoreError, ClientError

from src.core.exceptions import AWSError, FuFuFaFaError, IAMAnalysisError
from src.core.logger import ScanLogger
from src.scanners.base import BaseScanner, Finding, Severity
from src.scanners.iam_analyzer.graph import ADMIN, IAMGraph, Principal, action_matches, as_list
from src.utils.aws_boto_helper import AWSClient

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

    def __init__(
        self,
        profile: Optional[str] = None,
        check_escalation: bool = True,
        check_unused: bool = True,
        aws: Optional[AWSClient] = None,
    ):
        """
        Initialize the IAM analyzer.

        Args:
            profile: AWS profile name
            check_escalation: Search for privilege escalation paths
            check_unused: Report roles that were not used for 90 days
            aws: Client to use instead of a new one
        """
        super().__init__()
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
            stats = self.analyze_details(details, account_id)
        except FuFuFaFaError:
            raise
        except (ClientError, BotoCoreError) as e:
            raise AWSError(f"Cannot read IAM: {e}", service="iam") from e
        except Exception as e:
            raise IAMAnalysisError(f"IAM analysis failed: {type(e).__name__}: {e}") from e
        result = self.create_result(
            target=f"AWS IAM {account_id}",
            started_at=started_at,
            metadata={"account_id": account_id, **stats},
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

    def analyze_details(
        self, details: dict[str, list[dict[str, Any]]], account_id: str
    ) -> dict[str, int]:
        """Analyze the output of get_account_authorization_details. No network access."""
        managed: dict[str, list[dict[str, Any]]] = {}
        for policy in details["Policies"]:
            for version in policy.get("PolicyVersionList", []):
                if version.get("IsDefaultVersion"):
                    managed[policy["Arn"]] = _statements(version.get("Document"))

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
            )
            for name in user.get("GroupList", []):
                if name in groups:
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
                )
            )
            self._check_trust(role, trust, account_id)
            if self.check_unused:
                self._check_unused_role(role)

        for key, (name, statements) in policies.items():
            self._check_policy(key, name, statements, attached_to[key])

        paths = 0
        self.graph = IAMGraph(principals, account_id)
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
        for statement in statements:
            if statement.get("Effect") != "Allow":
                continue
            principal = statement.get("Principal")
            condition = statement.get("Condition")
            mapping = principal if isinstance(principal, dict) else {"AWS": principal}
            names = [str(p) for p in as_list(mapping.get("AWS"))]
            if "*" in names:
                self._add(
                    "IAM-TRUST-WILDCARD",
                    Severity.MEDIUM if condition else Severity.CRITICAL,
                    "Role Trusts Every AWS Account",
                    f"Any AWS principal can assume role {name}"
                    + (" if the condition is met" if condition else ""),
                    name,
                    kind,
                    arn,
                    "Name the trusted accounts or roles in the trust policy",
                )
            accounts = {
                p.split(":")[4] if p.startswith("arn:") and p.count(":") >= 5 else p for p in names
            }
            foreign = sorted(a for a in accounts if a.isdigit() and a != account_id)
            if foreign and not condition:
                self._add(
                    "IAM-CROSS-ACCOUNT-NO-CONDITION",
                    Severity.MEDIUM,
                    "Cross-Account Trust Without Conditions",
                    f"Role {name} trusts account {', '.join(foreign)} without a condition",
                    name,
                    kind,
                    arn,
                    "Require an ExternalId or an organization ID",
                    external_accounts=foreign,
                )
            providers = [str(p) for p in as_list(mapping.get("Federated"))]
            if any("token.actions.githubusercontent.com" in p for p in providers):
                subjects = _condition_values(condition, "token.actions.githubusercontent.com:sub")
                if not subjects or any(s in ("*", "repo:*") for s in subjects):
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
        paths = graph.find_paths()
        for path in paths:
            start = graph.principals[path[0].source]
            conditional = any(e.conditional for e in path)
            steps = [start.name]
            for edge in path:
                target = (
                    "administrator access"
                    if edge.target == ADMIN
                    else graph.principals[edge.target].name
                )
                steps.append(f"{target} ({edge.method})")
            self._add(
                "IAM-ESCALATION-PATH",
                Severity.HIGH if conditional else Severity.CRITICAL,
                "Privilege Escalation Path to Administrator",
                " -> ".join(steps)
                + (
                    ". One step depends on a condition that was not evaluated"
                    if conditional
                    else ""
                ),
                start.name,
                f"AWS::IAM::{start.kind.title()}",
                start.arn,
                "Remove or restrict the permission used in the first step",
                path=[{"from": e.source, "to": e.target, "method": e.method} for e in path],
            )
        return len(paths)


def _statements(document: Any) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        return []
    return [s for s in as_list(document.get("Statement")) if isinstance(s, dict)]


def _customer_managed(entity: dict[str, Any]) -> list[str]:
    arns = [p["PolicyArn"] for p in entity.get("AttachedManagedPolicies", [])]
    return [a for a in arns if not a.startswith("arn:aws:iam::aws:")]


def _condition_values(condition: Any, key: str) -> list[str]:
    if not isinstance(condition, dict):
        return []
    return [
        str(value)
        for block in condition.values()
        if isinstance(block, dict)
        for name, values in block.items()
        if name.lower() == key
        for value in as_list(values)
    ]
