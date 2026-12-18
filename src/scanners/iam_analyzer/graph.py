"""
IAM privilege graph.

Nodes are users and roles, plus the pseudo node ADMIN. An edge says "this identity
can become that one". A path from a normal identity to an administrator is a
privilege escalation path.

Evaluated: identity policies including groups, explicit deny, permissions boundaries,
service control policies when they could be read, trust policies, policy variables,
and conditions on keys that follow from the policies. An answer that depends on
anything else (source address, MFA, tags) is "conditional".

This is a model, not the AWS policy engine. A path is potential until the IAM policy
simulator has confirmed it, see ``IAMAnalyzer``. Session policies are not part of an
account's configuration, so they cannot be read.
"""

import json
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Optional

from src.scanners.iam_analyzer.conditions import (
    all3,
    any3,
    as_list,
    evaluate,
    glob,
    match_text,
    unknown_keys,
)

ADMIN = "ADMIN"
ALLOW_ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}

Statement = dict[str, Any]


def action_matches(pattern: str, action: str) -> bool:
    """IAM action match. Actions ignore case."""
    return bool(glob(pattern.lower()).match(action.lower()))


def resource_matches(pattern: str, resource: str) -> bool:
    """IAM resource match. ARNs are case-sensitive."""
    return bool(glob(pattern).match(resource))


def covers_action(statement: Statement, action: str) -> bool:
    """Does the Action or NotAction element include this action?"""
    if "NotAction" in statement:
        return not any(action_matches(str(a), action) for a in as_list(statement["NotAction"]))
    return any(action_matches(str(a), action) for a in as_list(statement.get("Action")))


def _covers_resource(
    statement: Statement, resource: str, context: dict[str, str]
) -> Optional[bool]:
    if "NotResource" in statement:
        answer = any3(
            [match_text(str(r), resource, context) for r in as_list(statement["NotResource"])]
        )
        return None if answer is None else not answer
    return any3([match_text(str(r), resource, context) for r in as_list(statement.get("Resource"))])


def decide(
    statements: Iterable[Statement],
    action: str,
    resource: str,
    context: dict[str, str],
    trust_unknown_deny: bool = False,
) -> Optional[str]:
    """
    Evaluate one policy layer. Returns "yes", "conditional" or None for denied.

    ``trust_unknown_deny`` ignores a deny that may or may not apply.
    """
    answer, doubt = None, False
    for statement in statements:
        if not covers_action(statement, action):
            continue
        applies = all3(
            [
                _covers_resource(statement, resource, context),
                evaluate(statement.get("Condition"), context),
            ]
        )
        if applies is False:
            continue
        if statement.get("Effect") == "Deny":
            if applies:
                return None
            doubt = True
        elif statement.get("Effect") == "Allow" and answer != "yes":
            answer = "yes" if applies else "conditional"
    return "conditional" if answer == "yes" and doubt and not trust_unknown_deny else answer


def combine(answers: Iterable[Optional[str]]) -> Optional[str]:
    """Every layer must allow."""
    items = list(answers)
    if None in items:
        return None
    return "conditional" if "conditional" in items else "yes"


@dataclass
class Principal:
    """A user or role with everything that decides its permissions."""

    arn: str
    name: str
    kind: str  # "user" or "role"
    statements: list[Statement] = field(default_factory=list)
    boundary: Optional[list[Statement]] = None
    trust: list[Statement] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)  # group ARNs
    managed_policies: list[str] = field(default_factory=list)  # customer managed, by ARN
    # Service control policies: one list of statements per level of the organization
    scps: list[list[Statement]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.account = self.arn.split(":")[4] if self.arn.count(":") >= 5 else ""
        self.partition = self.arn.split(":")[1] if self.arn.count(":") >= 5 else "aws"
        self.context = {
            "aws:principalarn": self.arn,
            "aws:principalaccount": self.account,
            "aws:principaltype": "User" if self.kind == "user" else "AssumedRole",
            "aws:principalisawsservice": "false",
            "aws:resourceaccount": self.account,
            "aws:securetransport": "true",  # the caller decides this, so it is no obstacle
        }
        if self.kind == "user":
            self.context["aws:username"] = self.name
        self._possible: dict[str, bool] = {}

    def allows(self, action: str, resource: str, **context: str) -> Optional[str]:
        """Return "yes", "conditional" or None. ``context`` adds condition keys."""
        return self._layers(action, resource, {**self.context, **context}, False)

    def _layers(
        self, action: str, resource: str, context: dict[str, str], trusting: bool
    ) -> Optional[str]:
        layers = [self.statements, *self.scps]
        if self.boundary is not None:
            layers.append(self.boundary)
        answers = []
        for layer in layers:
            answers.append(decide(layer, action, resource, context, trusting))
            if answers[-1] is None:
                return None
        return combine(answers)

    def accepts_grant(self, action: str, resource: str) -> Optional[str]:
        """
        Can a trust policy that names this identity give it the action on its own?

        Explicit denies and service control policies still apply. A permissions boundary
        limits such a grant for roles, but not for users.
        """
        layers = [[ALLOW_ALL, *self.statements], *self.scps]
        if self.boundary is not None:
            layers.append(self.boundary if self.kind == "role" else [ALLOW_ALL, *self.boundary])
        return combine(decide(layer, action, resource, self.context) for layer in layers)

    def may_use(self, action: str) -> bool:
        """False when no statement can ever allow the action. Cheap, and cached."""
        if action not in self._possible:
            self._possible[action] = any(
                s.get("Effect") == "Allow" and covers_action(s, action) for s in self.statements
            )
        return self._possible[action]

    @property
    def is_admin(self) -> bool:
        """
        True for unrestricted access. The probe names exist in no real policy.

        A deny that depends on the request, such as "deny without MFA", does not make an
        administrator harmless, so it is ignored here.
        """
        probes = (
            ("fufufafa:Probe", "arn:aws:fufufafa:::probe"),
            ("iam:CreatePolicyVersion", "arn:aws:iam::000000000000:policy/probe"),
        )
        return all(self._layers(a, r, self.context, True) == "yes" for a, r in probes)

    def with_statements(self, *extra: Statement) -> "Principal":
        """The same identity with more permissions."""
        return replace(self, statements=[*self.statements, *extra])


@dataclass(frozen=True)
class Check:
    """One permission that an edge needs: the evidence for it."""

    principal: str
    action: str
    resource: str
    answer: str  # "yes" or "conditional"
    basis: str = "identity policy"  # or "trust policy"
    context: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Edge:
    """One escalation step."""

    source: str
    target: str
    method: str
    conditional: bool
    checks: tuple[Check, ...] = ()


# Passing a role to a service runs code or templates with that role.
PASS_ROLE_METHODS = {
    "ec2.amazonaws.com": ["ec2:RunInstances"],
    "lambda.amazonaws.com": ["lambda:CreateFunction", "lambda:InvokeFunction"],
    "cloudformation.amazonaws.com": ["cloudformation:CreateStack"],
    "codebuild.amazonaws.com": ["codebuild:CreateProject", "codebuild:StartBuild"],
    "ecs-tasks.amazonaws.com": ["ecs:RegisterTaskDefinition", "ecs:RunTask"],
    "glue.amazonaws.com": ["glue:CreateJob", "glue:StartJobRun"],
    "datapipeline.amazonaws.com": [
        "datapipeline:CreatePipeline",
        "datapipeline:PutPipelineDefinition",
        "datapipeline:ActivatePipeline",
    ],
    "bedrock-agentcore.amazonaws.com": [
        "bedrock-agentcore:CreateCodeInterpreter",
        "bedrock-agentcore:StartCodeInterpreterSession",
        "bedrock-agentcore:InvokeCodeInterpreter",
    ],
    "sagemaker.amazonaws.com": [
        "sagemaker:CreateNotebookInstance",
        "sagemaker:CreatePresignedNotebookInstanceUrl",
    ],
}

USER_TAKEOVER = {
    "iam:CreateAccessKey": "create an access key for the user",
    "iam:CreateLoginProfile": "set a console password for the user",
    "iam:UpdateLoginProfile": "change the console password of the user",
}


class IAMGraph:
    """Builds the edges and finds escalation paths."""

    def __init__(
        self,
        principals: list[Principal],
        account_id: str,
        groups: Optional[dict[str, list[Statement]]] = None,
        policy_versions: Optional[dict[str, list[list[Statement]]]] = None,
    ):
        """
        Args:
            principals: Users and roles
            account_id: The account they belong to
            groups: Statements of every group, by ARN
            policy_versions: Statements of the versions that are not the default, by policy ARN
        """
        self.principals = {p.arn: p for p in principals}
        self.account_id = account_id
        self.groups = groups or {}
        self.policy_versions = policy_versions or {}
        self.admins = {p.arn for p in principals if p.is_admin}
        self.rejected: set[Edge] = set()
        self._open_roles, self._named_by = self._index_trust()
        self.edges: dict[str, list[Edge]] = {}
        for principal in principals:
            if principal.arn not in self.admins:
                self.edges[principal.arn] = self._edges_from(principal)

    def _index_trust(self) -> tuple[list[Principal], dict[str, list[Principal]]]:
        """Roles that anyone may assume, and roles by the identity that they name."""
        everyone: list[Principal] = []
        named: dict[str, list[Principal]] = {}
        for role in self.principals.values():
            for statement in role.trust:
                if statement.get("Effect") != "Allow":
                    continue
                names = _trusted_names(statement)
                if "NotPrincipal" in statement or "*" in names:
                    everyone.append(role)
                for name in names:
                    named.setdefault(name, []).append(role)
        return everyone, named

    def _targets(self, p: Principal, action: str) -> list[Principal]:
        """Identities that the resources of the allow statements can include."""
        if not p.may_use(action):
            return []
        found: dict[str, Principal] = {}
        for statement in p.statements:
            if statement.get("Effect") != "Allow" or not covers_action(statement, action):
                continue
            for pattern in as_list(statement.get("Resource")) or ["*"]:
                if pattern == "*" or "NotResource" in statement:
                    return list(self.principals.values())
                if pattern in self.principals:
                    found[pattern] = self.principals[pattern]
                elif any(c in str(pattern) for c in "*?$"):
                    for arn, target in self.principals.items():
                        if arn not in found and (
                            match_text(str(pattern), arn, p.context) is not False
                        ):
                            found[arn] = target
        return list(found.values())

    def _edges_from(self, p: Principal) -> list[Edge]:
        edges: dict[tuple[str, str], Edge] = {}

        def check(action: str, resource: str, **context: str) -> Optional[Check]:
            answer = p.allows(action, resource, **context) if p.may_use(action) else None
            extra = tuple(sorted(context.items()))
            return Check(p.arn, action, resource, answer, context=extra) if answer else None

        def add(target: str, method: str, *checks: Optional[Check]) -> None:
            needed = tuple(c for c in checks if c is not None)
            if len(needed) == len(checks) and target != p.arn:
                conditional = any(c.answer == "conditional" for c in needed)
                known = edges.get((target, method))
                if known is None or (known.conditional and not conditional):
                    edges[target, method] = Edge(p.arn, target, method, conditional, needed)

        # Change its own permissions
        own = p.kind.title()
        for action in (f"iam:Attach{own}Policy", f"iam:Put{own}Policy"):
            self._add_admin(add, check, p, f"{action} on itself", check(action, p.arn))
        for group in p.groups:
            for action in ("iam:AttachGroupPolicy", "iam:PutGroupPolicy"):
                self._add_admin(add, check, p, f"{action} on its own group", check(action, group))
        for policy in p.managed_policies:
            method = "iam:CreatePolicyVersion on a policy it uses"
            self._add_admin(add, check, p, method, check("iam:CreatePolicyVersion", policy))
            for version in self.policy_versions.get(policy, []):
                if p.with_statements(*version).is_admin:
                    method = "iam:SetDefaultPolicyVersion back to a version with full access"
                    add(ADMIN, method, check("iam:SetDefaultPolicyVersion", policy))
        if p.kind == "user" and p.may_use("iam:AddUserToGroup"):
            for group, statements in self.groups.items():
                if group not in p.groups and self._leads_to_admin(p, group, statements):
                    name = group.rsplit("/", 1)[-1]
                    add(
                        ADMIN,
                        f"iam:AddUserToGroup: join the group {name}",
                        check("iam:AddUserToGroup", group),
                    )

        # Take over users
        for action, text in USER_TAKEOVER.items():
            for target in self._targets(p, action):
                if target.kind == "user" and target is not p:
                    add(target.arn, f"{action}: {text}", check(action, target.arn))

        # Become a role
        assumable: dict[str, Check] = {}
        candidates = {
            r.arn: r
            for r in (
                *self._targets(p, "sts:AssumeRole"),
                *self._open_roles,
                *self._named_by.get(p.arn, []),
            )
            if r.kind == "role" and r is not p
        }
        for role in candidates.values():
            assume = self._can_assume(p, role)
            if assume:
                assumable[role.arn] = assume
                add(role.arn, "sts:AssumeRole", assume)
        for role in self._targets(p, "iam:UpdateAssumeRolePolicy"):
            grant = p.accepts_grant("sts:AssumeRole", role.arn)
            if role.kind == "role" and role is not p and grant:
                trust = Check(p.arn, "sts:AssumeRole", role.arn, grant, "trust policy")
                update = check("iam:UpdateAssumeRolePolicy", role.arn)
                add(role.arn, "iam:UpdateAssumeRolePolicy, then sts:AssumeRole", update, trust)
                if update:
                    assumable.setdefault(role.arn, update)

        # Give more permissions to a role that it can become
        for arn, assume in assumable.items():
            role = self.principals[arn]
            if arn in self.admins or not role.with_statements(ALLOW_ALL).is_admin:
                continue
            for action in ("iam:AttachRolePolicy", "iam:PutRolePolicy"):
                method = f"{action} on the role {role.name}, then use the role"
                add(ADMIN, method, check(action, arn), assume)
            for policy in role.managed_policies:
                method = f"iam:CreatePolicyVersion on a policy of the role {role.name}"
                add(ADMIN, method, check("iam:CreatePolicyVersion", policy), assume)

        # Pass a role to a service and control what runs there
        for role in self._targets(p, "iam:PassRole"):
            if role.kind != "role" or role is p:
                continue
            for service, actions in PASS_ROLE_METHODS.items():
                trusted = self._trusts_service(role, service)
                if not trusted:
                    continue
                add(
                    role.arn,
                    f"iam:PassRole with {' and '.join(actions)}",
                    check("iam:PassRole", role.arn, **{"iam:passedtoservice": service}),
                    Check(role.arn, "sts:AssumeRole", service, trusted, "trust policy"),
                    *(self._allows_somewhere(p, a) for a in actions),
                )
        return list(edges.values())

    @staticmethod
    def _add_admin(
        add: Callable[..., None],
        check: Callable[..., Optional[Check]],
        p: Principal,
        method: str,
        first: Optional[Check],
    ) -> None:
        """Add an edge to ADMIN, unless a permissions boundary or an SCP stands in the way."""
        if first is None:
            return
        if p.with_statements(ALLOW_ALL).is_admin:
            add(ADMIN, method, first)
        elif p.boundary is not None:
            free = replace(p, boundary=None, statements=[*p.statements, ALLOW_ALL])
            if free.is_admin:
                action = f"iam:Delete{p.kind.title()}PermissionsBoundary"
                add(ADMIN, f"{method}, and {action}", first, check(action, p.arn))

    def _leads_to_admin(self, p: Principal, group: str, statements: list[Statement]) -> bool:
        member = p.with_statements(*statements)
        if member.is_admin:
            return True
        raised = member.with_statements(ALLOW_ALL).is_admin
        return raised and any(
            member.allows(action, resource) == "yes"
            for resource, actions in (
                (p.arn, ("iam:AttachUserPolicy", "iam:PutUserPolicy")),
                (group, ("iam:AttachGroupPolicy", "iam:PutGroupPolicy")),
            )
            for action in actions
        )

    @staticmethod
    def _allows_somewhere(p: Principal, action: str) -> Optional[Check]:
        """Service resources are unknown, so any resource named by the policy counts."""
        best = None
        for statement in p.statements:
            if statement.get("Effect") != "Allow" or not covers_action(statement, action):
                continue
            for resource in as_list(statement.get("Resource")) or ["*"]:
                answer = p.allows(action, str(resource).replace("*", "x"))
                if answer == "yes":
                    return Check(p.arn, action, str(resource), answer)
                if answer and best is None:
                    best = Check(p.arn, action, str(resource), answer)
        return best

    def _can_assume(self, p: Principal, role: Principal) -> Optional[Check]:
        """Both sides must agree, except that a role may name the identity directly."""
        allowed: list[tuple[str, str]] = []
        doubt = False
        for statement in role.trust:
            if not covers_action(statement, "sts:AssumeRole"):
                continue
            how = self._trusted_as(p, statement)
            applies = evaluate(statement.get("Condition"), p.context) if how else False
            if applies is False:
                continue
            if statement.get("Effect") == "Deny":
                if applies:
                    return None
                doubt = True
            elif statement.get("Effect") == "Allow":
                direct = how == "direct"
                answer = (
                    p.accepts_grant("sts:AssumeRole", role.arn)
                    if direct
                    else p.allows("sts:AssumeRole", role.arn)
                )
                if answer:
                    basis = "trust policy" if direct else "identity policy"
                    allowed.append(("yes" if applies and answer == "yes" else "conditional", basis))
        if not allowed:
            return None
        answer, basis = max(allowed)  # "yes" sorts after "conditional"
        if doubt:
            answer = "conditional"
        return Check(p.arn, "sts:AssumeRole", role.arn, answer, basis)

    def _trusted_as(self, p: Principal, statement: Statement) -> Optional[str]:
        """ "direct" when the statement names the identity, "account" for the whole account."""
        root = {f"arn:{p.partition}:iam::{self.account_id}:root", self.account_id}
        if "NotPrincipal" in statement:
            excluded = set(_names(statement["NotPrincipal"]))
            return None if excluded & {p.arn, *root} else "direct"
        names = set(_trusted_names(statement))
        session = f"arn:{p.partition}:sts::{p.account}:assumed-role/{p.name}/"
        if names & {"*", p.arn} or (p.kind == "role" and any(n.startswith(session) for n in names)):
            return "direct"
        return "account" if names & root else None

    @staticmethod
    def _trusts_service(role: Principal, service: str) -> Optional[str]:
        """Does the trust policy let the service use the role?"""
        context = {"aws:sourceaccount": role.account}
        best = None
        for statement in role.trust:
            principal = statement.get("Principal")
            if statement.get("Effect") != "Allow" or not isinstance(principal, dict):
                continue
            if service not in as_list(principal.get("Service")):
                continue
            applies = evaluate(statement.get("Condition"), context)
            if applies:
                return "yes"
            if applies is None:
                best = "conditional"
        return best

    def unresolved(self) -> set[str]:
        """Condition keys in the policies whose value is not known."""
        return {
            key
            for p in self.principals.values()
            for s in (*p.statements, *(p.boundary or []), *p.trust)
            for key in unknown_keys(s.get("Condition"), p.context)
        }

    def find_paths(self) -> list[list[Edge]]:
        """Shortest path to an administrator for each identity, unconditional first."""
        return [path for path in map(self.find_path, self.edges) if path]

    def find_path(self, start: str) -> Optional[list[Edge]]:
        """Shortest path from one identity. Edges in ``rejected`` are not used."""
        return self._search(start, False) or self._search(start, True)

    def _search(self, start: str, conditional: bool) -> Optional[list[Edge]]:
        queue: deque[str] = deque([start])
        came_from: dict[str, Optional[Edge]] = {start: None}
        while queue:
            node = queue.popleft()
            if node == ADMIN or node in self.admins:
                path = []
                edge = came_from[node]
                while edge is not None:
                    path.append(edge)
                    edge = came_from[edge.source]
                return path[::-1]
            for edge in self.edges.get(node, []):
                if (
                    edge.target not in came_from
                    and (conditional or not edge.conditional)
                    and edge not in self.rejected
                ):
                    came_from[edge.target] = edge
                    queue.append(edge.target)
        return None

    # -- export --------------------------------------------------------------------

    def export(self, fmt: str) -> str:
        """Render as json, dot (Graphviz), mmd (Mermaid) or cypher (Neo4j)."""
        nodes: list[dict[str, Any]] = [
            {"arn": p.arn, "name": p.name, "kind": p.kind, "admin": p.arn in self.admins}
            for p in self.principals.values()
        ]
        edges = [e for group in self.edges.values() for e in group]
        if any(e.target == ADMIN for e in edges):
            nodes.append(
                {"arn": ADMIN, "name": "Full administrator access", "kind": "target", "admin": True}
            )
        ids = {n["arn"]: f"n{i}" for i, n in enumerate(nodes)}
        if fmt == "json":
            return (
                json.dumps({"nodes": nodes, "edges": [asdict(e) for e in edges]}, indent=2) + "\n"
            )
        if fmt == "dot":
            lines = ["digraph iam {", "  rankdir=LR;", "  node [shape=box];"]
            for n in nodes:
                color = ', color="red"' if n["admin"] else ""
                lines.append(
                    f"  {ids[n['arn']]} [label={_quote(n['kind'] + ': ' + n['name'])}{color}];"
                )
            for e in edges:
                style = ", style=dashed" if e.conditional else ""
                lines.append(
                    f"  {ids[e.source]} -> {ids[e.target]} [label={_quote(e.method)}{style}];"
                )
            return "\n".join([*lines, "}"]) + "\n"
        if fmt == "mmd":
            lines = ["graph LR"]
            for n in nodes:
                label = (n["kind"] + ": " + n["name"]).replace('"', "#quot;")
                lines.append(f'  {ids[n["arn"]]}["{label}"]')
            for e in edges:
                arrow = "-.->" if e.conditional else "-->"
                lines.append(f'  {ids[e.source]} {arrow}|"{e.method}"| {ids[e.target]}')
            return "\n".join(lines) + "\n"
        if fmt == "cypher":
            lines = []
            for n in nodes:
                lines.append(
                    f"MERGE (n:IAMEntity {{arn: {_quote(n['arn'])}}}) "
                    f"SET n.name = {_quote(n['name'])}, n.kind = {_quote(n['kind'])}, "
                    f"n.admin = {str(n['admin']).lower()};"
                )
            for e in edges:
                lines.append(
                    f"MATCH (a:IAMEntity {{arn: {_quote(e.source)}}}), "
                    f"(b:IAMEntity {{arn: {_quote(e.target)}}}) "
                    f"MERGE (a)-[:CAN_BECOME {{method: {_quote(e.method)}, "
                    f"conditional: {str(e.conditional).lower()}}}]->(b);"
                )
            return "\n".join(lines) + "\n"
        raise ValueError(f"Unknown graph format: {fmt}")


def _quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


def _names(principal: Any) -> list[str]:
    """Names in the AWS part of a Principal element."""
    if principal == "*":
        return ["*"]
    return [str(n) for n in as_list(principal.get("AWS"))] if isinstance(principal, dict) else []


def _trusted_names(statement: Statement) -> list[str]:
    return _names(statement.get("Principal"))
