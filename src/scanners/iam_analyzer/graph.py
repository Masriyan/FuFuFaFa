"""
IAM privilege graph.

Nodes are users and roles, plus the pseudo node ADMIN. An edge says "this identity
can become that one". A path from a normal identity to an administrator is a
privilege escalation path.

This is a model, not the AWS policy engine. Conditions are not evaluated: an allow
with a condition gives a "conditional" edge, a deny with a condition is ignored.
Service control policies, session policies and resource policies are not read.
"""

import json
import re
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Optional

ADMIN = "ADMIN"


def as_list(value: Any) -> list[Any]:
    """Policy fields hold one value or a list."""
    return value if isinstance(value, list) else [] if value is None else [value]


@lru_cache(maxsize=4096)
def _glob(pattern: str) -> re.Pattern[str]:
    # fnmatch is not used: it gives [ ] a meaning that IAM does not.
    escaped = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.compile(escaped + r"\Z", re.DOTALL)


def action_matches(pattern: str, action: str) -> bool:
    """IAM action match. Actions ignore case."""
    return bool(_glob(pattern.lower()).match(action.lower()))


def resource_matches(pattern: str, resource: str) -> bool:
    """IAM resource match. ARNs are case-sensitive."""
    return bool(_glob(pattern).match(resource))


def _covers(statement: dict[str, Any], action: str, resource: str) -> bool:
    if "NotAction" in statement:
        if any(action_matches(a, action) for a in as_list(statement["NotAction"])):
            return False
    elif not any(action_matches(a, action) for a in as_list(statement.get("Action"))):
        return False
    if "NotResource" in statement:
        return not any(resource_matches(r, resource) for r in as_list(statement["NotResource"]))
    return any(resource_matches(r, resource) for r in as_list(statement.get("Resource")))


@dataclass
class Principal:
    """A user or role with everything that decides its permissions."""

    arn: str
    name: str
    kind: str  # "user" or "role"
    statements: list[dict[str, Any]] = field(default_factory=list)
    boundary: Optional[list[dict[str, Any]]] = None
    trust: list[dict[str, Any]] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)  # group ARNs
    managed_policies: list[str] = field(default_factory=list)  # customer managed, by ARN

    def allows(self, action: str, resource: str) -> Optional[str]:
        """Return "yes", "conditional" or None."""
        answers = [self._evaluate(self.statements, action, resource)]
        if self.boundary is not None:
            answers.append(self._evaluate(self.boundary, action, resource))
        if None in answers:
            return None
        return "conditional" if "conditional" in answers else "yes"

    @staticmethod
    def _evaluate(statements: list[dict[str, Any]], action: str, resource: str) -> Optional[str]:
        answer = None
        for statement in statements:
            if not _covers(statement, action, resource):
                continue
            conditional = bool(statement.get("Condition"))
            if statement.get("Effect") == "Deny":
                if not conditional:
                    return None
            elif answer != "yes":
                answer = "conditional" if conditional else "yes"
        return answer

    @property
    def is_admin(self) -> bool:
        """True for unrestricted access. The probe names exist in no real policy."""
        return (
            self.allows("fufufafa:Probe", "arn:aws:fufufafa:::probe") == "yes"
            and self.allows("iam:CreatePolicyVersion", "arn:aws:iam::000000000000:policy/probe")
            == "yes"
        )


@dataclass(frozen=True)
class Edge:
    """One escalation step."""

    source: str
    target: str
    method: str
    conditional: bool


# Passing a role to a service runs code or templates with that role.
PASS_ROLE_METHODS = {
    "ec2.amazonaws.com": ["ec2:RunInstances"],
    "lambda.amazonaws.com": ["lambda:CreateFunction", "lambda:InvokeFunction"],
    "cloudformation.amazonaws.com": ["cloudformation:CreateStack"],
    "codebuild.amazonaws.com": ["codebuild:CreateProject", "codebuild:StartBuild"],
    "ecs-tasks.amazonaws.com": ["ecs:RegisterTaskDefinition", "ecs:RunTask"],
    "glue.amazonaws.com": ["glue:CreateJob", "glue:StartJobRun"],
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

    def __init__(self, principals: list[Principal], account_id: str):
        self.principals = {p.arn: p for p in principals}
        self.account_id = account_id
        self.admins = {p.arn for p in principals if p.is_admin}
        self.edges: dict[str, list[Edge]] = {}
        for principal in principals:
            if principal.arn not in self.admins:
                self.edges[principal.arn] = self._edges_from(principal)

    def _edges_from(self, p: Principal) -> list[Edge]:
        edges: list[Edge] = []

        def add(target: str, method: str, *answers: Optional[str]) -> None:
            if None not in answers and target != p.arn:
                edges.append(Edge(p.arn, target, method, "conditional" in answers))

        # Change its own permissions
        own = "User" if p.kind == "user" else "Role"
        for action in (f"iam:Attach{own}Policy", f"iam:Put{own}Policy"):
            add(ADMIN, f"{action} on itself", p.allows(action, p.arn))
        for group in p.groups:
            for action in ("iam:AttachGroupPolicy", "iam:PutGroupPolicy"):
                add(ADMIN, f"{action} on its own group", p.allows(action, group))
        for policy in p.managed_policies:
            add(
                ADMIN,
                "iam:CreatePolicyVersion on a policy it uses",
                p.allows("iam:CreatePolicyVersion", policy),
            )

        for target in self.principals.values():
            if target.arn == p.arn:
                continue
            if target.kind == "user":
                for action, text in USER_TAKEOVER.items():
                    add(target.arn, f"{action}: {text}", p.allows(action, target.arn))
                continue
            add(target.arn, "sts:AssumeRole", self._can_assume(p, target))
            add(
                target.arn,
                "iam:UpdateAssumeRolePolicy, then sts:AssumeRole",
                p.allows("iam:UpdateAssumeRolePolicy", target.arn),
            )
            passes = p.allows("iam:PassRole", target.arn)
            if passes:
                for service, actions in PASS_ROLE_METHODS.items():
                    if self._trusts_service(target, service):
                        answers = [self._allows_somewhere(p, a) for a in actions]
                        add(
                            target.arn,
                            f"iam:PassRole with {' and '.join(actions)}",
                            passes,
                            *answers,
                        )
        return edges

    @staticmethod
    def _allows_somewhere(p: Principal, action: str) -> Optional[str]:
        """Service resources are unknown, so any resource named by the policy counts."""
        best = None
        for statement in p.statements:
            if statement.get("Effect") != "Allow":
                continue
            for resource in as_list(statement.get("Resource")) or ["*"]:
                answer = p.allows(action, resource.replace("*", "x"))
                if answer == "yes":
                    return answer
                best = best or answer
        return best

    def _can_assume(self, p: Principal, role: Principal) -> Optional[str]:
        best = None
        root = {f"arn:aws:iam::{self.account_id}:root", self.account_id}
        for statement in role.trust:
            if statement.get("Effect") != "Allow" or not any(
                action_matches(a, "sts:AssumeRole") for a in as_list(statement.get("Action"))
            ):
                continue
            principal = statement.get("Principal")
            names = (
                ["*"]
                if principal == "*"
                else as_list(principal.get("AWS")) if isinstance(principal, dict) else []
            )
            identity = p.allows("sts:AssumeRole", role.arn)
            if p.arn in names or "*" in names:
                # Named in the trust policy: in the same account this is enough.
                denied = identity is None and any(
                    s.get("Effect") == "Deny"
                    and not s.get("Condition")
                    and _covers(s, "sts:AssumeRole", role.arn)
                    for s in p.statements
                )
                answer = None if denied else "yes"
            elif root & set(names):
                answer = identity
            else:
                continue
            if answer and statement.get("Condition"):
                answer = "conditional"
            if answer == "yes":
                return answer
            best = best or answer
        return best

    @staticmethod
    def _trusts_service(role: Principal, service: str) -> bool:
        return any(
            s.get("Effect") == "Allow"
            and isinstance(s.get("Principal"), dict)
            and service in as_list(s["Principal"].get("Service"))
            for s in role.trust
        )

    def find_paths(self) -> list[list[Edge]]:
        """Shortest path to an administrator for each identity, unconditional first."""
        paths = []
        for start in self.edges:
            path = self._search(start, False) or self._search(start, True)
            if path:
                paths.append(path)
        return paths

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
                if edge.target not in came_from and (conditional or not edge.conditional):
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
            return json.dumps({"nodes": nodes, "edges": [vars(e) for e in edges]}, indent=2) + "\n"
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
