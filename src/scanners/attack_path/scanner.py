"""
Finds chains from the internet to administrator access or to data.

The chain is built from configuration. It shows that nothing in the settings that were
read stops an attacker, not that an attack works. What was not read is listed in each
finding under ``missing_evidence``.

Not covered: load balancers, API Gateway, CloudFront, containers, VPC peering, network
ACLs, object ACLs, KMS key policies and access from other accounts.
"""

import asyncio
import json
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, Optional

from botocore.exceptions import BotoCoreError, ClientError

from src.core.exceptions import AWSError, FuFuFaFaError
from src.core.logger import ScanLogger
from src.scanners.attack_path.model import (
    INFERRED,
    INTERNET,
    OBSERVED,
    VALIDATED,
    Node,
    Relation,
    ResourceGraph,
)
from src.scanners.aws_cloud.scanner import (
    ADMIN_PORTS,
    SENSITIVE_PORTS,
    active_blocks,
    is_internet,
    public_access_block,
    public_grants,
    resolve_prefix_lists,
)
from src.scanners.base import BaseScanner, Finding, Severity
from src.scanners.iam_analyzer.analyzer import IAMAnalyzer
from src.scanners.iam_analyzer.conditions import as_list
from src.scanners.iam_analyzer.graph import ADMIN, IAMGraph, Principal, decide
from src.scanners.iam_analyzer.public import (
    OUTSIDER,
    access,
    function_access,
    is_public_principal,
)
from src.utils.aws_boto_helper import AWSClient, error_code, error_kind, partition_of

SENSITIVE_TAGS = {"dataclassification", "data-classification", "classification", "sensitivity"}
SENSITIVE_VALUES = {"confidential", "restricted", "sensitive", "secret", "pii", "phi", "high"}

# How valuable the end of a path is, 0 to 100
IMPACT = {"admin": 100, "sensitive": 80, "unclassified": 40}
VULNERABILITY = "a vulnerability or weak credentials in the service on the instance"


class AttackPathScanner(BaseScanner):
    """Correlates exposure, compute, identities and data."""

    scanner_type = "attack_path"
    category = "attack_path"

    def __init__(
        self,
        profile: Optional[str] = None,
        regions: Optional[list[str]] = None,
        validate: bool = False,
        aws: Optional[AWSClient] = None,
    ):
        """
        Args:
            profile: AWS profile name
            regions: Regions to read (None = all enabled regions)
            validate: Check IAM steps with the policy simulator
            aws: Client to use instead of a new one
        """
        super().__init__()
        self.profile = profile
        self.regions = regions
        self.validate = validate
        self._aws = aws
        self._account_id = ""
        self._now = ""
        self._limitations: list[str] = []
        self.graph = ResourceGraph()

    @property
    def aws(self) -> AWSClient:
        """AWS client, created on first use."""
        if self._aws is None:
            self._aws = AWSClient(profile=self.profile)
        return self._aws

    async def scan(self, target: str = "") -> dict[str, Any]:
        """Analyze the account behind the configured credentials. ``target`` is not used."""
        return await asyncio.to_thread(self._scan)

    def _scan(self) -> dict[str, Any]:
        started_at = datetime.now(timezone.utc)
        self._now = started_at.isoformat()
        self.clear_findings()
        self.graph = ResourceGraph()
        self.graph.add(Node(INTERNET, "internet", "Internet"))
        log = ScanLogger("attack path", f"AWS account (profile: {self.profile or 'default'})")
        log.start()
        try:
            self._account_id = self.aws.get_account_id()
            regions = self.regions or self.aws.get_enabled_regions()
            iam, profiles = self._read_iam()
        except FuFuFaFaError:
            raise
        except (ClientError, BotoCoreError) as e:
            # Every path runs through a role, so nothing useful is left without IAM.
            raise AWSError(f"Cannot read IAM: {error_code(e)}", service="iam") from e

        for region in regions:
            self._guard("ec2", self._read_instances, region, profiles)
            self._guard("lambda", self._read_functions, region)
            self._guard("rds", self._read_databases, region)
        self._guard("s3", self._read_buckets)
        self._relate_identities(iam)
        paths = self._report_paths()

        result = self.create_result(
            target=f"AWS account {self._account_id}",
            started_at=started_at,
            metadata={
                "account_id": self._account_id,
                "regions": regions,
                "all_regions": self.regions is None,
                "nodes": len(self.graph.nodes),
                "relations": sum(map(len, self.graph.relations.values())),
                "attack_paths": paths,
                "limitations": [
                    *self._limitations,
                    "Paths are derived from the configuration. They are not tested attacks",
                    "Not read: network ACLs, load balancers, API Gateway, KMS key policies, "
                    "access that a bucket policy gives to single identities",
                ],
            },
        )
        log.end(result.total_findings, len(result.errors))
        return result.to_dict()

    def _guard(self, component: str, read: Callable[..., None], *args: Any) -> None:
        name = read.__name__.lstrip("_")
        region = args[0] if args else None
        try:
            read(*args)
        except (ClientError, BotoCoreError, FuFuFaFaError) as e:
            self.add_error(component, f"{name}: {error_code(e)}", error_kind(e), region)
        except Exception as e:  # unexpected response shape: a bug here must be visible too
            self.add_error(component, f"{name}: unexpected {type(e).__name__}: {e}", region=region)

    def _relate(
        self,
        source: str,
        target: str,
        relation: str,
        evidence: str,
        confidence: float = 1.0,
        validation: str = OBSERVED,
        **more: Any,
    ) -> None:
        self.graph.relate(
            Relation(source, target, relation, evidence, self._now, confidence, validation, **more)
        )

    # -- collection ----------------------------------------------------------------

    def _read_iam(self) -> tuple[IAMGraph, dict[str, str]]:
        """The privilege graph, and the role ARN of every instance profile."""
        analyzer = IAMAnalyzer(
            check_unused=False, check_escalation=True, aws=self.aws, validate=self.validate
        )
        details = analyzer._fetch()
        scps, status = analyzer._fetch_scps(self._account_id)
        analyzer.analyze_details(details, self._account_id, scps)
        self._limitations = list(analyzer.limitations)
        if status == "not_readable":
            self._limitations.append("Service control policies could not be read")
        for error in analyzer.create_result("", datetime.now(timezone.utc)).errors:
            self.add_error("iam", error["message"], error["kind"])
        graph = analyzer.graph
        assert graph is not None  # analyze_details always sets it
        profiles = {
            profile["Arn"]: role["Arn"]
            for role in details["RoleDetailList"]
            for profile in role.get("InstanceProfileList", [])
        }
        self.graph.add(Node(ADMIN, "target", "Administrator access"))
        for p in graph.principals.values():
            self.graph.add(
                Node(p.arn, f"iam_{p.kind}", p.name, properties={"admin": p.arn in graph.admins})
            )
        return graph, profiles

    def _read_instances(self, region: str, profiles: dict[str, str]) -> None:
        ec2 = self.aws.get_client("ec2", region)
        groups = self._security_groups(ec2, region)
        public = _public_subnets(
            list(self.aws.paginate(ec2, "describe_route_tables", "RouteTables"))
        )
        for reservation in self.aws.paginate(ec2, "describe_instances", "Reservations"):
            for item in reservation.get("Instances", []):
                if item.get("State", {}).get("Name") in ("terminated", "shutting-down"):
                    continue
                profile = item.get("IamInstanceProfile", {}).get("Arn")
                arn = (
                    f"arn:{partition_of(region)}:ec2:{region}:{self._account_id}"
                    f":instance/{item['InstanceId']}"
                )
                options = item.get("MetadataOptions", {})
                imdsv1 = (
                    options.get("HttpEndpoint") != "disabled"
                    and options.get("HttpTokens") != "required"
                )
                running = item.get("State", {}).get("Name") == "running"
                self.graph.add(
                    Node(
                        arn,
                        "ec2_instance",
                        item["InstanceId"],
                        region,
                        _classify(item.get("Tags")),
                        {"imdsv1": imdsv1, "running": running},
                    )
                )
                ports = _open_ports(
                    [groups.get(g["GroupId"], {}) for g in item.get("SecurityGroups", [])]
                )
                routed = _is_public_subnet(item.get("SubnetId"), item.get("VpcId"), public)
                address = item.get("PublicIpAddress")
                if address and ports and routed is not False and running:
                    self._relate(
                        INTERNET,
                        arn,
                        "can reach",
                        "ec2:DescribeInstances, ec2:DescribeSecurityGroups, "
                        "ec2:DescribeRouteTables",
                        0.8 if routed else 0.5,
                        INFERRED,
                        detail=f"public address, open to everyone: {_describe_ports(ports)}",
                        requires=VULNERABILITY,
                        unknown=("network ACLs of the subnet",)
                        + (() if routed else ("route table of the subnet",)),
                    )
                if profile and profiles.get(profile) in self.graph.nodes:
                    self._relate(
                        arn,
                        profiles[profile],
                        "has the credentials of",
                        "ec2:DescribeInstances, iam:GetAccountAuthorizationDetails",
                        detail="instance profile"
                        + (", IMDSv1 is enabled" if imdsv1 else ", IMDSv2 only"),
                    )

    def _security_groups(self, ec2: Any, region: str) -> dict[str, dict[str, Any]]:
        groups = self.aws.paginate(ec2, "describe_security_groups", "SecurityGroups")

        def failed(e: Exception) -> None:
            self.add_error("ec2", f"prefix list: {error_code(e)}", error_kind(e), region)

        return {g["GroupId"]: g for g in resolve_prefix_lists(self.aws, ec2, groups, failed)}

    def _read_functions(self, region: str) -> None:
        client = self.aws.get_client("lambda", region)
        for item in self.aws.paginate(client, "list_functions", "Functions"):
            arn, name = item["FunctionArn"], item["FunctionName"]
            self.graph.add(Node(arn, "lambda_function", name, region))
            if item.get("Role") in self.graph.nodes:
                self._relate(arn, item["Role"], "runs as", "lambda:ListFunctions")
            self._guard_resource("lambda", region, self._read_function_policy, client, arn, name)

    def _read_function_policy(self, client: Any, arn: str, name: str) -> None:
        try:
            policy = json.loads(client.get_policy(FunctionName=name)["Policy"])
        except ClientError as e:
            if error_code(e) == "ResourceNotFoundException":
                return
            raise
        public, url = function_access(as_list(policy.get("Statement")))
        if public == "yes":
            self._relate(
                INTERNET,
                arn,
                "can invoke",
                "lambda:GetPolicy",
                detail="public function URL" if url else "resource policy allows everyone",
                requires="a vulnerability in the code of the function",
            )

    def _read_databases(self, region: str) -> None:
        client = self.aws.get_client("rds", region)
        databases = list(self.aws.paginate(client, "describe_db_instances", "DBInstances"))
        if not databases:
            return
        ec2 = self.aws.get_client("ec2", region)
        groups = self._security_groups(ec2, region)
        for item in databases:
            arn = item["DBInstanceArn"]
            self.graph.add(
                Node(
                    arn,
                    "rds_instance",
                    item["DBInstanceIdentifier"],
                    region,
                    _classify(item.get("TagList")),
                )
            )
            port = item.get("Endpoint", {}).get("Port") or item.get("DbInstancePort")
            ports = _open_ports(
                [groups.get(g["VpcSecurityGroupId"], {}) for g in item.get("VpcSecurityGroups", [])]
            )
            if item.get("PubliclyAccessible") and any(a <= (port or 0) <= b for _, a, b in ports):
                self._relate(
                    INTERNET,
                    arn,
                    "can reach",
                    "rds:DescribeDBInstances, ec2:DescribeSecurityGroups",
                    0.8,
                    INFERRED,
                    detail=f"public address, port {port} is open to everyone",
                    requires="valid or weak database credentials, or a vulnerability",
                    unknown=("network ACLs", "route table of the subnet group"),
                )

    def _read_buckets(self) -> None:
        s3 = self.aws.get_client("s3")
        account: Optional[dict[str, bool]] = None
        try:
            account = public_access_block(
                self.aws.get_client("s3control"), AccountId=self._account_id
            )
        except (ClientError, BotoCoreError) as e:
            self.add_error("s3", f"account public access block: {error_code(e)}", error_kind(e))
        for bucket in s3.list_buckets().get("Buckets", []):
            self._guard_resource("s3", None, self._read_bucket, s3, bucket["Name"], account)

    def _read_bucket(self, s3: Any, name: str, account: Optional[dict[str, bool]]) -> None:
        """``account`` holds the public access block of the account, or None if unknown."""
        arn = f"arn:{self._partition()}:s3:::{name}"

        def optional(call: Callable[..., Any], *codes: str) -> dict[str, Any]:
            try:
                return dict(call(Bucket=name))
            except ClientError as e:
                if error_code(e) in codes:
                    return {}
                raise

        tags = optional(s3.get_bucket_tagging, "NoSuchTagSet").get("TagSet")
        policy = optional(s3.get_bucket_policy, "NoSuchBucketPolicy").get("Policy")
        statements = as_list(json.loads(policy).get("Statement")) if policy else []
        self.graph.add(Node(arn, "s3_bucket", name, None, _classify(tags), {"policy": statements}))
        active = active_blocks(account, public_access_block(s3, Bucket=name))
        unknown = () if account is not None else ("public access block of the account",)
        if policy and not active["RestrictPublicBuckets"]:
            if s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"].get("IsPublic"):
                self._relate(
                    INTERNET,
                    arn,
                    "has access to",
                    "s3:GetBucketPolicyStatus, s3:GetBucketPublicAccessBlock",
                    0.5 if unknown else 1.0,
                    INFERRED if unknown else OBSERVED,
                    detail="AWS rates the bucket policy as public",
                    unknown=unknown,
                )
        if not active["IgnorePublicAcls"]:
            grants = public_grants(s3, name)
            if grants:
                # A bucket ACL alone gives the list of objects, not their content. With
                # FULL_CONTROL or WRITE_ACP an outsider can change that.
                takeover = bool({"FULL_CONTROL", "WRITE_ACP"} & set(grants))
                missing = unknown if takeover else (*unknown, "ACLs of the objects")
                self._relate(
                    INTERNET,
                    arn,
                    "has access to",
                    "s3:GetBucketAcl, s3:GetBucketPublicAccessBlock",
                    0.5 if missing else 1.0,
                    INFERRED if missing else OBSERVED,
                    detail=f"the bucket ACL gives {', '.join(grants)} to everyone",
                    unknown=missing,
                )

    def _partition(self) -> str:
        for node in self.graph.nodes.values():
            if node.kind in ("iam_role", "iam_user"):
                return node.id.split(":")[1]
        return "aws"

    def _guard_resource(
        self, component: str, region: Optional[str], read: Callable[..., None], *args: Any
    ) -> None:
        """One resource that cannot be read must not hide the others."""
        try:
            read(*args)
        except (ClientError, BotoCoreError) as e:
            name = read.__name__.lstrip("_")
            self.add_error(component, f"{name}: {error_code(e)}", error_kind(e), region)

    # -- identities ------------------------------------------------------------------

    def _relate_identities(self, iam: IAMGraph) -> None:
        source = "iam:GetAccountAuthorizationDetails"
        for arn in iam.admins:
            self._relate(arn, ADMIN, "is", source, detail="full administrator")
        for edges in iam.edges.values():
            for edge in edges:
                if edge in iam.rejected:
                    continue
                self._relate(
                    edge.source,
                    edge.target,
                    "can become" if edge.target != ADMIN else "can get",
                    source,
                    0.5 if edge.conditional else 0.8,
                    INFERRED,
                    detail=edge.method,
                    unknown=("value of a policy condition",) if edge.conditional else (),
                )
        buckets = [n for n in self.graph.nodes.values() if n.kind == "s3_bucket"]
        instances = [n for n in self.graph.nodes.values() if n.kind == "ec2_instance"]
        functions = [n for n in self.graph.nodes.values() if n.kind == "lambda_function"]
        for p in iam.principals.values():
            if p.kind == "role" and _trusts_everyone(p):
                self._relate(
                    INTERNET,
                    p.arn,
                    "can assume",
                    source,
                    detail="the trust policy names every AWS account, without a condition",
                    requires="an AWS account and the name of the role",
                )
            if p.arn in iam.admins:
                continue  # reaches everything through ADMIN
            for bucket in buckets if p.may_use("s3:GetObject") else []:
                answer = _can_read(p, bucket)
                if answer:
                    self._relate_permission(p, bucket, "can read", "s3:GetObject", answer)
            for node in instances if p.may_use("ssm:SendCommand") else []:
                answer = p.allows("ssm:SendCommand", node.id)
                if answer and node.properties["running"]:
                    self._relate_permission(
                        p,
                        node,
                        "can run commands on",
                        "ssm:SendCommand",
                        answer,
                        requires="the SSM agent on the instance",
                        unknown=("whether Systems Manager manages the instance",),
                    )
            for node in functions if p.may_use("lambda:UpdateFunctionCode") else []:
                answer = p.allows("lambda:UpdateFunctionCode", node.id)
                if answer:
                    self._relate_permission(
                        p, node, "can replace the code of", "lambda:UpdateFunctionCode", answer
                    )

    def _relate_permission(
        self,
        p: Principal,
        node: Node,
        relation: str,
        action: str,
        answer: str,
        requires: str = "",
        unknown: tuple[str, ...] = (),
    ) -> None:
        validation = INFERRED
        if self.validate and answer == "yes":
            resource = f"{node.id}/*" if node.kind == "s3_bucket" else node.id
            allowed = self._simulate(p.arn, action, resource)
            if allowed is False and node.kind != "s3_bucket":
                return
            if allowed:
                validation = VALIDATED
        if answer == "conditional":
            unknown = (*unknown, "value of a policy condition")
        self._relate(
            p.arn,
            node.id,
            relation,
            "iam:GetAccountAuthorizationDetails"
            + (", iam:SimulatePrincipalPolicy" if validation == VALIDATED else ""),
            0.5 if answer == "conditional" or unknown else 0.95 if validation == VALIDATED else 0.8,
            validation,
            detail=action,
            requires=requires,
            unknown=unknown,
        )

    def _simulate(self, principal: str, action: str, resource: str) -> Optional[bool]:
        try:
            result = self.aws.get_client("iam").simulate_principal_policy(
                PolicySourceArn=principal, ActionNames=[action], ResourceArns=[resource]
            )["EvaluationResults"][0]
        except (ClientError, BotoCoreError) as e:
            self.add_error("iam", f"policy simulator: {error_code(e)}", error_kind(e))
            return None
        if result["EvalDecision"] == "allowed":
            return True
        return None if result.get("MissingContextValues") else False

    # -- paths -------------------------------------------------------------------------

    def _report_paths(self) -> int:
        count = 0
        to_admin = self.graph.paths_to(ADMIN)
        for first in self.graph.relations.get(INTERNET, []):
            reached = {first.target: [first]}
            chain = to_admin.get(first.target)
            onward = {ADMIN: chain()} if chain else self.graph.reachable(first.target)
            for target, path in onward.items():
                reached[target] = [first, *path]
            reached.pop(INTERNET, None)
            if ADMIN in reached:
                self._report(reached[ADMIN], "admin")
                count += 1
                continue  # an administrator reaches all data as well
            data = {
                t: p
                for t, p in reached.items()
                if self.graph.nodes[t].kind in ("s3_bucket", "rds_instance")
            }
            unclassified = []
            for target, path in data.items():
                sensitive = self.graph.nodes[target].sensitive
                if sensitive:
                    self._report(path, "sensitive")
                    count += 1
                elif sensitive is None and len(path) > 1:
                    unclassified.append(path)
            if unclassified:
                names = sorted(self.graph.nodes[p[-1].target].name for p in unclassified)
                shortest = min(unclassified, key=lambda p: (len(p), p[-1].target))
                self._report(shortest, "unclassified", names)
                count += 1
        # Chains of an identity that only exist because of a compute resource. Those with
        # IAM steps alone are in the result of "iam analyze".
        for node in list(self.graph.nodes.values()):
            if node.kind not in ("iam_user", "iam_role") or node.properties.get("admin"):
                continue
            chain = to_admin.get(node.id)
            path = chain() if chain else []
            if any(
                self.graph.nodes[r.target].kind in ("ec2_instance", "lambda_function") for r in path
            ):
                self._report(path, "admin")
                count += 1
        return count

    def _report(self, path: list[Relation], goal: str, names: Optional[list[str]] = None) -> None:
        nodes = self.graph.nodes
        start, end = nodes[path[0].source], nodes[path[-1].target]
        entry = nodes[path[0].target] if start.id == INTERNET else start
        score, factors = self._risk(path, goal)
        severity = (
            Severity.CRITICAL
            if score >= 75
            else Severity.HIGH if score >= 50 else Severity.MEDIUM if score >= 20 else Severity.LOW
        )
        steps = start.name + "".join(
            f" -> {r.relation} {nodes[r.target].name}" + (f" ({r.detail})" if r.detail else "")
            for r in path
        )
        requires = list(dict.fromkeys(r.requires for r in path if r.requires))
        missing = list(dict.fromkeys(u for r in path for u in r.unknown))
        if goal == "unclassified":
            missing.append("data classification tag of the resource")
        text = steps
        if names and len(names) > 1:
            text += f". {len(names)} data stores can be reached in this way"
        if requires:
            text += f". An attacker needs {' and '.join(requires)}"
        rule = {
            "admin": "ATTACK-PATH-ADMIN",
            "sensitive": "ATTACK-PATH-SENSITIVE-DATA",
            "unclassified": "ATTACK-PATH-DATA",
        }[goal]
        validated = all(r.validation != INFERRED for r in path)
        self.add_finding(
            Finding(
                rule_id=rule,
                severity=severity,
                title=(
                    "Potential Attack Path to Administrator Access"
                    if goal == "admin"
                    else "Potential Attack Path to Data"
                ),
                description=text,
                resource_id=entry.name,
                resource_type=entry.kind,
                resource_arn=entry.id,
                region=entry.region,
                account_id=self._account_id,
                confidence=round(min(r.confidence for r in path), 2),
                impact=(
                    "Full control over the account"
                    if goal == "admin"
                    else f"Access to the data in {end.name}"
                ),
                suggestion=f"Break the first step that is not needed: {nodes[path[0].target].name} "
                f"({path[0].relation}), or the permissions behind it",
                evidence=[
                    {
                        "from": r.source,
                        "to": r.target,
                        "relation": r.relation,
                        "source": r.evidence_source,
                        "detail": r.detail,
                        "collected_at": r.collected_at,
                        "confidence": r.confidence,
                        "validation": r.validation,
                    }
                    for r in path
                ],
                metadata={
                    "risk_score": score,
                    "risk_factors": factors,
                    "requires": requires,
                    "missing_evidence": missing,
                    "validation": "all_steps_observed_or_validated" if validated else "potential",
                    "targets": names or [end.name],
                    # The way in and the goal identify a path. The steps may change.
                    "discriminator": f"{start.id}|{goal}|{end.id if goal == 'sensitive' else ''}",
                },
            )
        )

    def _risk(self, path: list[Relation], goal: str) -> tuple[int, list[str]]:
        """
        Impact, reduced for every doubt and for everything an attacker still needs.

        The factors are returned, so that the score can be checked by hand.
        """
        score = float(IMPACT[goal])
        factors = [f"impact {goal}: {IMPACT[goal]}"]
        weakest = min(r.confidence for r in path)
        if weakest < 1:
            score *= weakest
            factors.append(f"least certain step: x{weakest}")
        if any(r.requires in (VULNERABILITY,) or "vulnerability" in r.requires for r in path):
            score *= 0.8
            factors.append("needs a vulnerability: x0.8")
        if path[0].source != INTERNET:
            score *= 0.8
            factors.append("starts inside the account: x0.8")
        first = self.graph.nodes[path[0].target]
        if len(path) > 1 and first.kind == "ec2_instance" and first.properties.get("imdsv1"):
            score = min(100.0, score * 1.15)
            factors.append("IMDSv1 makes credentials easier to steal: x1.15")
        return round(score), factors


# -- helpers ---------------------------------------------------------------------------


def _classify(tags: Optional[list[dict[str, str]]]) -> Optional[bool]:
    """Read a data classification tag. None when there is none."""
    for tag in tags or []:
        if tag.get("Key", "").lower() in SENSITIVE_TAGS:
            return tag.get("Value", "").lower() in SENSITIVE_VALUES
    return None


def _open_ports(groups: list[dict[str, Any]]) -> list[tuple[str, int, int]]:
    """TCP and UDP ranges that are open to the whole internet."""
    result = []
    for group in groups:
        for rule in group.get("IpPermissions", []):
            sources = [r.get("CidrIp", "") for r in rule.get("IpRanges", [])]
            sources += [r.get("CidrIpv6", "") for r in rule.get("Ipv6Ranges", [])]
            protocol = str(rule.get("IpProtocol"))
            if not any(map(is_internet, sources)):
                continue
            if protocol == "-1":
                result.append(("all", 0, 65535))
            elif protocol in ("tcp", "udp", "6", "17"):
                result.append(
                    (protocol, int(rule.get("FromPort", 0)), int(rule.get("ToPort", 65535)))
                )
    return sorted(set(result))


def _describe_ports(ports: list[tuple[str, int, int]]) -> str:
    shown = [
        "all ports" if p == "all" else f"{p} {a}" if a == b else f"{p} {a}-{b}" for p, a, b in ports
    ]
    risky = [n for port, n in SENSITIVE_PORTS.items() if any(a <= port <= b for _, a, b in ports)]
    admin = [n for n in risky if n in ADMIN_PORTS.values()]
    names = admin or risky
    return ", ".join(shown[:5]) + (f" (includes {', '.join(names[:4])})" if names else "")


def _public_subnets(tables: list[dict[str, Any]]) -> dict[str, bool]:
    """Subnet ID, or VPC ID for the main table, -> has a route to an internet gateway."""
    result = {}
    for table in tables:
        public = any(
            str(r.get("GatewayId", "")).startswith("igw-")
            and (
                r.get("DestinationCidrBlock") == "0.0.0.0/0"
                or r.get("DestinationIpv6CidrBlock") == "::/0"
            )
            for r in table.get("Routes", [])
        )
        for link in table.get("Associations", []):
            key = link.get("SubnetId") or (table.get("VpcId") if link.get("Main") else None)
            if key:
                result[key] = public
    return result


def _is_public_subnet(
    subnet: Optional[str], vpc: Optional[str], public: dict[str, bool]
) -> Optional[bool]:
    return public.get(subnet or "", public.get(vpc or ""))


def _trusts_everyone(role: Principal) -> bool:
    return access(role.trust, ["sts:AssumeRole"], OUTSIDER) == "yes"


def _concerns(statement: dict[str, Any], p: Principal) -> bool:
    """Does a statement of a resource policy apply to this identity of the same account?"""
    own = {p.arn, p.account, f"arn:{p.partition}:iam::{p.account}:root"}
    if "NotPrincipal" in statement:
        excluded = statement["NotPrincipal"]
        listed = as_list(excluded.get("AWS")) if isinstance(excluded, dict) else [excluded]
        return not own & set(listed)
    principal = statement.get("Principal")
    return is_public_principal(principal) or bool(
        isinstance(principal, dict) and own & set(as_list(principal.get("AWS")))
    )


def _can_read(p: Principal, bucket: Node) -> Optional[str]:
    """Can the identity read at least some objects? Includes denies in the bucket policy."""
    objects = {f"{bucket.id}/x"}
    for statement in p.statements:
        for pattern in as_list(statement.get("Resource")):
            if str(pattern).startswith(f"{bucket.id}/"):
                objects.add(str(pattern).replace("*", "x"))
    policy = bucket.properties["policy"]
    denies = [s for s in policy if s.get("Effect") == "Deny" and _concerns(s, p)]
    best = None
    for item in sorted(objects):
        answer = p.allows("s3:GetObject", item)
        if answer and denies:
            blocked = decide(
                [{"Effect": "Allow", "Action": "*", "Resource": "*"}, *denies],
                "s3:GetObject",
                item,
                p.context,
            )
            answer = None if blocked is None else "conditional" if blocked != "yes" else answer
        if answer == "yes":
            return answer
        best = best or answer
    return best
