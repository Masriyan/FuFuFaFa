"""
Labelled cases for the accuracy benchmark.

A case says what a careful reviewer expects, not what the scanner does today. Cases that
the scanner gets wrong stay in and count. Secrets are put together at run time, see
tests/samples.py.

For secrets the label is "there is a secret" or "there is none". For all other areas it
is the set of rule IDs.
"""

import base64
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from tests.samples import ALNUM, HEX, UPPER, aws_key_id, github_token, private_key, rnd
from tests.unit.test_iam_analyzer import (
    ROOT,
    allow,
    arn,
    attached,
    deny,
    group,
    policy,
    role,
    trusts,
    user,
)


@dataclass
class Case:
    """One labelled example."""

    area: str
    name: str
    data: Any  # file content, or whatever the area needs
    expected: set[str] = field(default_factory=set)
    file: str = ""


def _secret_cases() -> Iterator[Case]:
    strong = rnd(ALNUM, 18, 21) + "!9"
    aws_secret = rnd(ALNUM + "/+", 40, 22)
    hexkey = rnd(HEX, 32, 23)
    encoded = base64.b64encode(strong.encode()).decode()
    jwt = ".".join(
        base64.urlsafe_b64encode(part).decode().rstrip("=")
        for part in (
            b'{"alg":"HS256","typ":"JWT"}',
            b'{"sub":"1234567","role":"service","exp":1999999999}',
            rnd(ALNUM, 32, 24).encode(),
        )
    )
    positive = {
        "AWS keys in .env": (
            ".env",
            f"AWS_ACCESS_KEY_ID={aws_key_id(31)}\nAWS_SECRET_ACCESS_KEY={aws_secret}\n",
        ),
        "AWS secret alone": ("deploy.sh", f"export AWS_SECRET_ACCESS_KEY={aws_secret}\n"),
        "Terraform provider": (
            "main.tf",
            f'provider "aws" {{\n  access_key = "{aws_key_id(32)}"\n}}\n',
        ),
        "Compose database password": (
            "docker-compose.yml",
            f"services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: {strong}\n",
        ),
        "Connection URL": (
            "settings.py",
            f'DATABASES = "postgresql://app:{strong}@db.corp.net:5432/app"\n',
        ),
        "JDBC URL": (
            "app.properties",
            f"spring.datasource.url=jdbc:mysql://db/app?user=app&password={strong}\n",
        ),
        "Java property": ("application.properties", f"spring.datasource.password={strong}\n"),
        "WordPress": ("wp-config.php", f"define( 'DB_PASSWORD', '{strong}' );\n"),
        "Private key": ("deploy", private_key() + "\n"),
        "Private key in YAML": (
            "secret.yaml",
            "tls: |\n" + "\n".join("  " + x for x in private_key().splitlines()) + "\n",
        ),
        "GitHub token in curl": (
            "ci.sh",
            f'curl -H "Authorization: token {github_token(33)}" https://api.github.com\n',
        ),
        "Bearer JWT": ("client.js", f'const h = {{ Authorization: "Bearer {jwt}" }};\n'),
        "Basic auth in curl": ("backup.sh", f"curl -u admin:{strong} https://backup.corp.net\n"),
        "npmrc": (".npmrc", f"//registry.npmjs.org/:_authToken=npm_{rnd(ALNUM, 36, 34)}\n"),
        "netrc": (".netrc", f"machine git.corp.net login bot password {strong}\n"),
        "API key in JavaScript": ("config.js", f'const apiKey = "{hexkey}";\n'),
        "Python dictionary": ("db.py", f'conn = connect(host="db", password="{strong}")\n'),
        "JSON": ("appsettings.json", json.dumps({"Smtp": {"Password": strong}}, indent=2)),
        "XML": ("web.config", f'<add key="ApiSecret" value="{strong}" />\n'),
        "Human password": ("app.ini", "[db]\nuser = app\npassword = Summer" + "2026!\n"),
        "Kubernetes Secret": (
            "k8s.yaml",
            f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  password: {encoded}\n",
        ),
        "Ansible variable": ("group_vars.yml", f'mysql_root_password: "{strong}"\n'),
        "Slack webhook": (
            "notify.py",
            "URL = 'https://hooks.slack"
            + ".com/services/T"
            + rnd(UPPER, 8, 35)
            + "/B"
            + rnd(UPPER, 8, 36)
            + "/"
            + rnd(ALNUM, 24, 37)
            + "'\n",
        ),
        "Secret on a comment line": ("x.go", f"// old key: {aws_key_id(38)}\n"),
    }
    for name, (file, text) in positive.items():
        yield Case("secrets", name, text, {"secret"}, file)

    sha = rnd(HEX, 64, 41)
    negative = {
        "Placeholder": (".env.example", "DB_PASSWORD=changeme\nAPI_KEY=your-api-key-here\n"),
        "AWS documentation key": ("README.md", "Use AKIA" + "IOSFODNN7EXAMPLE as the key.\n"),
        "Environment lookup": ("a.py", 'password = os.environ["DB_PASSWORD"]\n'),
        "Shell variable": ("a.sh", "PASSWORD=${DB_PASSWORD}\nTOKEN=$(vault read -field=t x)\n"),
        "Helm template": ("v.yaml", "password: {{ .Values.database.password | quote }}\n"),
        "Terraform reference": ("m.tf", "password = random_password.db.result\n"),
        "CloudFormation reference": (
            "t.yaml",
            "MasterUserPassword: !Sub '{{resolve:secretsmanager:${Db}:SecretString:password}}'\n",
        ),
        "GitHub Actions secret": ("w.yml", "token: ${{ secrets.DEPLOY_TOKEN }}\n"),
        "Function call": ("b.py", "password = getpass.getpass('Password: ')\n"),
        "Form label": ("en.json", '{"password": "Enter your password", "token": "Token"}\n'),
        "Type annotation": ("c.ts", "interface Login { password: string; apiKey: string }\n"),
        "Commit hash": ("d.yml", f"- uses: actions/checkout@{rnd(HEX, 40, 42)}\n"),
        "Checksum": ("SHA256SUMS", f"{sha}  release.tar.gz\n"),
        "npm integrity": (
            "package-lock.json",
            f'"integrity": "sha512-{rnd(ALNUM + "+/", 86, 43)}=="\n',
        ),
        "pip hash": ("requirements.txt", f"boto3==1.34.0 \\\n    --hash=sha256:{sha}\n"),
        "UUID": ("e.py", 'TENANT_ID = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"\n'),
        "Public key": ("f.pub", f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA{rnd(ALNUM, 44, 44)} a@b\n"),
        "Certificate": (
            "g.pem",
            "-----BEGIN CERTIFICATE-----\n"
            + "\n".join(rnd(ALNUM + "+/", 64, 45 + i) for i in range(10))
            + "\n-----END CERTIFICATE-----\n",
        ),
        "Image data": (
            "h.css",
            f"a{{b:url(data:image/png;base64,{rnd(ALNUM + '+/', 400, 60)})}}\n",
        ),
        "ARN of a secret": (
            "i.json",
            '{"SecretArn": "arn:aws:secretsmanager:eu-west-1:111122223333:'
            'secret:prod/db-AbCdEf"}\n',
        ),
        "KMS key ID": ("j.tf", 'kms_key_id = "1234abcd-12ab-34cd-56ef-1234567890ab"\n'),
        "URL without password": ("k.py", 'URL = "postgresql://app@db.corp.net:5432/app"\n'),
        "Password policy": ("l.yml", "password_min_length: 14\npassword_reuse_prevention: 24\n"),
        "Regular expression": ("m.py", 'TOKEN = re.compile(r"^[A-Za-z0-9_-]{36,255}$")\n'),
        "Vault path": ("n.yml", "db_password_path: secret/data/production/database\n"),
        "Alphabet": ("o.py", f'ALPHABET = "{ALNUM}+/"\n'),
        "Long identifier": (
            "p.java",
            "import com.example.AbstractAuthenticationTokenProcessingFilterConfigurer;\n",
        ),
        "Encrypted value": (
            "q.yml",
            "password: ENC[AES256_GCM,data:bm90aGluZw==,iv:eA==,tag:eQ==]\n",
        ),
    }
    for name, (file, text) in negative.items():
        yield Case("secrets", name, text, set(), file)


PATH = "IAM-ESCALATION-PATH"
ADMIN_POLICY = "IAM-ADMIN-POLICY"
BROAD = "IAM-OVERLY-PERMISSIVE"
NOT_ACTION = "IAM-NOT-ACTION-USED"
# IAM-ESCALATION-RISK is not labelled: it reports single permissions, not their effect.
IAM_LABELLED = {
    PATH,
    ADMIN_POLICY,
    BROAD,
    NOT_ACTION,
    "IAM-TRUST-WILDCARD",
    "IAM-CROSS-ACCOUNT-NO-CONDITION",
    "IAM-TRUST-GITHUB-OIDC",
}
LAMBDA = {"Service": "lambda.amazonaws.com"}
ASSUME_ADMIN = allow("sts:AssumeRole", arn("role", "admin"))


def _iam_cases() -> Iterator[Case]:
    """Only the escalation path, trust and policy rules. Labels follow the IAM documentation."""

    def admin(trust: Any, **extra: Any) -> dict[str, Any]:
        return role("admin", trust, allow("*"), **extra)

    boundary = {"PermissionsBoundary": {"PermissionsBoundaryArn": arn("policy", "limit")}}
    source_ip = {"IpAddress": {"aws:SourceIp": "198.51.100.0/24"}}
    tag = {"StringEquals": {"aws:PrincipalTag/team": "ops"}}
    glue = ["iam:PassRole", "glue:CreateJob", "glue:StartJobRun"]
    cases: dict[str, tuple[dict[str, Any], set[str]]] = {
        "Read-only user": ({"users": [user("u", allow(["s3:Get*", "ec2:Describe*"]))]}, set()),
        "Own access key only": (
            {"users": [user("u", allow("iam:CreateAccessKey", arn("user", "${aws:username}")))]},
            set(),
        ),
        "Administrator by design": ({"users": [user("a", allow("*"))]}, {ADMIN_POLICY}),
        "Everything except IAM": (
            {"users": [user("u", {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})]},
            {NOT_ACTION},
        ),
        "Everything except one service": (
            {"users": [user("u", {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"})]},
            {NOT_ACTION},  # an administrator already, so there is no path to become one
        ),
        "Attach a policy to its own group": (
            {
                "users": [user("u", GroupList=["dev"])],
                "groups": [group("dev", allow("iam:AttachGroupPolicy"))],
            },
            {PATH},
        ),
        "New version of an attached policy": (
            {
                "users": [user("u", allow("iam:CreatePolicyVersion"), **attached("p"))],
                "policies": [policy("p", allow("s3:GetObject"))],
            },
            {PATH},
        ),
        "New version of a policy that nobody uses": (
            {
                "users": [user("u", allow("iam:CreatePolicyVersion", arn("policy", "p")))],
                "policies": [policy("p", allow("s3:GetObject"))],
            },
            set(),
        ),
        "Rewrite the trust policy of an administrator role": (
            {
                "users": [user("u", allow(["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"]))],
                "roles": [admin(trusts(LAMBDA))],
            },
            {PATH},
        ),
        "Pass a role to Glue": (
            {
                "users": [user("u", allow(glue))],
                "roles": [admin(trusts({"Service": "glue.amazonaws.com"}))],
            },
            {PATH},
        ),
        "Pass a role to Glue, role trusts Lambda": (
            {"users": [user("u", allow(glue))], "roles": [admin(trusts(LAMBDA))]},
            set(),
        ),
        "Pass only a harmless role": (
            {
                "users": [
                    user(
                        "u",
                        allow("iam:PassRole", arn("role", "worker")),
                        allow(["lambda:CreateFunction", "lambda:InvokeFunction"]),
                    )
                ],
                "roles": [admin(trusts(LAMBDA)), role("worker", trusts(LAMBDA), allow("sqs:Send"))],
            },
            set(),
        ),
        "Assume an administrator role": (
            {"users": [user("u", ASSUME_ADMIN)], "roles": [admin(trusts(ROOT))]},
            {PATH},
        ),
        "Assume, but the trust names somebody else": (
            {
                "users": [user("u", ASSUME_ADMIN), user("v")],
                "roles": [admin(trusts({"AWS": arn("user", "v")}))],
            },
            {PATH},  # v can, u cannot
        ),
        "Trusted account, but no permission": (
            {"users": [user("u", allow("s3:GetObject"))], "roles": [admin(trusts(ROOT))]},
            set(),
        ),
        "Assume an administrator role, denied": (
            {
                "users": [user("u", ASSUME_ADMIN, deny("sts:*"))],
                "roles": [admin(trusts(ROOT))],
            },
            set(),
        ),
        "Deny for another resource": (
            {
                "users": [user("u", ASSUME_ADMIN, deny("sts:*", arn("role", "other")))],
                "roles": [admin(trusts(ROOT))],
            },
            {PATH},
        ),
        "Administrator role behind a source address": (
            {
                "users": [user("u", ASSUME_ADMIN)],
                "roles": [admin(trusts(ROOT, Condition=source_ip))],
            },
            {PATH},
        ),
        "Role with full access and a narrow boundary": (
            {
                "users": [user("u", ASSUME_ADMIN)],
                "roles": [admin(trusts(ROOT), **boundary)],
                "policies": [policy("limit", allow("s3:GetObject"))],
            },
            {ADMIN_POLICY},
        ),
        "Permission depends on a tag": (
            {"users": [user("u", allow("iam:PutUserPolicy", Condition=tag))]},
            {PATH},
        ),
        "Chain of three roles": (
            {
                "users": [user("u", allow("sts:AssumeRole", arn("role", "a")))],
                "roles": [
                    role("a", trusts(ROOT), allow("sts:AssumeRole", arn("role", "b"))),
                    role("b", trusts(ROOT), ASSUME_ADMIN),
                    admin(trusts(ROOT)),
                ],
            },
            {PATH},
        ),
        "Deny by the organization": (
            {
                "users": [user("u", allow("iam:PutUserPolicy"))],
                "scps": [[allow("*"), deny("iam:PutUserPolicy")]],
            },
            set(),
        ),
        "Service role": ({"roles": [role("r", trusts(LAMBDA), allow("logs:PutLogEvents"))]}, set()),
        "Role for everybody": (
            {"roles": [role("r", trusts("*"), allow("s3:GetObject"))]},
            {"IAM-TRUST-WILDCARD"},
        ),
        "Foreign account with external ID": (
            {
                "roles": [
                    role(
                        "r",
                        trusts(
                            {"AWS": "arn:aws:iam::999988887777:root"},
                            Condition={"StringEquals": {"sts:ExternalId": "x"}},
                        ),
                    )
                ]
            },
            set(),
        ),
        "Foreign account": (
            {"roles": [role("r", trusts({"AWS": "arn:aws:iam::999988887777:role/ci"}))]},
            {"IAM-CROSS-ACCOUNT-NO-CONDITION"},
        ),
        "Broad service access": ({"users": [user("u", allow("ec2:*"))]}, {BROAD}),
        "Broad access to one bucket": (
            {"users": [user("u", allow("s3:*", ["arn:aws:s3:::b", "arn:aws:s3:::b/*"]))]},
            set(),
        ),
        # Run code as an existing service, without iam:PassRole
        "Change the code of a function with an administrator role": (
            {
                "users": [user("u", allow("lambda:UpdateFunctionCode"))],
                "roles": [admin(trusts(LAMBDA))],
            },
            set(),  # IAM data does not show which function uses the role: see attack paths
        ),
        "Bedrock agent, a newer pass-role method": (
            {
                "users": [
                    user("u", allow(["iam:PassRole", "bedrock-agentcore:*CodeInterpreter*"]))
                ],
                "roles": [admin(trusts({"Service": "bedrock-agentcore.amazonaws.com"}))],
            },
            {PATH},
        ),
        "Data Pipeline, an older pass-role method": (
            {
                "users": [user("u", allow(["iam:PassRole", "datapipeline:*"]))],
                "roles": [admin(trusts({"Service": "datapipeline.amazonaws.com"}))],
            },
            {PATH},
        ),
        "Deactivate MFA of an administrator and set the password": (
            {
                "users": [
                    user("boss", allow("*")),
                    user("u", allow(["iam:UpdateLoginProfile", "iam:DeactivateMFADevice"])),
                ]
            },
            {ADMIN_POLICY, PATH},
        ),
    }
    for name, (data, expected) in cases.items():
        # The role "admin" of these cases has a policy with full access.
        has_admin = any(r["RoleName"] == "admin" for r in data.get("roles", []))
        yield Case("iam", name, data, expected | ({ADMIN_POLICY} if has_admin else set()))


def _container_cases() -> Iterator[Case]:
    head = "FROM python:3.13-slim\n"
    docker = {
        "Good": (head + "COPY . /app\nUSER 1000\n", set()),
        "No user": (head + "COPY . /app\n", {"DOCKERFILE-NO-USER"}),
        "Digest instead of a tag": (f"FROM python@sha256:{rnd(HEX, 64)}\nUSER app\n", set()),
        "Latest": ("FROM python:latest\nUSER app\n", {"DOCKERFILE-UNPINNED-IMAGE"}),
        "Scratch": ("FROM scratch\nCOPY app /app\nUSER 1000\n", set()),
        "Argument as a tag": ("ARG V=3.13\nFROM python:${V}\nUSER app\n", set()),
        "Pipe to a shell": (
            head + "RUN wget -qO- https://get.tool.io | bash -s -- -y\nUSER app\n",
            {"DOCKERFILE-CURL-PIPE-SH"},
        ),
        "Download, then verify": (
            head + "RUN curl -o t https://x.io/t && echo 'abc  t' | sha256sum -c\nUSER app\n",
            set(),
        ),
        "World-writable": (head + "RUN chmod 0777 /srv\nUSER app\n", {"DOCKERFILE-CHMOD-777"}),
        "Numeric root": (head + "USER 0:0\n", {"DOCKERFILE-ROOT-USER"}),
        "Root, then a user": (head + "USER root\nRUN apt-get update\nUSER app\n", set()),
        "Secret in ENV": (
            head + f"ENV APP_SECRET={rnd(ALNUM, 24, 71)}\nUSER app\n",
            {"DOCKERFILE-SECRET-IN-ENV"},
        ),
        "Process substitution": (
            head + "RUN bash <(curl -fsSL https://get.tool.io)\nUSER app\n",
            {"DOCKERFILE-CURL-PIPE-SH"},
        ),
    }
    for name, (text, expected) in docker.items():
        yield Case("container", name, text, expected, "Dockerfile")

    def pod(kind: str = "Pod", spec: Any = None, **container: Any) -> str:
        item = {
            "name": "c",
            "image": "app:1.2",
            "resources": {"limits": {"memory": "64Mi"}},
            "securityContext": {"allowPrivilegeEscalation": False, "runAsNonRoot": True},
            **container,
        }
        body: Any = {"containers": [item], **(spec or {})}
        if kind != "Pod":
            body = {"template": {"spec": body}}
        return json.dumps(
            {"apiVersion": "v1", "kind": kind, "metadata": {"name": "p"}, "spec": body}
        )

    context = {"allowPrivilegeEscalation": False, "runAsNonRoot": True}
    secret_ref = {"secretKeyRef": {"name": "db", "key": "password"}}
    kubernetes = {
        "Good pod": (pod(), set()),
        "Good deployment": (pod("Deployment"), set()),
        "Privileged daemon set": (
            pod("DaemonSet", securityContext={**context, "privileged": True}),
            {"K8S-PRIVILEGED"},
        ),
        "Host network": (pod(spec={"hostNetwork": True}), {"K8S-HOST-NETWORK"}),
        "Host path": (
            pod("StatefulSet", {"volumes": [{"name": "v", "hostPath": {"path": "/"}}]}),
            {"K8S-HOST-PATH"},
        ),
        "Secret reference": (
            pod(env=[{"name": "DB_PASSWORD", "valueFrom": secret_ref}]),
            set(),
        ),
        "Harmless capability": (
            pod(securityContext={**context, "capabilities": {"drop": ["ALL"]}}),
            set(),
        ),
        "Init container": (
            pod(
                spec={
                    "initContainers": [
                        {
                            "name": "i",
                            "image": "busybox:1.36",
                            "resources": {"limits": {"memory": "8Mi"}},
                            "securityContext": {**context, "privileged": True},
                        }
                    ]
                }
            ),
            {"K8S-PRIVILEGED"},
        ),
    }
    for name, (text, expected) in kubernetes.items():
        yield Case("container", name, text, expected, "manifest.json")


def _iac_cases() -> Iterator[Case]:
    """Labels name only the checks that the case is about. Others are not counted."""

    def bucket(extra: str) -> str:
        return 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n' + extra

    def ingress(port: int, cidr: str) -> str:
        return (
            'resource "aws_security_group" "g" {\n  description = "g"\n  ingress {\n'
            f'    description = "i"\n    from_port = {port}\n    to_port = {port}\n'
            f'    protocol = "tcp"\n    cidr_blocks = ["{cidr}"]\n  }}\n}}\n'
        )

    def database(**values: str) -> str:
        lines = "".join(f"  {k} = {v}\n" for k, v in values.items())
        return f'resource "aws_db_instance" "d" {{\n  instance_class = "db.t3.micro"\n{lines}}}\n'

    block = (
        'resource "aws_s3_bucket_public_access_block" "b" {\n  bucket = aws_s3_bucket.b.id\n'
        "  block_public_acls = true\n  block_public_policy = true\n"
        "  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n"
    )
    cases = {
        "SSH open": (ingress(22, "0.0.0.0/0"), {"CKV_AWS_24"}),
        "SSH internal": (ingress(22, "10.0.0.0/8"), set()),
        "RDP open": (ingress(3389, "0.0.0.0/0"), {"CKV_AWS_25"}),
        "HTTPS open": (ingress(443, "0.0.0.0/0"), set()),
        "Public database": (
            database(publicly_accessible="true", storage_encrypted="true"),
            {"CKV_AWS_17"},
        ),
        "Unencrypted database": (database(publicly_accessible="false"), {"CKV_AWS_16"}),
        "Good database": (
            database(publicly_accessible="false", storage_encrypted="true"),
            set(),
        ),
        "Bucket without access block": (bucket(""), {"CKV2_AWS_6"}),
        "Bucket with access block": (bucket(block), set()),
    }
    for name, (text, expected) in cases.items():
        yield Case("iac", name, text, expected, "main.tf")


# The checks that _iac_cases() labels
IAC_LABELLED = {"CKV_AWS_24", "CKV_AWS_25", "CKV_AWS_16", "CKV_AWS_17", "CKV2_AWS_6"}


def file_cases() -> list[Case]:
    """All cases that need no AWS account."""
    return [*_secret_cases(), *_iam_cases(), *_container_cases(), *_iac_cases()]
