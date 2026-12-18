"""
Held-out cases: written after the scanners were finished, and never used to improve them.

The cases in dataset.py have been used to find and fix weaknesses, so the result there is
too good. The result here is the more honest one. When a case of this file is used to fix
something, move it to dataset.py and write a new one.
"""

import base64
from collections.abc import Iterator

from benchmarks.dataset import ADMIN_POLICY, LAMBDA, PATH, Case
from tests.samples import ALNUM, HEX, aws_key_id, rnd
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


def holdout_cases() -> Iterator[Case]:
    """All held-out cases."""
    yield from _secrets()
    yield from _iam()
    yield from _container()


def _secrets() -> Iterator[Case]:
    strong = rnd(ALNUM, 16, 81) + "$x"
    basic = base64.b64encode(f"svc:{strong}".encode()).decode()
    for name, file, text in (
        ("Redis URL", "cache.rb", f'Redis.new(url: "redis://:{strong}@cache.corp.net:6379")\n'),
        ("ODBC string", "a.cs", f'var c = "Server=db;Uid=app;Pwd={strong};";\n'),
        ("mysql command", "dump.sh", f"mysqldump -u root -p{strong} shop > shop.sql\n"),
        ("sshpass", "copy.sh", f"sshpass -p '{strong}' scp a.tar host:/tmp\n"),
        ("Basic authorization header", "c.py", f'h = {{"Authorization": "Basic {basic}"}}\n'),
        ("Go constant", "main.go", f'const dbPassword = "{strong}"\n'),
        ("Java constant", "A.java", f'private static final String PASSWORD = "{strong}";\n'),
        ("Ruby hash", "db.rb", f'{{ username: "app", password: "{strong}" }}\n'),
        ("systemd unit", "a.service", f'[Service]\nEnvironment="DB_PASSWORD={strong}"\n'),
        ("Terraform variable", "t.tfvars", f'db_password = "{strong}"\n'),
        ("JSON, one line", "a.json", f'{{"user":"app","password":"{strong}"}}\n'),
        ("Notebook", "n.ipynb", f'{{"source": ["key = \\"{aws_key_id(82)}\\"\\n"]}}\n'),
        ("Log line", "app.log", f"2026-01-01 INFO login user=app password={strong} ok\n"),
        ("Passphrase of words", "a.env", "VAULT_PASSWORD=correct-horse-battery-" + "staple9\n"),
        ("Azure storage", "s.env", f"AccountKey={rnd(ALNUM + '+/', 86, 83)}==\n"),
    ):
        yield Case("secrets", name, text, {"secret"}, file)
    for name, file, text in (
        ("Go struct tag", "a.go", 'Password string `json:"password" validate:"required"`\n'),
        ("SQL column", "a.sql", "CREATE TABLE u (password VARCHAR(255) NOT NULL, token TEXT);\n"),
        (
            "Argument parser",
            "a.py",
            'parser.add_argument("--password", help="Database password")\n',
        ),
        ("Prompt", "a.sh", "read -s -p 'Password: ' PASSWORD\n"),
        ("Go module sum", "go.sum", f"github.com/a/b v1.2.3 h1:{rnd(ALNUM + '+/', 43, 84)}=\n"),
        ("Yarn lock", "yarn.lock", f'  resolved "https://r.io/a.tgz#{rnd(HEX, 40, 85)}"\n'),
        ("Docker digest", "a.yml", f"image: nginx@sha256:{rnd(HEX, 64, 86)}\n"),
        ("CSS class", "a.html", '<input class="form-control-password-toggle" type="password">\n'),
        ("Secret name", "a.yml", "existingSecret: postgres-credentials\nsecretKey: password\n"),
        ("Argon2 parameters", "a.ini", "password_hash = argon2id\ntoken_lifetime = 3600s\n"),
        ("Test fixture", "test_a.py", 'login("user@example.com", password="password123")\n'),
        ("Source map", "a.map", '{"version":3,"mappings":"AAAAA,SAASC,GAAGC,CAACC,KAAKC"}\n'),
        ("Comment", "a.py", "# The password is read from the AWS Secrets Manager\n"),
        ("Lambda layer", "a.tf", 'layer = "arn:aws:lambda:eu-west-1:123456789012:layer:x:7"\n'),
        ("Nonce", "a.html", f'<script integrity="sha384-{rnd(ALNUM + "+/", 64, 87)}"></script>\n'),
    ):
        yield Case("secrets", name, text, set(), file)


def _iam() -> Iterator[Case]:
    boss, admin = user("boss", allow("*")), role("admin", trusts(LAMBDA), allow("*"))
    open_admin = role("admin", trusts(ROOT), allow("*"))
    create = ["iam:PassRole", "ec2:RunInstances"]
    ec2_admin = role("admin", trusts({"Service": "ec2.amazonaws.com"}), allow("*"))
    region = {"StringEquals": {"aws:RequestedRegion": "eu-west-1"}}
    path = {"iam:ResourceTag/team": "dev"}
    for name, data, expected in (
        ("Run an instance with the role", {"users": [user("u", allow(create))]}, {PATH}),
        (
            "Run an instance, only in one region",
            {"users": [user("u", allow(create, Condition=region))]},
            {PATH},
        ),
        ("Run an instance without PassRole", {"users": [user("u", allow(create[1:]))]}, set()),
    ):
        yield Case("iam", name, {**data, "roles": [ec2_admin]}, expected | {ADMIN_POLICY})
    for name, data, expected in (
        (
            "MFA device and login profile for oneself only",
            {
                "users": [
                    boss,
                    user(
                        "u",
                        allow(
                            ["iam:*LoginProfile", "iam:*AccessKey*", "iam:*MFADevice"],
                            arn("user", "${aws:username}"),
                        ),
                    ),
                ]
            },
            {ADMIN_POLICY},
        ),
        (
            "Key of an administrator with a path prefix",
            {"users": [boss, user("u", allow("iam:CreateAccessKey", arn("user", "b*")))]},
            {ADMIN_POLICY, PATH},
        ),
        (
            "Key of users with another tag",
            {
                "users": [
                    boss,
                    user("u", allow("iam:CreateAccessKey", Condition={"StringEquals": path})),
                ]
            },
            {ADMIN_POLICY, PATH},
        ),
        (
            "Two groups, one denies",
            {
                "users": [user("u", GroupList=["ops", "guard"])],
                "groups": [group("ops", allow("iam:PutUserPolicy")), group("guard", deny("iam:*"))],
            },
            set(),
        ),
        (
            "Deny with NotAction",
            {
                "users": [
                    user(
                        "u",
                        allow("iam:*"),
                        {"Effect": "Deny", "NotAction": "iam:Get*", "Resource": "*"},
                    )
                ]
            },
            {"IAM-OVERLY-PERMISSIVE"},
        ),
        (
            "Role names the user directly",
            {
                "users": [user("u")],
                "roles": [role("admin", trusts({"AWS": arn("user", "u")}), allow("*"))],
            },
            {ADMIN_POLICY, PATH},
        ),
        (
            "Role can only be used with a tag session",
            {
                "users": [user("u", allow("sts:TagSession"))],
                "roles": [open_admin],
            },
            {ADMIN_POLICY},
        ),
        (
            "Assume by wildcard",
            {
                "users": [user("u", allow("sts:Assume*", arn("role", "adm*")))],
                "roles": [open_admin],
            },
            {ADMIN_POLICY, PATH},
        ),
        (
            "Update a Lambda configuration",
            {"users": [user("u", allow("lambda:UpdateFunctionConfiguration"))], "roles": [admin]},
            {ADMIN_POLICY},
        ),
        (
            "Step Functions with a role",
            {
                "users": [
                    user(
                        "u",
                        allow(
                            ["iam:PassRole", "states:CreateStateMachine", "states:StartExecution"]
                        ),
                    )
                ],
                "roles": [role("admin", trusts({"Service": "states.amazonaws.com"}), allow("*"))],
            },
            {ADMIN_POLICY, PATH},
        ),
        (
            "App Runner with a role",
            {
                "users": [user("u", allow(["iam:PassRole", "apprunner:CreateService"]))],
                "roles": [
                    role("admin", trusts({"Service": "tasks.apprunner.amazonaws.com"}), allow("*"))
                ],
            },
            {ADMIN_POLICY, PATH},
        ),
        (
            "Full access split over two statements",
            {
                "users": [
                    user("u", allow(["iam:*", "s3:*", "ec2:*"])),
                ]
            },
            {"IAM-OVERLY-PERMISSIVE", PATH},
        ),
        (
            "Full access through a managed policy",
            {
                "users": [user("u", **attached("full"))],
                "policies": [policy("full", allow("*:*"))],
            },
            {ADMIN_POLICY},
        ),
    ):
        yield Case("iam", name, data, expected)


def _container() -> Iterator[Case]:
    head = "FROM debian:12-slim\n"
    for name, text, expected in (
        ("Lower case instructions", "from debian:12-slim\nrun id\nuser app\n", set()),
        (
            "Script from a variable",
            head + "RUN curl -sSL $URL > /i.sh && sh /i.sh\nUSER app\n",
            {"DOCKERFILE-CURL-PIPE-SH"},
        ),
        ("Symbolic mode", head + "RUN chmod a+rwx /srv\nUSER app\n", {"DOCKERFILE-CHMOD-777"}),
        (
            "Pipe to Python",
            head + "RUN curl -s https://x.io/i.py | python3\nUSER app\n",
            {"DOCKERFILE-CURL-PIPE-SH"},
        ),
        ("Pipe to tar", head + "RUN curl -s https://x.io/a.tgz | tar xz\nUSER app\n", set()),
        (
            "Secret as a build argument",
            head + f"ARG NPM_TOKEN={rnd(ALNUM, 30, 91)}\nUSER app\n",
            {"DOCKERFILE-SECRET-IN-ENV"},
        ),
        ("Mounted build secret", head + "RUN --mount=type=secret,id=npm npm ci\nUSER app\n", set()),
        (
            "Registry with a port",
            "FROM reg.corp.net:5000/base\nUSER app\n",
            {"DOCKERFILE-UNPINNED-IMAGE"},
        ),
    ):
        yield Case("container", name, text, expected, "Dockerfile")
