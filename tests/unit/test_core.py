"""Rules engine, reports, compliance, notifications, database, worker and settings."""

import asyncio
import hashlib
import hmac
import json
import re
import stat

import httpx
import pytest

import src.core.notifications as notifications
from src.config import get_settings
from src.core.baseline import apply_baseline, write_baseline
from src.core.compliance_mapper import FRAMEWORKS, _matches, assess
from src.core.exceptions import ConfigurationError, DatabaseError
from src.core.notifications import NotificationError, WebhookConfig, WebhookType, notify
from src.core.rules_engine import RulesEngine
from src.reports.generator import ReportGenerator, render
from src.scanners.aws_cloud.knowledge import RULES
from src.scanners.base import Finding, ScanResult, Severity
from tests.samples import PASSWORD

EVIL = "<script>alert(1)</script> | [x](javascript:y) `z`\n# head"


def result(*severities, errors=(), scan_type="secret"):
    findings = [
        Finding(
            rule_id=f"R{i}",
            severity=Severity(s),
            title=EVIL,
            description=EVIL,
            file_path="a b/ü.py",
            line_number=3,
            resource_id=EVIL,
        )
        for i, s in enumerate(severities)
    ]
    data = ScanResult(scan_type=scan_type, target=EVIL, findings=findings).to_dict()
    data["errors"] = list(errors)
    return data


ERROR = {"component": "s3", "message": "AccessDenied", "count": 1}


class TestRulesEngine:
    BASE = (
        "rules:\n  - {id: A, name: n, pattern: 'x', severity: high, description: d, suggestion: s"
    )

    @pytest.mark.parametrize(
        "text",
        [
            "rules: [",
            "rules:\n  - id: A\n",
            BASE.replace("'x'", "'('") + "}\n",
            BASE.replace("high", "severe") + "}\n",
            BASE + ", keyword: [a]}\n",
            BASE + "}\n" + BASE.split("\n")[1] + "}\n",
        ],
        ids=["syntax", "missing", "regex", "severity", "typo", "duplicate"],
    )
    def test_mistakes_are_reported(self, tmp_path, text):
        (tmp_path / "r.yaml").write_text(text)
        engine = RulesEngine(rules_dir=str(tmp_path))
        assert len(engine.rules) <= 1
        assert engine.problems

    def test_valid_file(self, tmp_path):
        (tmp_path / "r.yaml").write_text(self.BASE + "}\n")
        engine = RulesEngine(rules_dir=str(tmp_path))
        assert [r.id for r in engine.rules] == ["A"] and engine.problems == []


class TestReports:
    def test_html_and_markdown_are_escaped(self):
        html = render(result("high", errors=[{**ERROR, "message": EVIL}]), "html")
        assert "<script" not in html and "Incomplete" in html
        markdown = render(result("high"), "markdown")
        assert "\\<script" in markdown and "\n# head" not in markdown
        outside_code = re.sub(r"`[^`\n]*`", "", markdown)
        assert not re.search(r"(?<!\\)\]\(javascript", outside_code)

    def test_sarif(self):
        data = json.loads(render(result("critical", "low", errors=[ERROR]), "sarif"))
        run = data["runs"][0]
        assert [r["level"] for r in run["results"]] == ["error", "note"]
        location = run["results"][0]["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == "a%20b/%C3%BC.py"
        assert run["invocations"][0]["executionSuccessful"] is False

    def test_the_same_facts_are_in_every_format(self):
        finding = Finding(
            rule_id="R",
            severity=Severity.HIGH,
            title="t",
            description="d",
            impact="somebody reads it",
            region="eu-west-1",
            confidence=0.8,
            references=["https://docs.test/r"],
            evidence=[{"source": "s3:GetBucketAcl"}],
        )
        data = ScanResult(scan_type="x", target="t", findings=[finding]).to_dict()
        data["metadata"]["limitations"] = ["Only a part was read"]
        for fmt in ("html", "markdown"):
            text = render(data, fmt)
            for fact in ("somebody reads it", "80%", "GetBucketAcl", "Only a part was read"):
                assert fact in text.replace("\\", "")
        run = json.loads(render(data, "sarif"))["runs"][0]
        assert run["results"][0]["properties"]["confidence"] == 0.8
        assert run["tool"]["driver"]["rules"][0]["helpUri"] == "https://docs.test/r"

    def test_result_files_of_old_versions_still_work(self):
        data = result("high")
        new = ("finding_id", "category", "impact", "evidence", "references", "status", "region")
        data["findings"] = [{k: v for k, v in f.items() if k not in new} for f in data["findings"]]
        data["compliance"] = [
            {
                "framework": "f",
                "passed": 0,
                "failed": 0,
                "not_assessed": 1,
                "controls": [
                    {"control_id": "1", "title": "t", "status": "NOT ASSESSED", "findings": 0}
                ],
            }
        ]
        for fmt in ("html", "markdown", "sarif", "json"):
            assert render(data, fmt)

    def test_files_are_private(self, tmp_path):
        formats = ["json", "markdown", "html", "sarif"]
        paths = ReportGenerator(str(tmp_path / "out")).generate(result("low"), formats=formats)
        assert [p.suffix for p in paths] == [".json", ".md", ".html", ".sarif"]
        assert {stat.S_IMODE(p.stat().st_mode) for p in paths} == {0o600}


class TestCompliance:
    def test_secret_scan(self):
        def status(data):
            controls = assess(data, "pci-dss")["controls"]
            return {c["control_id"]: c["status"] for c in controls}

        assert status(result("low"))["8.6.2"] == "FAIL"
        assert status(result())["8.6.2"] == "PASS"
        assert status(result(errors=[ERROR]))["8.6.2"] == "ERROR"
        assert status(result())["8.4"] == "NOT_ASSESSED"

    @staticmethod
    def cloud(findings=(), errors=(), **metadata):
        data = result(scan_type="aws_cloud", errors=errors)
        services = ["s3", "iam", "cloudtrail", "ec2", "rds", "lambda", "vpc", "kms", "guardduty"]
        data["metadata"] = {"services": services, "all_regions": True, "resources": {}, **metadata}
        data["findings"] = [
            {
                "rule_id": rule,
                "severity": severity,
                "finding_id": f"id-{rule}",
                "suggestion": f"fix {rule}",
            }
            for rule, severity in findings
        ]
        return data

    def control(self, data, number, framework="cis-aws"):
        controls = assess(data, framework)["controls"]
        return next(c for c in controls if c["control_id"] == number)

    def test_pass_needs_all_regions_and_a_resource(self):
        resources = {"rds:instance": 2}
        assert self.control(self.cloud(resources=resources), "2.2.1")["status"] == "PASS"
        part = self.cloud(resources=resources, all_regions=False)
        assert self.control(part, "2.2.1")["status"] == "NOT_ASSESSED"
        assert self.control(self.cloud(), "2.2.1")["status"] == "NOT_APPLICABLE"
        error = {**ERROR, "component": "rds"}
        broken = self.cloud(resources=resources, errors=[error])
        assert self.control(broken, "2.2.1")["status"] == "ERROR"

    def test_failure_has_evidence_and_remediation(self):
        data = self.cloud([("RDS-NO-ENCRYPTION", "high")], all_regions=False)
        control = self.control(data, "2.2.1")
        assert control["status"] == "FAIL"  # one region is enough to fail
        assert control["evidence"] == ["id-RDS-NO-ENCRYPTION"]
        assert control["remediation"] == ["fix RDS-NO-ENCRYPTION"]

    def test_iam_analysis_proves_no_control(self):
        data = {**self.cloud(), "scan_type": "iam_analysis"}
        assert assess(data, "cis-aws")["passed"] == 0

    @pytest.mark.parametrize(
        "framework", ["nist-800-53", "nist-csf", "iso-27001", "soc2", "aws-waf-security"]
    )
    def test_broad_requirements_never_pass(self, framework):
        everything = {k: 1 for k in ("s3:bucket", "iam:user", "rds:instance", "vpc:vpc")}
        report = assess(self.cloud(resources=everything), framework)
        assert report["passed"] == 0 and report["not_assessed"] == len(report["controls"])

    def test_every_rule_exists(self):
        known = set(RULES) | {"*"}
        for _, controls in FRAMEWORKS.values():
            for control in controls:
                for rule in control.rules:
                    assert any(_matches(k, rule) for k in known), rule

    def test_unknown_framework(self):
        with pytest.raises(ConfigurationError):
            assess(result(), "iso")


class TestBaseline:
    @staticmethod
    def data(*rules, account=None, check=None):
        findings = [
            Finding(r, Severity.HIGH, "t", "d", metadata={"secret_check": check} if check else {})
            for r in rules
        ]
        data = ScanResult(scan_type="x", target="t", findings=findings).to_dict()
        data["errors"] = []
        data["metadata"] = {"account_id": account} if account else {}
        return data

    def test_baseline_does_not_accept_a_replaced_key(self, tmp_path):
        write_baseline(self.data("R", check="aaa"), tmp_path / "b")
        assert apply_baseline(self.data("R", check="aaa"), tmp_path / "b") == 1
        assert apply_baseline(self.data("R", check="bbb"), tmp_path / "b") == 0

    def test_baseline_of_another_account(self, tmp_path):
        write_baseline(self.data("R", account="1"), tmp_path / "b")
        assert apply_baseline(self.data("R", account="1"), tmp_path / "b") == 1
        with pytest.raises(ConfigurationError, match="belongs to AWS account 1"):
            apply_baseline(self.data("R", account="2"), tmp_path / "b")

    def test_exceptions_expire(self, tmp_path):
        path = tmp_path / "b"
        write_baseline(self.data("R"), path, days=30)
        assert apply_baseline(self.data("R"), path) == 1
        stored = json.loads(path.read_text())
        (entry,) = stored["findings"].values()
        entry.update(expires="2020-01-01", first_seen="2019-01-01", reason="temporary")
        path.write_text(json.dumps(stored))
        data = self.data("R")
        assert apply_baseline(data, path) == 0
        assert data["findings"][0]["status"] == "exception_expired"
        assert data["findings"][0]["first_seen"] == "2019-01-01"
        # Writing it again renews the decision and keeps the history
        write_baseline(self.data("R"), path, days=30)
        (entry,) = json.loads(path.read_text())["findings"].values()
        assert entry["expires"] > "2020-01-01"
        assert (entry["first_seen"], entry["reason"]) == ("2019-01-01", "temporary")

    def test_accepted_and_fixed_findings_stay_visible(self, tmp_path):
        write_baseline(self.data("A", "B"), tmp_path / "b")
        data = self.data("A")
        apply_baseline(data, tmp_path / "b")
        assert [f["status"] for f in data["suppressed"]] == ["accepted"]
        assert len(data["metadata"]["fixed_since_baseline"]) == 1
        partial = {**self.data(), "errors": [ERROR]}
        apply_baseline(partial, tmp_path / "b")  # B may exist, the scan did not finish
        assert partial["metadata"]["fixed_since_baseline"] == []

    @pytest.mark.parametrize(
        "before, now, covered",
        [
            ({"services": ["s3", "rds"]}, {"services": ["s3"]}, False),
            ({"services": ["s3"]}, {"services": ["s3", "rds"]}, True),
            ({"regions": ["a", "b"]}, {"regions": ["a"]}, False),
            ({"regions": ["a", "b"], "all_regions": True}, {"regions": ["a", "b"]}, False),
            ({"regions": ["a"]}, {"regions": ["b", "c"], "all_regions": True}, True),
            ({"history": "scanned"}, {"history": "disabled"}, False),
            ({"history": "disabled"}, {"history": "scanned"}, True),
            ({"excludes": []}, {"excludes": ["src/*"]}, False),
            ({"excludes": ["src/*"]}, {"excludes": []}, True),
            ({"checks": ["policies", "unused"]}, {"checks": ["policies"]}, False),
            ({"ignores_used": False}, {"ignores_used": True}, False),
            ({"ignores_used": True}, {"ignores_used": False}, True),
            ({"ignored": []}, {"ignored": ["a.py"]}, False),
        ],
    )
    def test_smaller_scan_fixes_nothing(self, tmp_path, before, now, covered):
        path = tmp_path / "b"
        first, second, third = self.data("A", "B"), self.data("A"), self.data("A")
        first["metadata"], second["metadata"] = before, {**now}
        third["metadata"] = {**now}
        write_baseline(first, path)
        apply_baseline(second, path)
        assert bool(second["metadata"]["fixed_since_baseline"]) is covered
        # Writing must not drop what was not looked at
        assert write_baseline(third, path) == (1 if covered else 2)
        assert json.loads(path.read_text())["scopes"]["x"]

    def test_failed_scan_keeps_accepted_findings(self, tmp_path):
        path = tmp_path / "b"
        write_baseline(self.data("A", "B", account="1"), path)
        assert write_baseline({**self.data("A", account="1"), "errors": [ERROR]}, path) == 2
        assert write_baseline(self.data("A", account="1"), path) == 1

    def test_one_file_for_two_kinds_of_scan(self, tmp_path):
        path = tmp_path / "b"
        write_baseline(self.data("A"), path)
        other = {**self.data("B"), "scan_type": "y"}
        assert write_baseline(other, path) == 2
        again = self.data("A")
        assert apply_baseline(again, path) == 1
        assert again["metadata"]["fixed_since_baseline"] == []

    def test_version_1_is_still_read(self, tmp_path):
        fingerprint = self.data("R")["findings"][0]["fingerprint"]
        path = tmp_path / "b"
        path.write_text(json.dumps({"version": 1, "findings": {fingerprint: 1}}))
        assert apply_baseline(self.data("R", check="aaa"), path) == 1


class TestSettings:
    def test_env_file_cannot_run_code(self, monkeypatch, tmp_path):
        """The current directory may be a project from somebody else."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / ".env").write_text("fufufafa_iac_custom_rules_path=./checks\n")
        with pytest.raises(ConfigurationError, match="runs code"):
            get_settings()
        (tmp_path / ".env").unlink()
        monkeypatch.setenv("FUFUFAFA_IAC_CUSTOM_RULES_PATH", "/opt/checks")
        assert get_settings().iac_custom_rules_path == "/opt/checks"

    def test_env_file_can_be_chosen_or_switched_off(self, monkeypatch, tmp_path):
        monkeypatch.chdir(tmp_path)
        (tmp_path / ".env").write_text("FUFUFAFA_REDIS_HOST=from-env\n")
        (tmp_path / "other").write_text("FUFUFAFA_REDIS_HOST=from-other\n")
        assert get_settings().redis_host == "from-env"
        for value, expected in (("other", "from-other"), ("", "localhost")):
            monkeypatch.setenv("FUFUFAFA_ENV_FILE", value)
            get_settings.cache_clear()
            assert get_settings().redis_host == expected
        monkeypatch.setenv("FUFUFAFA_ENV_FILE", "missing")
        get_settings.cache_clear()
        with pytest.raises(ConfigurationError):
            get_settings()


class TestNotifications:
    URL = "https://hooks.test/secret-path"

    def send(self, data, kind=WebhookType.GENERIC, status=200, **config):
        sent = []

        def handler(request):
            sent.append(request)
            return httpx.Response(status)

        hook = WebhookConfig(kind, self.URL, **config)
        return notify(data, hook, httpx.MockTransport(handler)), sent

    def test_threshold(self):
        assert self.send(result("medium"))[0] is False
        assert self.send(result("critical"))[0] is True
        assert self.send(result(errors=[ERROR]))[0] is True

    def test_signature_and_content(self):
        _, sent = self.send(result("high"), secret="key")
        digest = hmac.new(b"key", sent[0].content, hashlib.sha256).hexdigest()
        assert sent[0].headers["X-FuFuFaFa-Signature"] == f"sha256={digest}"
        assert "findings" not in json.loads(sent[0].content)

    @pytest.mark.parametrize("kind", list(WebhookType))
    def test_every_type_builds_json(self, kind):
        body = json.loads(self.send(result("high"), kind, secret="k")[1][0].content)
        if kind is WebhookType.DISCORD:
            assert body["allowed_mentions"] == {"parse": []}
        if kind is WebhookType.SLACK:
            assert "<script" not in json.dumps(body)

    def test_error_hides_the_url(self):
        with pytest.raises(NotificationError) as caught:
            self.send(result("high"), status=500)
        assert "secret-path" not in str(caught.value)

    def test_settings_are_checked(self, monkeypatch):
        with pytest.raises(ConfigurationError):
            WebhookConfig.from_settings()
        monkeypatch.setenv("FUFUFAFA_WEBHOOK_TYPE", "pagerduty")
        monkeypatch.setenv("FUFUFAFA_WEBHOOK_SECRET", "k")
        get_settings.cache_clear()
        assert WebhookConfig.from_settings().url == notifications.PAGERDUTY_URL


class TestDatabase:
    def test_save_and_list(self, monkeypatch, tmp_path):
        pytest.importorskip("aiosqlite")
        from src.database.session import list_scans, save_scan

        monkeypatch.setenv("FUFUFAFA_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/a.db")
        get_settings.cache_clear()
        assert asyncio.run(save_scan(result("high", "low"))) == 1
        assert asyncio.run(save_scan(result(errors=[ERROR]))) == 2
        scans = asyncio.run(list_scans(1))
        assert [s.id for s in scans] == [2]
        assert scans[0].errors == [ERROR]

    def test_error_hides_the_password(self, monkeypatch):
        pytest.importorskip("asyncpg")
        from src.database.session import init_db

        url = f"postgresql+asyncpg://app:{PASSWORD}@127.0.0.1:1/x"  # nothing listens there
        monkeypatch.setenv("FUFUFAFA_DATABASE_URL", url)
        get_settings.cache_clear()
        with pytest.raises(DatabaseError) as caught:
            asyncio.run(init_db())
        assert PASSWORD not in str(caught.value)

    def test_password_is_escaped(self, monkeypatch):
        monkeypatch.setenv("FUFUFAFA_POSTGRES_PASSWORD", "p@ss/w:d")
        get_settings.cache_clear()
        assert ":p%40ss%2Fw%3Ad@localhost" in get_settings().postgres_url


def test_worker_tasks_run(tmp_path, monkeypatch):
    pytest.importorskip("celery")
    from src.worker import tasks

    (tmp_path / "Dockerfile").write_text("FROM a:1\nUSER app\n")
    for task in (tasks.run_secret_scan, tasks.run_container_scan, tasks.run_iac_scan):
        monkeypatch.setattr(task, "update_state", lambda **kwargs: None)
    assert tasks.run_secret_scan.run(str(tmp_path))["status"] == "completed"
    assert tasks.run_container_scan.run(str(tmp_path))["total_findings"] == 0
    monkeypatch.setattr("src.scanners.iac.scanner.IaCScanner._run_checkov", lambda *a: [])
    assert tasks.run_iac_scan.run(str(tmp_path))["status"] == "partial"


def test_worker_passes_every_option(monkeypatch):
    """The command line and the worker are parallel callers of the scanners."""
    pytest.importorskip("celery")
    from src.worker import tasks

    async def scan(self, target=""):
        return vars(self)

    for task, scanner, options in (
        (tasks.run_secret_scan, "secrets.scanner.SecretScanner", {"use_ignores": False}),
        (tasks.run_iam_analysis, "iam_analyzer.analyzer.IAMAnalyzer", {"validate": True}),
        (
            tasks.run_attack_path_analysis,
            "attack_path.AttackPathScanner",
            {"regions": ["eu-west-1"], "validate": True},
        ),
    ):
        monkeypatch.setattr(task, "update_state", lambda **kwargs: None)
        monkeypatch.setattr(f"src.scanners.{scanner}.scan", scan)
        target = {"target_path": "."} if task is tasks.run_secret_scan else {"profile": "p"}
        assert options.items() <= task.run(**target, **options).items()
