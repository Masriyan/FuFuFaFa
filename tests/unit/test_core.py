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
from src.core.compliance_mapper import assess
from src.core.exceptions import ConfigurationError, DatabaseError
from src.core.notifications import NotificationError, WebhookConfig, WebhookType, notify
from src.core.rules_engine import RulesEngine
from src.reports.generator import ReportGenerator, render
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
        assert status(result(errors=[ERROR]))["8.6.2"] == "NOT ASSESSED"
        assert status(result())["8.4"] == "NOT ASSESSED"

    def test_unknown_framework(self):
        with pytest.raises(ConfigurationError):
            assess(result(), "iso")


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
