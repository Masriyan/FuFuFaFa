"""Command line: exit codes, output streams and options."""

import json
import sqlite3
from string import ascii_letters, digits

import pytest
from typer.testing import CliRunner

from src import __version__
from src.main import app
from tests.samples import PASSWORD, aws_key_id, rnd


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "a.py").write_text(f'k = "{aws_key_id()}"\n')
    return root


def run(*args):
    return CliRunner().invoke(app, [str(a) for a in args])


def scan(root, *args):
    return run("secret", "scan", root, *args)


def test_version():
    assert __version__ in run("--version").stdout


def test_exit_codes(project, tmp_path):
    assert scan(project).exit_code == 1
    assert scan(project, "--fail-on", "never").exit_code == 0
    (project / "a.py").write_text("x = 1\n")
    assert scan(project).exit_code == 0
    assert scan(tmp_path / "missing").exit_code == 2
    assert scan(project, "--fail-on", "hihg").exit_code == 2
    assert scan(project, "--report", "pdf").exit_code == 2


def test_incomplete_scan_is_not_success(project, monkeypatch):
    (project / "a.py").write_text("x" * (1024 * 1024 + 1))
    monkeypatch.setenv("FUFUFAFA_SECRET_MAX_FILE_SIZE_MB", "1")
    outcome = scan(project)
    assert outcome.exit_code == 2
    assert "INCOMPLETE" in outcome.stderr
    assert "No issues found" not in outcome.stderr


def test_json_goes_to_stdout_alone(project):
    outcome = scan(project, "--json")
    data = json.loads(outcome.stdout)
    assert data["total_findings"] == 1
    assert aws_key_id() not in outcome.output


def test_baseline(project, tmp_path):
    baseline = tmp_path / "baseline.json"
    assert scan(project, "--write-baseline", baseline).exit_code == 0
    assert aws_key_id() not in baseline.read_text()
    (project / "a.py").write_text(f'# moved\nk = "{aws_key_id()}"\n')
    assert scan(project, "--baseline", baseline).exit_code == 0
    (project / "b.py").write_text(f'k = "{aws_key_id(2)}"\n')
    outcome = scan(project, "--baseline", baseline, "--json")
    assert outcome.exit_code == 1
    data = json.loads(outcome.stdout)
    assert [f["file_path"] for f in data["findings"]] == ["b.py"]
    assert data["severity_counts"]["critical"] == 1
    baseline.write_text("[]")
    assert scan(project, "--baseline", baseline).exit_code == 2


def test_output_then_report(project, tmp_path):
    saved = tmp_path / "r.json"
    scan(project, "-o", saved, "--report", "html,sarif", "--report-dir", tmp_path / "one")
    assert {p.suffix for p in (tmp_path / "one").iterdir()} == {".html", ".sarif"}
    outcome = run("report", saved, "-f", "markdown", "--report-dir", tmp_path / "two")
    assert outcome.exit_code == 0
    assert len(list((tmp_path / "two").glob("*.md"))) == 1
    saved.write_text("{}")
    assert run("report", saved).exit_code == 2


def test_save_and_history(project, tmp_path, monkeypatch):
    pytest.importorskip("aiosqlite")
    monkeypatch.setenv("FUFUFAFA_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/a.db")
    assert "Saved as scan 1" in scan(project, "--save").stderr
    assert "secret" in run("history").stderr
    with sqlite3.connect(tmp_path / "a.db") as database:
        ((details,),) = database.execute("SELECT details FROM fufufafa_findings")
    saved = json.loads(details)
    assert saved["category"] == "secret" and "evidence" in saved and saved["matched_value"]


def test_ignores_option(project):
    (project / ".fufufafaignore").write_text("*\n")
    quiet = scan(project)
    assert quiet.exit_code == 0 and "--no-ignores" in quiet.stderr.replace("\n", " ")
    assert scan(project, "--no-ignores").exit_code == 1


def test_rules_commands(tmp_path):
    assert "83 valid rules" in run("rules", "validate").stderr
    assert len(run("rules", "list").stdout.splitlines()) == 83
    (tmp_path / "bad.yaml").write_text("rules: [")
    assert run("rules", "validate", tmp_path / "bad.yaml").exit_code == 2
    assert run("rules", "validate", tmp_path / "none.yaml").exit_code == 2


def test_container_and_bad_options(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM a:1\nUSER root\n")
    assert run("container", "scan", tmp_path).exit_code == 1
    assert run("cloud", "scan", "-s", "s33").exit_code == 2
    assert run("iam", "analyze", "--graph", "x.png").exit_code == 2
    assert run("cloud", "scan", "--compliance", "iso").exit_code == 2


def test_configuration_errors_do_not_show_values(monkeypatch):
    monkeypatch.setenv("FUFUFAFA_POSTGRES_PORT", PASSWORD)
    outcome = run("config")
    assert outcome.exit_code == 2
    assert "postgres_port" in outcome.stderr
    assert PASSWORD not in outcome.output


def test_crash_is_not_reported_as_findings(project, monkeypatch):
    """Python exits with 1 after a crash, which means "findings" for a pipeline."""

    async def crash(self, target):
        raise RuntimeError("boom")

    monkeypatch.setattr("src.scanners.secrets.scanner.SecretScanner.scan", crash)
    outcome = scan(project)
    assert outcome.exit_code == 2
    assert "Unexpected RuntimeError" in outcome.stderr
    assert "Traceback" not in outcome.stderr
    debug = run("--debug", "secret", "scan", project)
    assert debug.exit_code == 2 and "Traceback" in debug.stderr


def test_usage_errors_are_explained(project):
    outcome = scan(project, "--bogus")
    assert outcome.exit_code == 2
    assert "No such option" in outcome.stderr


def test_baseline_days(project, tmp_path):
    baseline = tmp_path / "b.json"
    scan(project, "--write-baseline", baseline, "--baseline-days", "30")
    (entry,) = json.loads(baseline.read_text())["findings"].values()
    assert entry["expires"]


def test_attack_path_options():
    assert run("cloud", "attack-paths", "--graph", "x.png").exit_code == 2


def test_hidden_findings_are_not_fixed(project, tmp_path):
    baseline = tmp_path / "b.json"
    scan(project, "--write-baseline", baseline)
    (project / ".fufufafaignore").write_text("a.py\n")
    data = json.loads(scan(project, "--baseline", baseline, "--json").stdout)
    assert data["metadata"]["fixed_since_baseline"] == []
    scan(project, "--write-baseline", baseline)
    assert len(json.loads(baseline.read_text())["findings"]) == 1


def test_findings_that_were_not_looked_for_are_not_fixed(project, tmp_path):
    baseline = tmp_path / "b.json"
    (project / "a.py").write_text(f'blob = "{rnd(ascii_letters + digits, 48)}"\n')
    assert "entropy 4.5" in json.loads(scan(project, "--json").stdout)["metadata"]["checks"]
    scan(project, "--write-baseline", baseline)
    assert json.loads(baseline.read_text())["findings"]
    smaller = scan(project, "--baseline", baseline, "--no-entropy", "--json")
    assert json.loads(smaller.stdout)["metadata"]["fixed_since_baseline"] == []
