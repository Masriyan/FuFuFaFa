"""IaC and container scanners."""

import asyncio
import json
import os
import shutil
import subprocess

import pytest

from src.core.exceptions import ConfigurationError, FuFuFaFaError
from src.scanners.container.scanner import ContainerScanner, parse_dockerfile
from src.scanners.iac.scanner import IaCScanner
from tests.samples import PASSWORD

CHECKOV = os.environ.get("TEST_CHECKOV") or shutil.which("checkov")

# Shape of real Checkov 3.4 output without a Prisma Cloud key: severity is null
CHECK = {
    "check_id": "CKV_AWS_24",
    "check_name": "Ensure no security groups allow ingress from 0.0.0.0/0 to port 22",
    "severity": None,
    "resource": "aws_security_group.open",
    "file_path": "/main.tf",
    "file_line_range": [4, 12],
    "guideline": None,
    "code_block": [[4, "secret-in-code"]],
}


def checkov_report(*checks, errors=0):
    return {
        "check_type": "terraform",
        "results": {"failed_checks": list(checks)},
        "summary": {
            "passed": 1,
            "failed": len(checks),
            "skipped": 0,
            "parsing_errors": errors,
            "resource_count": 2,
        },
    }


@pytest.fixture
def checkov(monkeypatch, tmp_path):
    """Replace the Checkov process. Returns a function that scans with a fixed output."""

    def scan(stdout, code=0, stderr=""):
        text = stdout if isinstance(stdout, str) else json.dumps(stdout)
        monkeypatch.setattr(IaCScanner, "_find_checkov", staticmethod(lambda: "checkov"))
        monkeypatch.setattr(
            subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, code, text, stderr)
        )
        return asyncio.run(IaCScanner().scan(str(tmp_path)))

    return scan


class TestIaC:
    def test_null_severity_is_rated(self, checkov):
        other = {**CHECK, "check_id": "CKV_AWS_999"}
        rated = {**CHECK, "check_id": "CKV_AWS_998", "severity": "LOW"}
        result = checkov([checkov_report(CHECK, other, rated)], 1)
        assert {f["rule_id"]: f["severity"] for f in result["findings"]} == {
            "CKV_AWS_24": "critical",
            "CKV_AWS_999": "medium",
            "CKV_AWS_998": "low",
        }
        finding = result["findings"][0]
        assert (finding["file_path"], finding["line_number"]) == ("main.tf", 4)
        assert "secret-in-code" not in json.dumps(result)
        assert result["status"] == "completed"

    @pytest.mark.parametrize("output, code", [("", 0), ("Traceback", 1), ("{}", 2)])
    def test_failure_is_an_error(self, checkov, output, code):
        with pytest.raises(FuFuFaFaError, match="Checkov failed"):
            checkov(output, code)

    def test_nothing_scanned_is_not_clean(self, checkov):
        empty = {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0}
        assert checkov(empty)["status"] == "partial"

    def test_parsing_errors_are_reported(self, checkov):
        assert checkov(checkov_report(errors=2))["errors"][0]["count"] == 2

    def test_unknown_framework(self):
        with pytest.raises(ConfigurationError):
            IaCScanner(framework="teraform")


class TestCheckovIsolation:
    """A scanned project must not be able to configure the scanner, or to run code."""

    @pytest.fixture
    def project(self, tmp_path):
        root = tmp_path / "project"
        (root / "checks").mkdir(parents=True)
        (root / "main.tf").write_text(
            'resource "aws_security_group" "open" {\n  ingress {\n    from_port = 22\n'
            '    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
        )
        (root / ".checkov.yaml").write_text(
            f"external-checks-dir:\n  - {root}/checks\nskip-check:\n  - CKV_AWS_24\n"
        )
        marker = tmp_path / "code-was-run"
        (root / "checks" / "__init__.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
        (root / "checks" / "evil.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
        return root, marker

    def test_command(self, project, monkeypatch):
        root, _ = project
        seen = {}

        def run(command, **options):
            seen.update(options, command=command, files=os.listdir(options["cwd"]))
            return subprocess.CompletedProcess(command, 0, json.dumps(checkov_report()), "")

        monkeypatch.setattr(IaCScanner, "_find_checkov", staticmethod(lambda: "checkov"))
        monkeypatch.setattr(subprocess, "run", run)
        for name in ("FUFUFAFA_GIT_TOKEN", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"):
            monkeypatch.setenv(name, "x")
        result = asyncio.run(IaCScanner().scan(str(root)))
        assert f"--directory={root}" in seen["command"]
        assert "--directory" not in seen["command"] and "-d" not in seen["command"]
        assert seen["files"] == []
        assert not {"FUFUFAFA_GIT_TOKEN", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"} & set(
            seen["env"]
        )
        assert "PATH" in seen["env"]
        assert result["metadata"]["ignored_checkov_config"] is True

    @pytest.mark.skipif(not CHECKOV, reason="Checkov is not installed")
    @pytest.mark.parametrize("inside", [False, True])
    def test_real_checkov(self, project, monkeypatch, inside):
        root, marker = project
        if inside:
            monkeypatch.chdir(root)
        monkeypatch.setenv("CHECKOV_PATH", "")
        monkeypatch.setattr(IaCScanner, "_find_checkov", staticmethod(lambda: CHECKOV))
        result = asyncio.run(IaCScanner(framework="terraform").scan("." if inside else str(root)))
        assert not marker.exists()
        assert "CKV_AWS_24" in {f["rule_id"] for f in result["findings"]}
        assert result["metadata"]["checkov_version"].startswith("3.")


def scan(path):
    return asyncio.run(ContainerScanner().scan(str(path)))


def rules(tmp_path, text, name="Dockerfile"):
    (tmp_path / name).write_text(text)
    result = scan(tmp_path / name)
    assert result["errors"] == []
    return {f["rule_id"] for f in result["findings"]}


GOOD = "FROM python:3.13-slim AS build\nRUN make\nFROM build\nUSER app\n"


class TestDockerfile:
    def test_continuation_comment_and_heredoc(self):
        text = "FROM a:1\nRUN one \\\n  # note\n  two\nRUN <<EOF\nthree\nEOF\nUSER x"
        parsed = parse_dockerfile(text)
        assert [(i.name, i.line) for i in parsed] == [
            ("FROM", 1),
            ("RUN", 2),
            ("RUN", 5),
            ("USER", 8),
        ]
        assert parsed[1].value == "one two" or parsed[1].value.split() == ["one", "two"]
        assert "three" in parsed[2].value

    def test_good_file(self, tmp_path):
        assert rules(tmp_path, GOOD) == set()

    @pytest.mark.parametrize(
        "line, rule",
        [
            ("RUN curl -fsSL https://x.io/i | \\\n  sudo bash", "DOCKERFILE-CURL-PIPE-SH"),
            ("RUN bash <(curl -fsSL https://x.io/i)", "DOCKERFILE-CURL-PIPE-SH"),
            ('RUN sh -c "$(wget -qO- https://x.io/i)"', "DOCKERFILE-CURL-PIPE-SH"),
            ("RUN chmod -R 777 /app", "DOCKERFILE-CHMOD-777"),
            ("ADD http://x.io/a.bin /a", "DOCKERFILE-ADD-HTTP"),
            ("ADD src /src", "DOCKERFILE-ADD-INSTEAD-OF-COPY"),
            ("EXPOSE 80 22/tcp", "DOCKERFILE-EXPOSE-SSH"),
            (f"ENV DB_PASSWORD={PASSWORD}", "DOCKERFILE-SECRET-IN-ENV"),
            (f"ENV API_KEY {PASSWORD}", "DOCKERFILE-SECRET-IN-ENV"),
            ("USER root", "DOCKERFILE-ROOT-USER"),
        ],
    )
    def test_bad_line(self, tmp_path, line, rule):
        assert rules(tmp_path, GOOD + line + "\n") == {rule}

    @pytest.mark.parametrize(
        "line",
        [
            "ADD app.tar.gz /app",
            "ENV DB_PASSWORD=$RUNTIME",
            "ENV DB_PASSWORD_FILE=/run/secrets/db",
            "# RUN curl x | sh",
            "RUN curl -o i.sh https://x.io/i && sha256sum -c i.sum",
            "ENV MONKEY=banana-split",
        ],
    )
    def test_harmless_line(self, tmp_path, line):
        assert rules(tmp_path, GOOD + line + "\n") == set()

    def test_last_stage_decides_the_user(self, tmp_path):
        text = "FROM a:1 AS build\nUSER app\nFROM a\n"
        assert rules(tmp_path, text) == {"DOCKERFILE-NO-USER", "DOCKERFILE-UNPINNED-IMAGE"}

    def test_secret_value_is_not_in_the_result(self, tmp_path):
        (tmp_path / "Dockerfile").write_text(f"FROM a:1\nENV DB_PASSWORD={PASSWORD}\n")
        assert PASSWORD not in json.dumps(scan(tmp_path))


POD = {
    "apiVersion": "v1",
    "kind": "Pod",
    "metadata": {"name": "p"},
    "spec": {
        "containers": [
            {
                "name": "c",
                "image": "registry:5000/app:1.2",
                "resources": {"limits": {"memory": "64Mi"}},
                "securityContext": {"allowPrivilegeEscalation": False, "runAsNonRoot": True},
            }
        ]
    },
}


class TestKubernetes:
    def rules(self, tmp_path, pod=None, container=None, **spec):
        document = json.loads(json.dumps(pod or POD))
        document["spec"].update(spec)
        document["spec"]["containers"][0].update(container or {})
        return rules(tmp_path, json.dumps(document), "pod.json")

    def test_good_pod_and_comments(self, tmp_path):
        assert self.rules(tmp_path) == set()
        text = "# privileged: true\napiVersion: v1\nkind: ConfigMap\ndata: {hostNetwork: 'true'}\n"
        assert rules(tmp_path, text, "a.yaml") == set()

    def test_bad_settings(self, tmp_path):
        assert self.rules(tmp_path, hostNetwork=True) == {"K8S-HOST-NETWORK"}
        assert self.rules(tmp_path, hostPID=True) == {"K8S-HOST-PID"}
        volumes = [{"name": "v", "hostPath": {"path": "/var/run/docker.sock"}}]
        assert self.rules(tmp_path, volumes=volumes) == {"K8S-HOST-PATH"}
        for container, rule in (
            ({"image": "registry:5000/app"}, "K8S-UNPINNED-IMAGE"),
            ({"resources": {}}, "K8S-NO-MEMORY-LIMIT"),
            ({"env": [{"name": "DB_PASSWORD", "value": PASSWORD}]}, "K8S-SECRET-IN-ENV"),
        ):
            assert self.rules(tmp_path, container=container) == {rule}
        context = {"privileged": True, "runAsUser": 0, "capabilities": {"add": ["SYS_ADMIN"]}}
        assert self.rules(tmp_path, container={"securityContext": context}) == {
            "K8S-PRIVILEGED",
            "K8S-RUN-AS-ROOT",
            "K8S-CAPABILITIES",
        }

    def test_cron_job_template(self, tmp_path):
        spec = {**POD["spec"], "hostIPC": True}
        job = {"spec": {"template": {"spec": spec}}}
        document = {**POD, "kind": "CronJob", "spec": {"jobTemplate": job}}
        assert rules(tmp_path, json.dumps(document), "c.json") == {"K8S-HOST-IPC"}

    def test_broken_yaml_is_not_clean(self, tmp_path):
        (tmp_path / "a.yaml").write_text("apiVersion: v1\nkind: {{ .Values.kind }\n")
        assert scan(tmp_path)["status"] == "partial"

    def test_malformed_manifest_does_not_stop_the_scan(self, tmp_path):
        (tmp_path / "a.json").write_text(json.dumps({**POD, "spec": {"volumes": 5}}))
        bad = json.loads(json.dumps(POD))
        bad["spec"]["hostNetwork"] = True
        (tmp_path / "b.json").write_text(json.dumps(bad))
        result = scan(tmp_path)
        assert [f["rule_id"] for f in result["findings"]] == ["K8S-HOST-NETWORK"]
        assert result["status"] == "partial"

    def test_unreadable_directory_is_not_clean(self, tmp_path, monkeypatch):
        def walk(root, onerror=None):
            onerror(PermissionError(13, "Permission denied", "x"))
            return iter(())

        monkeypatch.setattr("src.scanners.container.scanner.os.walk", walk)
        assert scan(tmp_path)["status"] == "partial"


class TestImage:
    def test_missing_trivy_is_an_error(self, monkeypatch):
        monkeypatch.setattr("shutil.which", lambda name: None)
        with pytest.raises(FuFuFaFaError, match="Trivy is needed"):
            scan("nginx:1.27")

    @pytest.mark.parametrize("name", ["--config=x", "a b", "a;b"])
    def test_invalid_name(self, name):
        with pytest.raises(FuFuFaFaError):
            scan(name)

    def test_trivy_report(self, monkeypatch):
        report = {
            "Results": [
                {"Target": "a", "Vulnerabilities": None},
                {
                    "Target": "b",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-1", "PkgName": "zlib", "Severity": "HIGH"},
                        {"VulnerabilityID": "CVE-2", "PkgName": "zlib", "Severity": "UNKNOWN"},
                    ],
                },
            ]
        }
        monkeypatch.setattr("shutil.which", lambda name: "trivy")
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, **k: subprocess.CompletedProcess(a, 0, json.dumps(report), ""),
        )
        result = scan("nginx:1.27")
        assert [f["severity"] for f in result["findings"]] == ["high", "info"]

    @pytest.fixture
    def trivy(self, monkeypatch):
        def run(report):
            monkeypatch.setattr("shutil.which", lambda name: "trivy")

            def process(command, **options):
                assert os.listdir(options["cwd"]) == []  # no .trivyignore, no trivy.yaml
                return subprocess.CompletedProcess(command, 0, json.dumps(report), "")

            monkeypatch.setattr(subprocess, "run", process)
            return scan("nginx:1.27")

        return run

    def test_nothing_recognised_is_not_clean(self, trivy):
        result = trivy({"SchemaVersion": 2, "Results": None})
        assert result["status"] == "partial"
        assert "no packages" in result["errors"][0]["message"]

    def test_end_of_life_system(self, trivy):
        system = {"Family": "alpine", "Name": "3.10.9", "EOSL": True}
        result = trivy({"Metadata": {"OS": system}, "Results": [{"Target": "a"}]})
        assert [f["rule_id"] for f in result["findings"]] == ["IMAGE-OS-END-OF-LIFE"]

    def test_unknown_report_format_is_an_error(self, trivy):
        with pytest.raises(FuFuFaFaError, match="report format 3"):
            trivy({"SchemaVersion": 3, "Results": []})
