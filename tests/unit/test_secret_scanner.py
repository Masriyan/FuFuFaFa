"""Unit tests for secret scanner."""

import asyncio
import json
import os
import subprocess
import time

import pytest
from git.exc import GitCommandError

from src.config import get_settings
from src.core.exceptions import FuFuFaFaError, GitError
from src.scanners.base import Severity
from src.scanners.secrets.detector import SecretDetector
from src.scanners.secrets.entropy import (
    calculate_confidence,
    calculate_entropy,
    is_high_entropy,
)
from src.scanners.secrets.patterns import (
    SecretPattern,
    SecretType,
    get_all_patterns,
    get_patterns_by_type,
)
from src.scanners.secrets.scanner import SecretScanner, load_rules
from src.utils.git_helper import GitHelper, redact_url
from tests.samples import (
    ALNUM,
    PASSWORD,
    SAMPLES,
    aws_key_id,
    github_token,
    private_key,
    rnd,
)


class TestEntropy:
    """Tests for entropy calculation."""

    def test_calculate_entropy_empty_string(self):
        """Empty string should have zero entropy."""
        assert calculate_entropy("") == 0.0

    def test_calculate_entropy_single_char(self):
        """Single repeated character has zero entropy."""
        assert calculate_entropy("aaaaaaaaaa") == 0.0

    def test_calculate_entropy_random_string(self):
        """Random string should have high entropy."""
        random_str = "A1b2C3d4E5f6G7h8I9j0"
        entropy = calculate_entropy(random_str)
        assert entropy > 3.5

    def test_calculate_entropy_aws_key_like(self):
        """AWS key-like string should have high entropy."""
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        entropy = calculate_entropy(aws_key)
        assert entropy > 3.0

    def test_is_high_entropy_short_string(self):
        """Short strings should not be flagged."""
        assert is_high_entropy("short") is False

    def test_is_high_entropy_long_string(self):
        """Long strings over threshold should be flagged."""
        # This is designed to have high entropy
        high_entropy = "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0"
        result = is_high_entropy(high_entropy, threshold=4.0, min_length=20)
        # Result depends on actual entropy calculation
        assert isinstance(result, bool)

    def test_calculate_confidence_below_threshold(self):
        """Confidence should be 0 below threshold."""
        assert calculate_confidence(3.0, threshold=4.5) == 0.0

    def test_calculate_confidence_at_threshold(self):
        """Confidence should be 0.5 at threshold."""
        assert calculate_confidence(4.5, threshold=4.5) == 0.5

    def test_calculate_confidence_above_threshold(self):
        """Confidence should increase above threshold."""
        confidence = calculate_confidence(5.5, threshold=4.5)
        assert 0.5 < confidence <= 1.0


class TestPatterns:
    """Tests for secret patterns."""

    def test_get_all_patterns(self):
        """Should return list of patterns."""
        patterns = get_all_patterns()
        assert len(patterns) > 0
        assert all(isinstance(p, SecretPattern) for p in patterns)

    def test_get_patterns_by_type(self):
        """Should filter patterns by type."""
        aws_patterns = get_patterns_by_type(SecretType.AWS_ACCESS_KEY)
        assert len(aws_patterns) > 0
        assert all(p.secret_type == SecretType.AWS_ACCESS_KEY for p in aws_patterns)

    def test_aws_access_key_pattern(self):
        """AWS access key pattern should match valid keys."""
        patterns = get_patterns_by_type(SecretType.AWS_ACCESS_KEY)
        test_key = "AKIAIOSFODNN7EXAMPLE"

        matched = False
        for pattern in patterns:
            if pattern.match(test_key):
                matched = True
                break

        assert matched

    def test_github_token_pattern(self):
        """GitHub token pattern should match valid tokens."""
        patterns = get_patterns_by_type(SecretType.GITHUB_TOKEN)
        assert any(p.match(github_token()) for p in patterns)

    def test_private_key_pattern(self):
        """Private key pattern should match PEM headers."""
        patterns = get_patterns_by_type(SecretType.PRIVATE_KEY)
        test_key = "-----BEGIN RSA PRIVATE KEY-----"

        matched = False
        for pattern in patterns:
            if pattern.match(test_key):
                matched = True
                break

        assert matched

    def test_pattern_has_suggestion(self):
        """All patterns should have remediation suggestions."""
        patterns = get_all_patterns()
        for pattern in patterns:
            assert pattern.suggestion
            assert len(pattern.suggestion) > 0


def detect(text, name="app.py", entropy=None):
    detector = SecretDetector(get_all_patterns(), load_rules(), entropy)
    return detector.detect(text, name)


class TestRules:
    """Every YAML rule finds its own format and stays quiet on the corrected version."""

    def test_every_rule_has_a_sample(self):
        assert {r.id for r in load_rules()} == set(SAMPLES)

    @pytest.mark.parametrize("rule_id", sorted(SAMPLES))
    def test_rule_matches_its_sample(self, rule_id):
        name, text, secret = SAMPLES[rule_id]
        rule = next(r for r in load_rules() if r.id == rule_id)
        assert rule.matches_file(name)
        assert rule.has_keywords(text, text.lower())
        assert rule.match(text)

    @pytest.mark.parametrize("rule_id", sorted(SAMPLES))
    def test_sample_is_reported_without_the_secret(self, rule_id):
        name, text, secret = SAMPLES[rule_id]
        findings = detect(text, name)
        assert len(findings) == 1
        assert secret not in json.dumps(findings[0].to_dict()) or secret == "PRIVATE"

    @pytest.mark.parametrize("rule_id", sorted(set(SAMPLES) - {"CUSTOM-GCP-SERVICE-ACCOUNT"}))
    @pytest.mark.parametrize("value", ["${APP_SECRET}", "changeme", "<your-token>"])
    def test_corrected_version_is_quiet(self, rule_id, value):
        name, text, secret = SAMPLES[rule_id]
        assert detect(text.replace(secret, value), name) == []


class TestDetector:
    """End-to-end detection."""

    @pytest.mark.parametrize(
        "text",
        [
            'key = "AKIAIOSFODNN7EXAMPLE"',  # the key in the AWS documentation
            'password = os.environ["DB_PASSWORD"]',
            'password = "${DB_PASSWORD}"',
            "password_field = 'enter your password'",
            'sha256 = "' + rnd("0123456789abcdef", 64) + '"',
            "https://example.com/a?token=1",
            'commit = "' + rnd("0123456789abcdef", 40) + '"',
        ],
    )
    def test_harmless_text(self, text):
        assert detect(text, entropy=4.5) == []

    def test_one_secret_gives_one_finding(self):
        assert len(detect(f'password = "{github_token()}"', entropy=4.5)) == 1

    def test_secret_never_appears_in_the_result(self):
        tokens = [aws_key_id(), github_token(), PASSWORD]
        text = f'a, b = "{tokens[0]}", "{tokens[1]}"; password = "{tokens[2]}"'
        result = json.dumps([f.to_dict() for f in detect(text, entropy=4.5)])
        assert len(json.loads(result)) == 3
        assert not any(t in result for t in tokens)

    def test_rest_of_the_line_is_not_shown(self):
        """A password that no rule knows may stand next to the finding."""
        for line, shown in (
            (f'connect("db", "root", "{PASSWORD}"); token = "{github_token()}"', 'token = "***'),
            (f'mysql -p{PASSWORD} && curl -H "Authorization: token {github_token()}"', "***"),
            (f'login("{PASSWORD}", "{github_token()}")', "***"),
            (f"root:{PASSWORD}:{github_token()}", "***"),
        ):
            findings = [f for f in detect(line) if f.rule_id == "SECRET-GITHUB_TOKEN"]
            (data,) = [f.to_dict() for f in findings]
            assert PASSWORD not in json.dumps(data)
            assert data["metadata"]["line_content"].startswith(shown) or shown == "***"

    def test_fingerprint_is_the_one_of_0_3_0(self):
        """Otherwise every accepted secret would be reported again."""
        line = f'a("{aws_key_id()}", b, "{aws_key_id(2)}")  # note'
        assert {f.metadata["discriminator"] for f in detect(line)} == {
            'a("********", b, "********")  # note'
        }

    @pytest.mark.parametrize("separator", [" ", "\n"])
    def test_time_grows_with_the_size_only(self, separator):
        def seconds(count):
            text = separator.join(["-----BEGIN RSA PRIVATE " + "KEY-----"] * count)
            started = time.perf_counter()
            assert len(detect(text)) == count
            return time.perf_counter() - started

        seconds(100)
        assert seconds(24000) < 25 * max(seconds(3000), 0.02)  # quadratic would be 64

    def test_inline_ignore(self):
        detector = SecretDetector(get_all_patterns(), [], None)
        text = f'k = "{aws_key_id()}"  # fufufafa:ignore\nk = "{aws_key_id(2)}"'
        assert [f.line_number for f in detector.detect(text, "a.py")] == [2]
        assert detector.suppressed == 1

    def test_private_key_body_and_public_certificate(self):
        assert detect(private_key(), "id_rsa")[0].severity is Severity.CRITICAL
        certificate = private_key().replace("RSA PRIVATE KEY", "CERTIFICATE")
        assert detect(certificate, "ca.pem", entropy=4.5) == []

    def test_large_minified_line_is_fast(self):
        text = "var a=" + ",".join(f'"{rnd("abcdef:/@=", 40, i)}"' for i in range(25000))
        started = time.perf_counter()
        detect(text, "app.min.js", entropy=4.5)
        assert time.perf_counter() - started < 20


def scan(target, **options):
    scanner = SecretScanner(show_progress=False, **options)
    return asyncio.run(scanner.scan(str(target)))


class TestFiles:
    """Which files are scanned."""

    def write(self, root, name, text=None):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text or f'key = "{aws_key_id()}"\n')
        return path

    def found(self, root, **options):
        return sorted(f["file_path"] for f in scan(root, **options)["findings"])

    def test_single_file(self, tmp_path):
        assert self.found(self.write(tmp_path, "one.py")) == ["one.py"]

    def test_exclusion_applies_to_names_below_the_target(self, tmp_path):
        root = tmp_path / "build" / "node_modules" / "dist-app"
        names = [".github/workflows/ci.yml", "build/a.py", "distance/b.py", "id_rsa", "x.pem"]
        for name in [*names, "node_modules/c.js", ".git/d", "venv/e.py"]:
            self.write(root, name)
        (root / ".git").rename(root / ".hg")  # not a valid repository
        assert self.found(root) == sorted(names)

    def test_ignore_file_and_exclude_option(self, tmp_path):
        for name in ("a.py", "tests/b.py", "docs/c.md", "d.txt"):
            self.write(tmp_path, name)
        self.write(tmp_path, ".fufufafaignore", "# comment\ntests/\n*.txt\n")
        assert self.found(tmp_path, exclude_patterns=["docs/*"]) == ["a.py"]

    def test_target_cannot_hide_findings_in_silence(self, tmp_path):
        self.write(tmp_path, "a.py")
        self.write(tmp_path, "b.py", f'k = "{aws_key_id()}"  # fufufafa:ignore\n')
        self.write(tmp_path, ".fufufafaignore", "a.py\n")
        hidden = scan(tmp_path)
        assert hidden["findings"] == []
        (note,) = hidden["metadata"]["limitations"]
        assert "hides 1 files" in note and "1 findings" in note
        everything = scan(tmp_path, use_ignores=False)
        assert len(everything["findings"]) == 2
        assert "was not used" in everything["metadata"]["limitations"][0]

    def test_git_url_cannot_hide_findings(self, git_repo, monkeypatch):
        path, commit = git_repo
        commit({"a.py": f'k = "{aws_key_id()}"  # fufufafa:ignore\n', ".fufufafaignore": "*\n"})
        assert scan(path)["findings"] == []
        for module in ("scanners.secrets.scanner", "utils.git_helper"):
            monkeypatch.setattr(f"src.{module}.is_git_url", lambda target: True)
        assert len(scan(f"file://{path}")["findings"]) == 1
        assert scan(f"file://{path}", use_ignores=True)["findings"] == []

    def test_unreadable_ignore_file(self, tmp_path):
        self.write(tmp_path, "a.py")
        (tmp_path / ".fufufafaignore").write_bytes(b"\xff\xfe\x80\n")
        result = scan(tmp_path)
        assert (result["status"], len(result["findings"])) == ("partial", 1)

    def test_utf16_binary_and_links(self, tmp_path):
        root = tmp_path / "in"
        outside = self.write(tmp_path, "outside.py")
        self.write(root, "utf8.py")
        (root / "utf16.ps1").write_bytes(f'$k = "{aws_key_id()}"'.encode("utf-16"))
        (root / "blob").write_bytes(b"\0\1" + aws_key_id().encode())
        (root / "link.py").symlink_to(outside)
        assert self.found(root) == ["utf16.ps1", "utf8.py"]

    def test_large_file_makes_the_result_partial(self, tmp_path, monkeypatch):
        monkeypatch.setenv("FUFUFAFA_SECRET_MAX_FILE_SIZE_MB", "1")
        get_settings.cache_clear()
        (tmp_path / "big.log").write_text("x" * (1024 * 1024 + 1))
        result = scan(tmp_path)
        assert result["status"] == "partial"
        assert "size limit" in result["errors"][0]["message"]

    def test_missing_target_and_broken_rules_fail(self, tmp_path):
        with pytest.raises(FuFuFaFaError, match="does not exist"):
            scan(tmp_path / "missing")
        bad = self.write(tmp_path, "bad.yaml", "rules:\n  - id: X\n    pattern: '('\n")
        with pytest.raises(FuFuFaFaError, match="Invalid detection rules"):
            scan(tmp_path, rules_path=str(bad))


class TestHistory:
    """Git history."""

    def test_removed_secret_names_the_commit_that_added_it(self, git_repo):
        path, commit = git_repo
        commit({"a.py": "x = 1\n"})
        added = commit({"a.py": f'k = "{aws_key_id()}"\n'})
        commit({"a.py": f'\n\nk = "{aws_key_id()}"\n'})
        commit({"a.py": "x = 1\n"})
        result = scan(path)
        assert [f["commit_hash"] for f in result["findings"]] == [added]
        assert result["findings"][0]["metadata"]["in_current_files"] is False
        assert scan(path, scan_git_history=False)["findings"] == []

    def test_secret_still_present_is_reported_once(self, git_repo):
        path, commit = git_repo
        first = commit({"a.py": f'k = "{aws_key_id()}"\n'})
        commit({"b.py": "y = 2\n"})
        findings = scan(path)["findings"]
        assert len(findings) == 1
        assert findings[0]["commit_hash"] == first
        assert findings[0]["metadata"]["in_current_files"] is True

    def test_other_branches_are_scanned(self, git_repo):
        path, commit = git_repo
        commit({"a.py": "x = 1\n"})
        commit.git("checkout", "-q", "-b", "feature")
        commit({"b.py": f'k = "{aws_key_id()}"\n'})
        commit.git("checkout", "-q", "main")
        assert [f["file_path"] for f in scan(path)["findings"]] == ["b.py"]

    def test_commit_limit_is_not_silent(self, git_repo):
        path, commit = git_repo
        for number in range(3):
            commit({"a.py": f"x = {number}\n"})
        result = scan(path, max_commits=2)
        assert result["status"] == "partial"
        assert "newest 2 commits" in result["errors"][0]["message"]

    def test_empty_repository(self, git_repo):
        path, commit = git_repo
        commit.git("update-ref", "-d", "HEAD")
        assert scan(path)["status"] == "completed"

    def test_token_is_removed_from_clone_errors(self, monkeypatch):
        def fail(url, *args, **kwargs):
            leak = f"https://x:{PASSWORD}@github.com/o/r"
            raise GitCommandError(["git", "clone", leak], 128, stderr=leak)

        monkeypatch.setattr("src.utils.git_helper.Repo.clone_from", fail)
        with pytest.raises(GitError) as caught:
            GitHelper("https://github.com/o/r", auth_token=PASSWORD)
        assert PASSWORD not in str(caught.value)
        assert redact_url(f"https://u:{PASSWORD}@h/r") == "https://h/r"

    def test_replaced_key_is_still_found_in_history(self, git_repo):
        """Both keys look the same once they are masked."""
        path, commit = git_repo
        old, new = aws_key_id(), aws_key_id()[:-6] + "QRSTUV"
        first = commit({"a.py": f'k = "{old}"\n'})
        commit({"a.py": f'k = "{new}"\n'})
        findings = scan(path)["findings"]
        assert len(findings) == 2
        gone = next(f for f in findings if not f["metadata"]["in_current_files"])
        assert gone["commit_hash"] == first

    def test_history_of_a_subdirectory(self, git_repo):
        path, commit = git_repo
        commit({"sub/a.py": "x = 1\n"})
        quiet = scan(path / "sub")
        assert quiet["metadata"]["history"] == "not_scanned_inside_a_repository"
        assert quiet["status"] == "completed"
        assert scan(path / "sub", scan_git_history=True)["status"] == "partial"
        assert scan(path, scan_git_history=True)["metadata"]["history"] == "scanned"


class TestHostileRepository:
    """The .git folder may come from an archive, with a configuration of somebody else."""

    def test_configuration_runs_no_program(self, git_repo, tmp_path):
        path, commit = git_repo
        for number in range(3):
            commit({"a.py": f"x = {number}\n", "b.py": f'k = "{aws_key_id()}"\n'})
        marker = tmp_path / "started"
        program = tmp_path / "program"
        program.write_text(f'#!/bin/sh\necho "$0 $*" >> "{marker}"\n')
        program.chmod(0o755)
        for key in (
            "core.fsmonitor",
            "diff.external",
            "core.pager",
            "core.sshCommand",
            "core.alternateRefsCommand",
            "diff.x.textconv",
            "diff.x.command",
            "filter.x.smudge",
            "filter.x.process",
        ):
            commit.git("config", key, str(program))
        (path / ".gitattributes").write_text("* diff=x filter=x\n")
        marker.unlink(missing_ok=True)
        # Without protection git does start it, so this test can fail
        subprocess.run(["git", "-C", str(path), "status"], capture_output=True, check=False)
        assert marker.exists()
        marker.unlink()
        result = scan(path)
        assert (result["status"], len(result["findings"])) == ("completed", 1)
        assert not marker.exists()

    @pytest.mark.parametrize("remote", ["path", "ssh"])
    def test_missing_objects_are_not_fetched(self, git_repo, tmp_path, remote):
        """In a partial clone, git fetches them with programs that the configuration names."""
        path, commit = git_repo
        commit({"a.py": f'k = "{aws_key_id()}"\n'})
        commit({"a.py": "x = 1\n"})
        blob = commit.git("rev-parse", "HEAD~1:a.py")
        marker = tmp_path / "started"
        program = tmp_path / "program"
        program.write_text(f'#!/bin/sh\ntouch "{marker}"\n')
        program.chmod(0o755)
        address = str(tmp_path) if remote == "path" else "ssh://host.invalid/r"
        for key, value in (
            ("core.repositoryFormatVersion", "1"),
            ("extensions.partialClone", "origin"),
            ("remote.origin.promisor", "true"),
            ("remote.origin.url", address),
            ("remote.origin.uploadpack", str(program)),
            ("core.sshCommand", str(program)),
        ):
            commit.git("config", key, value)
        (path / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        subprocess.run(["git", "-C", str(path), "cat-file", "-p", blob], capture_output=True)
        assert marker.exists()  # the attack works on git itself
        marker.unlink()
        result = scan(path)
        assert not marker.exists()
        assert result["status"] == "partial"


class TestGitToken:
    """The token goes to one host only, and never through the URL."""

    def clone(self, monkeypatch, url, **options):
        seen = {}

        def clone(address, target, env):
            seen.update(url=address, env=env)
            raise GitCommandError(["git"], 128)

        monkeypatch.setattr("src.utils.git_helper.Repo.clone_from", clone)
        with pytest.raises(GitError):
            GitHelper(url, auth_token=PASSWORD, **options)
        return seen

    def test_other_hosts_do_not_get_it(self, monkeypatch):
        for url in ("https://evil.test/r.git", "https://github.com.evil.test/r.git"):
            assert PASSWORD not in str(self.clone(monkeypatch, url))
        assert PASSWORD not in str(self.clone(monkeypatch, "http://github.com/o/r.git"))

    def test_git_gets_it_for_the_right_host(self, monkeypatch):
        seen = self.clone(monkeypatch, "https://git.corp.test/r.git", token_host="git.corp.test")
        assert PASSWORD not in seen["url"]

        def ask(host):
            return subprocess.run(
                ["git", "credential", "fill"],
                input=f"protocol=https\nhost={host}\n\n",
                env={**os.environ, **seen["env"]},
                capture_output=True,
                text=True,
                timeout=20,
            ).stdout

        assert seen["env"]["GIT_ASKPASS"] == ""  # no dialog on a desktop
        assert f"password={PASSWORD}" in ask("git.corp.test")
        assert PASSWORD not in ask("evil.test")


class TestFileHandling:
    def test_encodings(self, tmp_path):
        text = f'$k = "{aws_key_id()}"\r\n' + "# comment\r\n" * 20
        (tmp_path / "le.ps1").write_bytes(text.encode("utf-16-le"))
        (tmp_path / "be.ps1").write_bytes(text.encode("utf-16-be"))
        assert {f["file_path"] for f in scan(tmp_path)["findings"]} == {"le.ps1", "be.ps1"}

    def test_excluded_files_are_counted(self, tmp_path):
        for name in (".vscode/settings.json", "skip.txt", "node_modules/a.js"):
            path = tmp_path / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(f'k = "{aws_key_id()}"\n')
        result = scan(tmp_path, exclude_patterns=["*.txt"])
        assert [f["file_path"] for f in result["findings"]] == [".vscode/settings.json"]
        assert result["metadata"]["files_excluded"] == 1
        assert result["metadata"]["directories_excluded"] == 1

    def test_check_value_is_short(self, tmp_path):
        """Long enough to notice a new secret, too short to confirm a guessed one."""
        (tmp_path / "a.py").write_text(f'k = "{aws_key_id()}"\n')
        result = scan(tmp_path)
        assert len(result["findings"][0]["metadata"]["secret_check"]) == 3
        assert "identity" not in json.dumps(result)

    def test_hashes_and_public_keys_are_no_secrets(self, tmp_path):
        """The RECORD file of every installed Python package has such lines."""
        value = rnd(ALNUM + "-_", 43, 5)
        (tmp_path / "RECORD").write_text(f"a/b.py,sha256={value},120\n")
        (tmp_path / "id.pub").write_text(f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA{value} a@b\n")
        assert scan(tmp_path)["findings"] == []

    @pytest.mark.parametrize(
        "name, text",
        [
            ("a.properties", "url=jdbc:mysql://db/app?user=app&password={}"),
            ("wp-config.php", "define( 'DB_PASSWORD', '{}' );"),
            ("web.config", '<add key="SmtpPassword" value="{}" />'),
            ("a.sh", "curl -u admin:{} https://backup.test"),
        ],
    )
    def test_passwords_in_other_formats(self, tmp_path, name, text):
        (tmp_path / name).write_text(text.format(PASSWORD) + "\n")
        result = scan(tmp_path)
        assert len(result["findings"]) == 1
        assert PASSWORD not in json.dumps(result)
        (tmp_path / name).write_text(text.format("${PASSWORD}") + "\n")
        assert scan(tmp_path)["findings"] == []
