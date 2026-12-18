"""Shared fixtures. No test may reach the network or use the real AWS configuration."""

import os
import subprocess

# Read when moto is imported. Thousands of default images per region make tests slow.
os.environ["MOTO_EC2_LOAD_DEFAULT_AMIS"] = "false"

import pytest  # noqa: E402

os.environ["COLUMNS"] = "120"  # the width of the terminal changes tables

from src.config import get_settings  # noqa: E402


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch, tmp_path):
    """Ignore .env files, FUFUFAFA_* variables and AWS credentials of the developer."""
    for name in list(os.environ):
        if name.startswith(("FUFUFAFA_", "AWS_")):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.chdir(home)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def aws_credentials(monkeypatch):
    """Fake credentials for moto."""
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


@pytest.fixture
def git_repo(tmp_path):
    """Returns (path, commit), where commit(files, message) writes files and commits them."""
    path = tmp_path / "repo"
    path.mkdir()

    def git(*args: str) -> str:
        identity = ["-c", "user.name=Test", "-c", "user.email=test@example.com"]
        command = ["git", "-C", str(path), *identity, "-c", "commit.gpgsign=false", *args]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()

    def commit(files: dict, message: str = "change") -> str:
        for name, content in files.items():
            target = path / name
            if content is None:
                target.unlink()
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)
        git("add", "-A")
        git("commit", "-qm", message)
        return git("rev-parse", "HEAD")

    git("init", "-q", "-b", "main")
    commit.git = git
    return path, commit
