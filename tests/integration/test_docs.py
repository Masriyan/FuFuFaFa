"""The documentation may only show commands, options and settings that exist."""

import re
import shlex
from pathlib import Path

import pytest
import typer

from src.config.settings import Settings
from src.main import app

ROOT = Path(__file__).parents[2]
GUIDE = ROOT / "HOW_TO_USE.md"
DOCS = [GUIDE, *(ROOT / f"{n}.md" for n in ("README", "SECURITY", "CONTRIBUTING", "CHANGELOG"))]
DOCS += sorted(p for p in (ROOT / "docs").glob("*.md") if p.name != "ASSESSMENT.md")
# Read directly from the environment, not through Settings
OTHER_VARIABLES = {"env_file"}


def commands():
    for path in DOCS:
        for block in re.findall(r"```(?:bash|yaml)\n(.*?)```", path.read_text(), re.DOTALL):
            for line in block.splitlines():
                found = re.search(r"(?:^|run: |\s)fufufafa (?!/)(?P<rest>[^|>&]*)", line)
                if found and "docker build" not in line:
                    yield pytest.param(found["rest"], id=f"{path.name}: {found['rest'][:50]}")


@pytest.mark.parametrize("text", list(commands()))
def test_command_exists(text):
    command = typer.main.get_command(app)
    options = {"--help"}
    words = shlex.split(text, comments=True)
    while words and hasattr(command, "commands"):
        options |= {o for p in command.params for o in p.opts}
        if words[0].startswith("-"):
            break
        name = words.pop(0)
        assert name in command.commands, f"no such command: {name}"
        command = command.commands[name]
    options |= {o for p in command.params for o in [*p.opts, *p.secondary_opts]}
    for word in words:
        if word.startswith("-"):
            assert word.split("=")[0] in options, f"no such option: {word}"


def test_settings_exist():
    known = {*Settings.model_fields, *OTHER_VARIABLES}
    for path in [*DOCS, ROOT / ".env.example", ROOT / "docker-compose.yaml"]:
        for name in re.findall(r"FUFUFAFA_([A-Z_]+[A-Z])", path.read_text()):
            assert name.lower() in known, f"{path.name}: FUFUFAFA_{name}"


def test_every_setting_is_documented():
    text = (ROOT / "docs" / "CONFIGURATION.md").read_text()
    internal = {"app_name", "debug"}
    for name in {*Settings.model_fields, *OTHER_VARIABLES} - internal:
        assert f"FUFUFAFA_{name.upper()}" in text, name


def test_every_command_is_documented():
    text = (ROOT / "docs" / "CLI.md").read_text()
    for name, command in typer.main.get_command(app).commands.items():
        for sub in getattr(command, "commands", {None: command}):
            full = " ".join(filter(None, ("fufufafa", name, sub)))
            assert f"`{full}" in text, full


def anchors(path):
    """The anchors that GitHub makes from the headings of a file."""
    text = re.sub(r"```.*?```", "", path.read_text(), flags=re.DOTALL)
    titles = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", t.lower()).strip("\ufe0f").replace(" ", "-") for t in titles}


def test_links_point_to_headings():
    for path in DOCS:
        for link, anchor in re.findall(r"\]\((?!https?:)([^)#]*)#([^)]+)\)", path.read_text()):
            target = path.parent / link if link else path
            assert anchor in anchors(target), f"{path.name}: {link}#{anchor}"


def test_quoted_messages_exist():
    """A solution is useless if the program says something else."""
    source = "".join(p.read_text() for p in (ROOT / "src").rglob("*.py"))
    for message in (
        "Checkov is not installed",
        "Trivy is needed to scan images",
        "Failed to list regions",
        "Failed to assume role",
        "Target path does not exist",
        "Failed to clone",
        "File larger than the size limit was not scanned",
        "Only the newest",
        "Shallow clone: older commits are not available",
        "The git history was not scanned",
        "Scan the root of the repository instead",
        "File not readable",
        "No infrastructure code was found in the target",
        "A manifest is not valid YAML (a Helm template?)",
        "Checkov did not finish within",
        "Invalid configuration",
        "Is the database running?",
        "Set FUFUFAFA_WEBHOOK_URL to use --notify",
        "belongs to AWS account",
        "Cannot read baseline",
    ):
        assert message in source and message in GUIDE.read_text(), message


def test_links_point_to_files():
    for path in DOCS:
        for link in re.findall(r"\]\((?!https?:|#|mailto:)([^)#]+)", path.read_text()):
            assert (path.parent / link).exists(), f"{path.name}: {link}"
