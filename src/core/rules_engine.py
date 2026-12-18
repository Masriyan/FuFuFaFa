"""
YAML detection rules.

Rule files are validated strictly: a broken rule is reported with its file and
reason, never dropped in silence, because a missing rule looks like a clean scan.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Optional

import yaml

from src.core.exceptions import ConfigurationError
from src.scanners.base import Severity

REQUIRED_FIELDS = ("id", "name", "pattern", "severity", "description", "suggestion")
LIST_FIELDS = ("file_patterns", "exclude_patterns", "keywords")
OPTIONAL_FIELDS = (*LIST_FIELDS, "confidence", "enabled", "placeholders", "metadata")


@dataclass
class CustomRule:
    """
    One secret detection rule.

    ``pattern`` is case-sensitive unless it starts with ``(?i)``. When only part of
    the match is the secret, name that part ``(?P<secret>...)``: it is what gets
    masked, de-duplicated and checked for placeholders.
    """

    id: str
    name: str
    pattern: str
    severity: Severity
    description: str
    suggestion: str
    file_patterns: list[str] = field(default_factory=lambda: ["*"])
    exclude_patterns: list[str] = field(default_factory=list)
    confidence: float = 0.9
    keywords: list[str] = field(default_factory=list)
    enabled: bool = True
    placeholders: bool = False  # True: also drop values such as "changeme"
    metadata: dict[str, Any] = field(default_factory=dict)
    source: str = ""

    def __post_init__(self) -> None:
        self.regex = re.compile(self.pattern, re.MULTILINE)
        self._keywords = [k.lower() for k in self.keywords]

    def matches_file(self, file_path: str) -> bool:
        """Check include and exclude globs against the relative path and the file name."""
        names = (file_path, file_path.rsplit("/", 1)[-1])
        if any(fnmatch(n, p) for p in self.exclude_patterns for n in names):
            return False
        return any(fnmatch(n, p) for p in self.file_patterns for n in names)

    def has_keywords(self, content: str, lowered: Optional[str] = None) -> bool:
        """Cheap check before the regex runs. Pass ``lowered`` to avoid lowering twice."""
        if not self._keywords:
            return True
        text = content.lower() if lowered is None else lowered
        return any(k in text for k in self._keywords)

    def match(self, content: str) -> list[re.Match[str]]:
        """Find all matches in content."""
        return list(self.regex.finditer(content))


def parse_rule(data: Any, source: str = "") -> CustomRule:
    """Build a rule from YAML data. Raises ConfigurationError that names the problem."""
    if not isinstance(data, dict):
        raise ConfigurationError(f"{source}: a rule must be a mapping")
    label = f"{source}: rule {data.get('id', '(no id)')}"
    missing = [f for f in REQUIRED_FIELDS if not str(data.get(f) or "").strip()]
    if missing:
        raise ConfigurationError(f"{label}: missing {', '.join(missing)}")
    unknown = sorted(set(map(str, data)) - {*REQUIRED_FIELDS, *OPTIONAL_FIELDS})
    if unknown:
        raise ConfigurationError(f"{label}: unknown field {', '.join(unknown)}")
    try:
        severity = Severity(str(data["severity"]).lower())
    except ValueError:
        raise ConfigurationError(f"{label}: invalid severity '{data['severity']}'") from None
    for name in LIST_FIELDS:
        value = data.get(name, [])
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            raise ConfigurationError(f"{label}: {name} must be a list of text values")
    confidence = data.get("confidence", 0.9)
    if (
        isinstance(confidence, bool)
        or not isinstance(confidence, (int, float))
        or not 0 <= confidence <= 1
    ):
        raise ConfigurationError(f"{label}: confidence must be between 0 and 1")
    for name in ("enabled", "placeholders"):
        if not isinstance(data.get(name, False), bool):
            raise ConfigurationError(f"{label}: {name} must be true or false")
    try:
        rule = CustomRule(**{**data, "id": str(data["id"]), "severity": severity, "source": source})
    except (re.error, TypeError) as e:
        raise ConfigurationError(f"{label}: invalid pattern: {e}") from None
    if rule.regex.search(""):
        raise ConfigurationError(f"{label}: pattern matches empty text")
    return rule


def default_rules_dir() -> Path:
    """Bundled rules: ``rules/`` in a checkout, ``src/rules`` in an installed wheel."""
    package = Path(__file__).resolve().parent.parent
    installed = package / "rules"
    return installed if installed.is_dir() else package.parent / "rules"


class RulesEngine:
    """Loads and holds detection rules."""

    def __init__(
        self,
        rules_dir: Optional[str] = None,
        rules_files: Optional[Iterable[str]] = None,
    ):
        self.paths: list[Path] = [Path(p) for p in ([rules_dir] if rules_dir else [])]
        self.paths += [Path(p) for p in rules_files or []]
        self._rules: list[CustomRule] = []
        self.problems: list[str] = []
        self._loaded = False

    @property
    def rules(self) -> list[CustomRule]:
        """All valid rules, loaded on first use."""
        if not self._loaded:
            self.load_rules()
        return self._rules

    def load_rules(self) -> None:
        """Load every source. Problems are collected in ``self.problems``."""
        self._rules, self.problems, self._loaded = [], [], True
        seen: dict[str, str] = {}
        for path in self.paths:
            if path.is_dir():
                files = sorted([*path.glob("**/*.yaml"), *path.glob("**/*.yml")])
                if not files:
                    self.problems.append(f"{path}: no rule files found")
            elif path.is_file():
                files = [path]
            else:
                self.problems.append(f"{path}: not found")
                continue
            for file in files:
                self._load_file(file, seen)

    def _load_file(self, path: Path, seen: dict[str, str]) -> None:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, OSError, UnicodeDecodeError) as e:
            self.problems.append(f"{path}: cannot be read: {' '.join(str(e).split())}")
            return
        items = data.get("rules") if isinstance(data, dict) else None
        if not isinstance(items, list) or not items:
            self.problems.append(f"{path}: expected a non-empty 'rules' list")
            return
        for item in items:
            try:
                rule = parse_rule(item, path.name)
            except ConfigurationError as e:
                self.problems.append(str(e))
                continue
            if rule.id in seen:
                self.problems.append(
                    f"{path.name}: duplicate rule {rule.id} (first in {seen[rule.id]})"
                )
                continue
            seen[rule.id] = path.name
            self._rules.append(rule)

    def add_rule(self, rule: CustomRule) -> None:
        """Add a rule to the engine."""
        self.rules.append(rule)

    def get_rule_by_id(self, rule_id: str) -> Optional[CustomRule]:
        """Get a rule by its ID."""
        return next((r for r in self.rules if r.id == rule_id), None)

    def get_rules_for_file(self, file_path: str) -> list[CustomRule]:
        """Enabled rules that apply to a file."""
        return [r for r in self.rules if r.enabled and r.matches_file(file_path)]


def load_rules_from_file(path: str) -> list[CustomRule]:
    """Load one file. Raises ConfigurationError when anything in it is invalid."""
    engine = RulesEngine(rules_files=[path])
    rules = engine.rules
    if engine.problems:
        raise ConfigurationError("; ".join(engine.problems))
    return rules
