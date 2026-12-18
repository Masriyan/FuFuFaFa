"""
Finds secrets in one piece of text.

Kept free of file, git and network access, so that every caller (files, git
history, Lambda environment variables) shares the same rules, the same
de-duplication and the same masking.
"""

import hashlib
import hmac
import re
import secrets
from bisect import bisect_right, insort
from dataclasses import dataclass
from itertools import accumulate
from typing import Any, Optional

from src.core.rules_engine import CustomRule
from src.scanners.base import Finding, Severity
from src.scanners.secrets.entropy import calculate_confidence, find_high_entropy_strings
from src.scanners.secrets.patterns import SecretPattern, SecretType

IGNORE_MARKER = "fufufafa:ignore"
MAX_CONTEXT = 160

# Generated files full of hashes. Patterns still run on them, entropy does not.
NO_ENTROPY_FILES = [
    "*.lock",
    "*-lock.json",
    "*-lock.yaml",
    "go.sum",
    "*.min.js",
    "*.min.css",
    "*.map",
    "*.svg",
    "*.ipynb",
    "*.pem",
    "*.crt",
    "*.cer",
    "*.csv",
]

_PLACEHOLDER = re.compile(r"""(?ix)
    ^(?:\$|%|\{|<|\[|@|\*|\.\.\.)                # ${VAR}, %(x)s, {{ x }}, <token>, ***
    | \$\{ | \{\{ | \{[a-z_][\w.]*\} | %s | %\(   # interpolation inside the value
    | change_?-?me | placeholder | replace_?-?(?:me|with|this) | dummy | redacted | your[_-]
    | example | sample | insert[_-] | todo | x{4,} | \*{3,} | \.{3}
    | ^(?:none|null|true|false|undefined|password\d{0,3}|passwd|secret|pass|pwd|token|string
         |test(?:ing)?|user(?:name)?|admin|default|empty|required|optional|unknown|disabled|enabled)$
    | ^(?:os|process|env|self|this|config|settings|var|local|data|module|secrets|params|args)[.\[]
    | ^(?:/|\./|\.\./|[a-z]:\\|https?://|arn:)     # paths, plain URLs and ARNs
    | ^vault: | ^ref\+ | ^op:// | ^ssm: | ^enc\[ | secretsmanager
    """)


def is_placeholder(value: str) -> bool:
    """True for values that stand in for a secret: ${VAR}, changeme, <token>."""
    if len(set(value)) <= 3 or _PLACEHOLDER.search(value):
        return True
    # Words only, such as "reset_password_title" or "forgot-password": names, not secrets.
    return bool(re.fullmatch(r"[a-z]+(?:[_.:-][a-z]+)+|[A-Z]+(?:_[A-Z]+)+", value))


def is_documented_sample(value: str) -> bool:
    """Published sample credentials and masked tokens, for rules with an exact format."""
    return value.endswith(("EXAMPLE", "EXAMPLEKEY")) or bool(re.search(r"(.)\1{9,}", value))


def mask_secret(secret: str) -> str:
    """Keep only what is needed to recognise the credential. The length is hidden."""
    if secret.startswith("-----BEGIN"):
        return secret.split("\n", 1)[0].split("\\n", 1)[0][:60] + " ********"
    return f"{secret[:4]}********" if len(secret) >= 16 else "********"


_PROCESS_KEY = secrets.token_bytes(32)


def secret_identity(secret: str) -> str:
    """Compares two secrets inside this process. Useless outside of it."""
    return hmac.new(_PROCESS_KEY, secret.encode("utf-8", "replace"), hashlib.sha256).hexdigest()


def secret_check(secret: str) -> str:
    """
    Twelve bits that tell a replaced secret from the old one in a baseline.

    It is this short on purpose. One in 4,096 wrong guesses fits as well, so the value
    cannot confirm a guessed password.
    """
    return hashlib.sha256(b"fufufafa" + secret.encode("utf-8", "replace")).hexdigest()[:3]


@dataclass
class _Candidate:
    rule_id: str
    severity: Severity
    title: str
    description: str
    suggestion: str
    confidence: float
    secret_type: str
    start: int
    end: int
    entropy: Optional[float] = None


class SecretDetector:
    """Runs patterns, YAML rules and entropy analysis on text."""

    def __init__(
        self,
        patterns: list[SecretPattern],
        rules: list[CustomRule],
        entropy_threshold: Optional[float] = 4.5,
    ):
        """``entropy_threshold=None`` switches entropy analysis off."""
        self.entropy_threshold = entropy_threshold
        self.suppressed = 0
        self.inline_ignores = True  # honour "fufufafa:ignore" comments in the text
        self._no_entropy = _as_rule("", NO_ENTROPY_FILES)
        # Built-in patterns and YAML rules are evaluated in the same way.
        self._rules: list[tuple[CustomRule, str]] = [(r, r.id.lower()) for r in rules if r.enabled]
        for p in patterns:
            rule = CustomRule(
                id=f"SECRET-{p.secret_type.value.upper()}",
                name=p.name,
                pattern=p.pattern,
                severity=p.severity,
                description=p.description,
                suggestion=p.suggestion,
                file_patterns=p.file_patterns,
                confidence=p.confidence,
                keywords=p.keywords,
                placeholders=p.placeholders,
            )
            self._rules.append((rule, p.secret_type.value))

    @property
    def rule_count(self) -> int:
        """Number of active rules."""
        return len(self._rules)

    def detect(self, text: str, file_path: str, commit_hash: Optional[str] = None) -> list[Finding]:
        """Return masked findings for one text."""
        candidates = self._collect(text, file_path)
        if not candidates:
            return []

        newlines = [i for i, c in enumerate(text) if c == "\n"]
        spans = sorted((c.start, c.end) for c in candidates)
        # Highest end up to each span: finds the first span that matters without a full search.
        ends = list(accumulate((end for _, end in spans), max))
        marked: dict[int, bool] = {}
        findings = []
        for c in sorted(self._resolve(candidates), key=lambda c: c.start):
            line = bisect_right(newlines, c.start - 1)
            line_start = newlines[line - 1] + 1 if line else 0
            line_end = newlines[line] if line < len(newlines) else len(text)
            if line not in marked:  # one line can hold thousands of candidates
                marked[line] = self.inline_ignores and (
                    text.find(IGNORE_MARKER, line_start, line_end) >= 0
                )
            if marked[line]:
                self.suppressed += 1
                continue
            value = text[c.start : c.end]
            metadata: dict[str, Any] = {
                "secret_type": c.secret_type,
                "matched_value": mask_secret(value),
                "secret_check": secret_check(value),
                "line_content": _shown(text, line_start, c.start),
                # Goes into the fingerprint only, so baselines from 0.3.0 stay valid.
                "discriminator": _redact(text, line_start, line_end, spans, ends, c.start),
            }
            if c.entropy is not None:
                metadata["entropy"] = round(c.entropy, 2)
            findings.append(
                Finding(
                    rule_id=c.rule_id,
                    severity=c.severity,
                    title=c.title,
                    description=c.description,
                    file_path=file_path,
                    line_number=line + 1,
                    commit_hash=commit_hash,
                    suggestion=c.suggestion,
                    confidence=round(c.confidence, 2),
                    metadata=metadata,
                    identity=secret_identity(value),
                )
            )
        return findings

    def _collect(self, text: str, file_path: str) -> list[_Candidate]:
        lowered = text.lower()
        found = []
        for rule, secret_type in self._rules:
            if not rule.has_keywords(text, lowered) or not rule.matches_file(file_path):
                continue
            named = "secret" in rule.regex.groupindex
            for m in rule.regex.finditer(text):
                start, end = m.span("secret") if named and m["secret"] else m.span()
                value = text[start:end]
                if is_documented_sample(value) or (rule.placeholders and is_placeholder(value)):
                    continue
                found.append(
                    _Candidate(
                        rule.id,
                        rule.severity,
                        rule.name,
                        rule.description,
                        rule.suggestion,
                        rule.confidence,
                        secret_type,
                        start,
                        end,
                    )
                )
        if self.entropy_threshold is not None and not self._no_entropy.matches_file(file_path):
            for item in find_high_entropy_strings(text, self.entropy_threshold):
                if is_documented_sample(item["value"]):
                    continue
                found.append(
                    _Candidate(
                        "SECRET-HIGH-ENTROPY",
                        Severity.LOW,
                        "High Entropy String",
                        "A random-looking string that may be a secret",
                        "Check whether this string is a credential. If not, add a baseline entry",
                        # Entropy alone is weak evidence, so any rule match wins over it.
                        min(0.55, calculate_confidence(item["entropy"], self.entropy_threshold)),
                        SecretType.HIGH_ENTROPY.value,
                        item["start"],
                        item["end"],
                        item["entropy"],
                    )
                )
        return found

    @staticmethod
    def _resolve(candidates: list[_Candidate]) -> list[_Candidate]:
        """One finding per stretch of text: the most confident rule wins."""
        kept: list[_Candidate] = []
        taken: list[tuple[int, int]] = []
        ordered = sorted(candidates, key=lambda c: (-c.confidence, c.severity.rank, c.start))
        for c in ordered:
            i = bisect_right(taken, (c.start, c.end))
            before = i > 0 and taken[i - 1][1] > c.start
            after = i < len(taken) and taken[i][0] < c.end
            if before or after:
                continue
            insort(taken, (c.start, c.end))
            kept.append(c)
        return kept


def _as_rule(pattern: str, files: list[str]) -> CustomRule:
    return CustomRule("", "", pattern, Severity.INFO, "", "", file_patterns=files)


def _redact(
    text: str, start: int, end: int, spans: list[tuple[int, int]], ends: list[int], focus: int
) -> str:
    """
    The line with every candidate secret on it masked, shortened around the finding.

    Never show this: a password next to the finding that no rule knows is still in it.
    """
    start = max(start, focus - MAX_CONTEXT)
    end = min(end, focus + MAX_CONTEXT)
    out, pos = [], start
    for i in range(bisect_right(ends, start), len(spans)):
        s, e = spans[i]
        if s >= end:
            break
        if e <= pos:
            continue
        out.append(text[pos : max(pos, s)])
        out.append("********")
        pos = e
    if pos < end:
        out.append(text[pos:end])
    return "".join(out).strip()


# The name that a value is assigned to, directly before it: password = "
_ASSIGNED = re.compile(
    r"""(?:^|[\s{\[(,;<])(["']?[A-Za-z_][\w.-]{0,63}["']?\s{0,8}(?:=>|:=|=|:)\s{0,8}"""
    r"""(?:(?:Bearer|Basic|token)\s)?["'`]?)\Z""",
    re.IGNORECASE,
)


def _shown(text: str, line_start: int, start: int) -> str:
    """The masked secret and the name it is assigned to. Nothing else from the line."""
    name = _ASSIGNED.search(text[max(line_start, start - MAX_CONTEXT) : start])
    return (name[1] if name else "") + "********"
