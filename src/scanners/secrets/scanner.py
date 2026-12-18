"""
Secret leak scanner for files, directories and git repositories.

Every text file is scanned, whatever its extension: keys are often stored in files
without one (id_rsa, .netrc). Anything that could not be read is reported as an error.
"""

import asyncio
import os
from collections.abc import Iterator
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Optional

from src.config import get_settings
from src.core.exceptions import ConfigurationError, FuFuFaFaError, SecretScanError
from src.core.logger import ScanLogger, get_logger
from src.core.rules_engine import CustomRule, RulesEngine, default_rules_dir
from src.scanners.base import BaseScanner, Finding
from src.scanners.secrets.detector import SecretDetector
from src.scanners.secrets.patterns import SecretPattern, get_all_patterns
from src.utils.git_helper import GitHelper, is_git_url, redact_url
from src.utils.progress import ScanProgress

logger = get_logger(__name__)

IGNORE_FILE = ".fufufafaignore"

# Matched against each directory name, never against part of a name or a parent path.
DEFAULT_EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".terraform",
    "site-packages",
    ".gradle",
}

BINARY_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".tiff",
    ".pdf",
    ".zip",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".jar",
    ".war",
    ".whl",
    ".so",
    ".dll",
    ".dylib",
    ".exe",
    ".o",
    ".a",
    ".class",
    ".pyc",
    ".pyo",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp3",
    ".mp4",
    ".avi",
    ".mov",
    ".webm",
    ".ogg",
    ".wav",
}


def load_rules(extra_path: Optional[str] = None) -> list[CustomRule]:
    """Bundled rules plus an optional extra file or directory. Fails on any broken rule."""
    engine = RulesEngine(
        rules_dir=str(default_rules_dir()), rules_files=[extra_path] if extra_path else []
    )
    rules = engine.rules
    if engine.problems:
        raise ConfigurationError("Invalid detection rules: " + "; ".join(engine.problems))
    return rules


def decode_text(content: bytes) -> Optional[str]:
    """Decode text in UTF-8 or UTF-16. Returns None for binary data."""
    if content[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return content.decode("utf-16", errors="replace")
    head = content[:8192]
    if b"\0" in head:
        # UTF-16 without a byte order mark: in mostly Latin text, every other byte is zero.
        even, odd = head[::2].count(0), head[1::2].count(0)
        half = max(1, len(head) // 2)
        if odd > 0.7 * half and even < 0.05 * half:
            return content.decode("utf-16-le", errors="replace")
        if even > 0.7 * half and odd < 0.05 * half:
            return content.decode("utf-16-be", errors="replace")
        return None
    return content.decode("utf-8-sig", errors="replace")


class SecretScanner(BaseScanner):
    """Finds hardcoded secrets with patterns, YAML rules and entropy analysis."""

    scanner_type = "secret"
    category = "secret"

    def __init__(
        self,
        scan_git_history: Optional[bool] = None,
        max_commits: Optional[int] = None,
        entropy_threshold: Optional[float] = None,
        patterns: Optional[list[SecretPattern]] = None,
        rules: Optional[list[CustomRule]] = None,
        rules_path: Optional[str] = None,
        exclude_patterns: Optional[list[str]] = None,
        use_entropy: bool = True,
        show_progress: bool = True,
        use_ignores: Optional[bool] = None,
    ):
        """
        Args left as None use the configured defaults.

        Args:
            scan_git_history: Scan all commits of all branches, not just current files
            max_commits: Maximum number of commits to scan
            entropy_threshold: Threshold for high-entropy detection
            patterns: Replace the built-in patterns
            rules: Replace the YAML rules
            rules_path: Extra YAML rule file or directory
            exclude_patterns: Extra globs to skip
            use_entropy: Report random-looking strings that match no rule
            show_progress: Show a progress bar
            use_ignores: Honour .fufufafaignore and "fufufafa:ignore" comments of the target.
                None: yes for local paths, no for git URLs, because the owner of the
                repository could hide everything
        """
        super().__init__()
        settings = get_settings()

        def default(value: Any, fallback: Any) -> Any:
            return fallback if value is None else value

        self._history_requested = scan_git_history is True
        self.scan_git_history = default(scan_git_history, settings.secret_scan_git_history)
        self.max_commits = default(max_commits, settings.secret_max_commits)
        threshold = default(entropy_threshold, settings.secret_entropy_threshold)
        self.max_file_size = settings.secret_max_file_size_mb * 1024 * 1024
        self.git_token = settings.git_token
        self.git_token_host = settings.git_token_host
        self.exclude_patterns = list(exclude_patterns or [])
        self.show_progress = show_progress
        self._detector = SecretDetector(
            get_all_patterns() if patterns is None else patterns,
            load_rules(rules_path or settings.secret_rules_path) if rules is None else rules,
            threshold if use_entropy else None,
        )
        self.use_ignores = use_ignores
        self._rules_path = rules_path or settings.secret_rules_path
        self._ignored: list[str] = []
        self._stats: dict[str, int] = {}

    async def scan(self, target: str) -> dict[str, Any]:
        """Scan a file, a directory, a local repository or a git URL."""
        return await asyncio.to_thread(self._scan, target)

    def _scan(self, target: str) -> dict[str, Any]:
        started_at = datetime.now(timezone.utc)
        self.clear_findings()
        self._detector.suppressed = 0
        self._stats = {
            "files_scanned": 0,
            "files_skipped_binary": 0,
            "files_excluded": 0,
            "files_ignored_by_target": 0,
            "directories_excluded": 0,
            "commits_scanned": 0,
            "bytes_scanned": 0,
        }
        shown = redact_url(target)
        log = ScanLogger("secret", shown)
        log.start()
        helper: Optional[GitHelper] = None
        try:
            if is_git_url(target):
                helper = GitHelper(target, self.git_token, self.git_token_host)
                root = Path(helper.path)
            else:
                root = Path(target).expanduser().resolve()
                if not root.exists():
                    raise SecretScanError(f"Target path does not exist: {target}")
                shown = str(root)
                if (root / ".git").exists():
                    helper = GitHelper(str(root))

            honour = not is_git_url(target) if self.use_ignores is None else self.use_ignores
            self._detector.inline_ignores = honour
            self._ignored = self._read_ignore_file(root) if honour else []
            current = self._scan_files(root)
            historic: list[Finding] = []
            history = self._history_status(root, helper)
            if helper is not None and history == "scanned":
                historic = self._scan_history(helper)
            for finding in self._merge(current, historic):
                self.add_finding(finding)
                log.finding(finding.severity.value, finding.title, finding.file_path)

            result = self.create_result(
                target=shown,
                started_at=started_at,
                metadata={
                    **self._stats,
                    "history": history,
                    "rules_active": self._detector.rule_count,
                    "suppressed_inline": self._detector.suppressed,
                    "ignores_used": honour,
                    "checks": self._checks(),
                    "excludes": sorted(self.exclude_patterns),
                    "ignored": sorted(self._ignored),
                    "limitations": self._limitations(root, honour),
                },
            )
            log.end(result.total_findings, len(result.errors))
            return result.to_dict()
        except FuFuFaFaError:
            raise
        except Exception as e:
            raise SecretScanError(f"Secret scan failed: {type(e).__name__}: {e}") from e
        finally:
            if helper is not None:
                helper.cleanup()

    def _checks(self) -> list[str]:
        """What was searched for. A baseline uses it to tell "fixed" from "not looked for"."""
        checks = ["patterns"]
        if self._detector.entropy_threshold is not None:
            checks.append(f"entropy {self._detector.entropy_threshold}")
        if self._rules_path:
            checks.append(f"rules {Path(self._rules_path).name}")
        return checks

    def _history_status(self, root: Path, helper: Optional[GitHelper]) -> str:
        """Say in the result whether the history was part of the scan, and why not."""
        if not self.scan_git_history:
            return "disabled"
        if helper is not None:
            return "scanned"
        inside = any((parent / ".git").exists() for parent in root.parents)
        status = "not_scanned_inside_a_repository" if inside else "not_a_repository"
        if self._history_requested:
            hint = "Scan the root of the repository instead" if inside else "No repository found"
            self.add_error("history", f"The git history was not scanned. {hint}")
        return status

    # -- files -----------------------------------------------------------------

    def _read_ignore_file(self, root: Path) -> list[str]:
        path = root / IGNORE_FILE
        if not root.is_dir() or not path.is_file():
            return []
        try:
            lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()]
        except (OSError, UnicodeDecodeError) as e:
            self.add_error("files", f"{IGNORE_FILE} was not used: {type(e).__name__}")
            return []
        return [ln for ln in lines if ln and not ln.startswith("#")]

    def _limitations(self, root: Path, honour: bool) -> list[str]:
        """What the target itself has left out of the scan."""
        if not honour:
            return (
                [f"The {IGNORE_FILE} of the target was not used. Use --ignores if you trust it"]
                if (root / IGNORE_FILE).is_file()
                else []
            )
        files, lines = self._stats["files_ignored_by_target"], self._detector.suppressed
        if not files and not lines:
            return []
        return [
            f"The target hides {files} files or directories with {IGNORE_FILE} and {lines} "
            'findings with "fufufafa:ignore". Use --no-ignores for code that you do not trust'
        ]

    @staticmethod
    def _matches(relative: str, patterns: list[str]) -> bool:
        parts = relative.split("/")
        for pattern in (p.rstrip("/") for p in patterns):
            if fnmatch(relative, pattern) or any(fnmatch(part, pattern) for part in parts):
                return True
            if fnmatch(relative, pattern + "/*"):
                return True
        return False

    def _is_excluded(self, relative: str) -> bool:
        """Check a path relative to the scan root."""
        if any(part in DEFAULT_EXCLUDED_DIRS for part in relative.split("/")[:-1]):
            return True
        if self._matches(relative, self.exclude_patterns):
            return True
        if Path(relative).suffix.lower() in BINARY_SUFFIXES:
            return True
        if self._ignored and self._matches(relative, self._ignored):
            self._stats["files_ignored_by_target"] += 1
            return True
        return False

    def _walk(self, root: Path) -> Iterator[tuple[Path, str]]:
        if root.is_file():
            yield root, root.name
            return

        def failed(error: OSError) -> None:
            self.add_error("files", f"Directory not readable: {error.strerror}")

        for folder, dirs, names in os.walk(root, onerror=failed):
            base = Path(folder)
            wanted = [
                d
                for d in dirs
                if not self._is_excluded((base / d / "_").relative_to(root).as_posix())
            ]
            self._stats["directories_excluded"] += len(dirs) - len(wanted)
            dirs[:] = sorted(wanted)
            for name in sorted(names):
                path = base / name
                relative = path.relative_to(root).as_posix()
                # Links may point outside the target, and sockets or pipes would block.
                if path.is_symlink() or not path.is_file():
                    continue
                if self._is_excluded(relative):
                    self._stats["files_excluded"] += 1
                    continue
                yield path, relative

    def _scan_files(self, root: Path) -> list[Finding]:
        files = list(self._walk(root))
        found: list[Finding] = []
        with ScanProgress(self.show_progress) as progress:
            progress.add_task("files", len(files), "Scanning files")
            for path, relative in files:
                progress.update("files")
                try:
                    if path.stat().st_size > self.max_file_size:
                        self.add_error("files", "File larger than the size limit was not scanned")
                        continue
                    content = path.read_bytes()
                except OSError as e:
                    self.add_error("files", f"File not readable: {e.strerror}")
                    continue
                found.extend(self._scan_content(content, relative))
                self._stats["files_scanned"] += 1
        return found

    def _scan_content(
        self, content: bytes, path: str, commit: Optional[str] = None
    ) -> list[Finding]:
        text = decode_text(content)
        if text is None:
            self._stats["files_skipped_binary"] += 1
            return []
        self._stats["bytes_scanned"] += len(content)
        return self._detector.detect(text, path, commit)

    # -- history ---------------------------------------------------------------

    def _scan_history(self, helper: GitHelper) -> list[Finding]:
        """Scan each distinct file version once, oldest first, so the first commit is named."""
        found: list[Finding] = []
        try:
            commits = helper.get_commits(self.max_commits)
            if helper.count_commits() > len(commits):
                self.add_error(
                    "history",
                    f"Only the newest {len(commits)} commits were scanned (--max-commits)",
                )
            if helper.is_shallow():
                self.add_error("history", "Shallow clone: older commits are not available")
            seen: set[tuple[str, str]] = set()
            with ScanProgress(self.show_progress) as progress:
                progress.add_task("commits", len(commits), "Scanning commits")
                for commit in reversed(commits):
                    progress.update("commits")
                    self._stats["commits_scanned"] += 1
                    for path, blob in helper.get_changed_blobs(commit):
                        if (blob.hexsha, path) in seen or self._is_excluded(path):
                            continue
                        seen.add((blob.hexsha, path))
                        if blob.size > self.max_file_size:
                            self.add_error(
                                "history", "File larger than the size limit was not scanned"
                            )
                            continue
                        found.extend(
                            self._scan_content(blob.data_stream.read(), path, commit.hexsha)
                        )
        except Exception as e:
            self.add_error("history", f"History scan stopped: {type(e).__name__}: {e}")
        return found

    @staticmethod
    def _merge(current: list[Finding], historic: list[Finding]) -> list[Finding]:
        """Add history findings that are no longer in the files, each secret once."""
        merged = list(current)
        for finding in current:
            finding.metadata["in_current_files"] = True

        # The identity tells two keys apart that look the same when they are masked.
        def key(finding: Finding) -> tuple[str, str]:
            return finding.fingerprint, finding.identity

        first: dict[tuple[str, str], Finding] = {}
        for finding in historic:
            first.setdefault(key(finding), finding)
        for finding in current:
            origin = first.pop(key(finding), None)
            if origin is not None:
                finding.commit_hash = origin.commit_hash
        known = {key(f) for f in current}
        for finding in first.values():
            if key(finding) not in known:
                finding.metadata["in_current_files"] = False
                merged.append(finding)
        return merged
