"""Git access for the secret scanner: cloning and history traversal."""

import os
import re
import shutil
import tempfile
from collections.abc import Iterator
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

from git import Blob, Commit, Repo
from git.exc import GitCommandError, InvalidGitRepositoryError, NoSuchPathError

from src.core.exceptions import GitError
from src.core.logger import get_logger

logger = get_logger(__name__)

_SAFE_CONFIG = {
    "core.fsmonitor": "false",
    "core.hooksPath": os.devnull,
    "diff.external": "",
    "core.sshCommand": "false",
    "core.pager": "cat",
}

_SCP_URL = re.compile(r"^[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+:[^\s]+$")


def is_git_url(target: str) -> bool:
    """True for https, http, ssh and git URLs, and for git@host:path."""
    return target.startswith(("https://", "http://", "ssh://", "git://")) or bool(
        _SCP_URL.match(target)
    )


def redact_url(url: str) -> str:
    """Remove user name and password from a URL before it is shown or stored."""
    if "://" not in url:
        return url
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))


def credential_environment(url: str, token: str) -> dict[str, str]:
    """
    Git settings that hand a token to one host, through the environment.

    In the URL, the token would be visible in the process list and would be written to
    the configuration of the clone. The empty helper comes first, so that git does not
    store the token in the credential helpers of the user.
    """
    parts = urlsplit(url)
    script = (
        '!f() { test "$1" = get && echo username=x-access-token '
        '&& echo "password=$FUFUFAFA_CLONE_TOKEN"; }; f'
    )
    first = int(os.environ.get("GIT_CONFIG_COUNT") or 0)
    return {
        "FUFUFAFA_CLONE_TOKEN": token,
        "GIT_CONFIG_COUNT": str(first + 2),
        f"GIT_CONFIG_KEY_{first}": "credential.helper",
        f"GIT_CONFIG_VALUE_{first}": "",
        f"GIT_CONFIG_KEY_{first + 1}": f"credential.https://{parts.netloc}.helper",
        f"GIT_CONFIG_VALUE_{first + 1}": script,
    }


def untrusted_repository_environment() -> dict[str, str]:
    """
    Git settings for reading a repository whose .git/config may come from an attacker.

    core.fsmonitor names a program that commands such as diff-tree start. A partial clone
    fetches missing objects by itself, and then starts programs named in the remote. Both
    are switched off here, because the environment wins over the repository.
    """
    first = int(os.environ.get("GIT_CONFIG_COUNT") or 0)
    environment = {
        "GIT_CONFIG_COUNT": str(first + len(_SAFE_CONFIG)),
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",  # older versions of git do not know GIT_NO_LAZY_FETCH
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "",
    }
    for i, (key, value) in enumerate(_SAFE_CONFIG.items(), first):
        environment[f"GIT_CONFIG_KEY_{i}"] = key
        environment[f"GIT_CONFIG_VALUE_{i}"] = value
    return environment


class GitHelper:
    """Opens a local repository, or clones a URL into a temporary directory."""

    def __init__(self, path: str, auth_token: Optional[str] = None, token_host: str = "github.com"):
        """
        Args:
            path: Local path or git URL
            auth_token: Access token for private https repositories
            token_host: The only host that gets the token
        """
        self._token_host = token_host.lower()
        self._temp_dir: Optional[str] = None
        self._repo: Optional[Repo] = None
        self.path = self._clone(path, auth_token) if is_git_url(path) else path

    def _clone(self, url: str, token: Optional[str]) -> str:
        self._temp_dir = tempfile.mkdtemp(prefix="fufufafa_")
        # No checkout hooks run on clone; a password prompt would hang, so it is off.
        # GIT_ASKPASS is set too: an empty value keeps git from opening SSH_ASKPASS dialogs.
        environment = {"GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": ""}
        parts = urlsplit(url)
        if token and parts.scheme == "https" and "@" not in parts.netloc:
            if self._token_host in (parts.netloc.lower(), parts.hostname):
                environment |= credential_environment(url, token)
            else:
                logger.warning(
                    "The git token is for %s and was not sent to %s. "
                    "Set FUFUFAFA_GIT_TOKEN_HOST to change this",
                    self._token_host,
                    parts.hostname,
                )
        try:
            Repo.clone_from(url, self._temp_dir, env=environment)
        except GitCommandError as e:
            self.cleanup()
            # The git error text repeats the URL, which may hold the token.
            raise GitError(
                f"Failed to clone {redact_url(url)} (git exit code {e.status})"
            ) from None
        return self._temp_dir

    @property
    def repo(self) -> Repo:
        """Get the Git repository object."""
        if self._repo is None:
            try:
                self._repo = Repo(self.path)
                self._repo.git.update_environment(**untrusted_repository_environment())
            except (InvalidGitRepositoryError, NoSuchPathError):
                raise GitError(f"Not a valid Git repository: {self.path}") from None
        return self._repo

    def count_commits(self) -> int:
        """Number of commits on all branches and tags."""
        return int(self.repo.git.rev_list("--all", "--count") or 0)

    def is_shallow(self) -> bool:
        """True when the clone does not hold the full history."""
        return str(self.repo.git.rev_parse("--is-shallow-repository")).strip() == "true"

    def get_commits(self, max_commits: int = 1000) -> list[Commit]:
        """Newest commits of all branches and tags. Empty for a repository without commits."""
        if self.count_commits() == 0:
            return []
        hashes = self.repo.git.rev_list("--all", f"--max-count={max_commits}").split()
        return [self.repo.commit(h) for h in hashes]

    def get_changed_blobs(self, commit: Commit) -> Iterator[tuple[str, Blob]]:
        """Files added or changed by a commit. For the first commit: every file."""
        if commit.parents:
            for change in commit.parents[0].diff(commit):
                if change.b_blob is not None and change.b_path:
                    yield change.b_path, change.b_blob
        else:
            for item in commit.tree.traverse():
                if isinstance(item, Blob):
                    yield str(item.path), item

    def cleanup(self) -> None:
        """Release git processes and delete the temporary clone."""
        if self._repo is not None:
            self._repo.close()
            self._repo = None
        if self._temp_dir:
            shutil.rmtree(self._temp_dir, ignore_errors=True)
            self._temp_dir = None

    def __enter__(self) -> "GitHelper":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.cleanup()
