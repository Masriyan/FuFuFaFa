"""
Built-in secret patterns.

Patterns are case-sensitive unless they start with ``(?i)``. A named group
``secret`` marks the sensitive part. Keywords are a pre-filter: the regex runs only
when the file contains at least one of them. Further rules live in ``rules/*.yaml``.
"""

import re
from dataclasses import dataclass, field
from enum import Enum

from src.scanners.base import Severity


class SecretType(str, Enum):
    """Types of secrets that can be detected."""

    AWS_ACCESS_KEY = "aws_access_key"
    AWS_SECRET_KEY = "aws_secret_key"
    AWS_SESSION_TOKEN = "aws_session_token"
    PRIVATE_KEY = "private_key"
    PGP_PRIVATE_KEY = "pgp_private_key"
    GITHUB_TOKEN = "github_token"
    GITHUB_APP_TOKEN = "github_app_token"
    GITLAB_TOKEN = "gitlab_token"
    SLACK_TOKEN = "slack_token"
    SLACK_WEBHOOK = "slack_webhook"
    GOOGLE_API_KEY = "google_api_key"
    GOOGLE_OAUTH = "google_oauth"
    JWT = "jwt"
    GENERIC_API_KEY = "generic_api_key"
    GENERIC_SECRET = "generic_secret"
    DATABASE_URL = "database_url"
    BEARER_TOKEN = "bearer_token"
    BASIC_AUTH = "basic_auth"
    STRIPE_KEY = "stripe_key"
    TWILIO_KEY = "twilio_key"
    SENDGRID_KEY = "sendgrid_key"
    NPM_TOKEN = "npm_token"
    PYPI_TOKEN = "pypi_token"
    HEROKU_KEY = "heroku_key"
    TELEGRAM_TOKEN = "telegram_token"
    DISCORD_TOKEN = "discord_token"
    SENTRY_DSN = "sentry_dsn"
    HIGH_ENTROPY = "high_entropy"


@dataclass
class SecretPattern:
    """Definition of a secret detection pattern."""

    name: str
    secret_type: SecretType
    pattern: str
    severity: Severity
    description: str
    suggestion: str
    confidence: float = 0.9
    keywords: list[str] = field(default_factory=list)
    file_patterns: list[str] = field(default_factory=lambda: ["*"])
    placeholders: bool = False  # True: drop values such as "changeme"

    def __post_init__(self) -> None:
        self.regex = re.compile(self.pattern, re.MULTILINE)

    def match(self, text: str) -> list[re.Match[str]]:
        """Find all matches in text."""
        return list(self.regex.finditer(text))


# Not preceded by a token character, so a match never starts in the middle of a word.
_START = r"(?<![A-Za-z0-9_-])"

# Files where values are normally written without quotes.
CONFIG_FILES = [
    "*.env",
    "*.env.*",
    ".env*",
    "*.ini",
    "*.cfg",
    "*.conf",
    "*.config",
    "*.properties",
    "*.yaml",
    "*.yml",
    "*.toml",
    "*.tfvars",
    "credentials",
    "*credentials*",
    ".npmrc",
    ".pypirc",
]

AWS_PATTERNS = [
    SecretPattern(
        name="AWS Access Key ID",
        secret_type=SecretType.AWS_ACCESS_KEY,
        pattern=r"(?<![A-Za-z0-9/+])(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Za-z0-9/+=])",
        severity=Severity.CRITICAL,
        description="AWS access key ID found",
        suggestion="Deactivate the key in IAM, then use IAM roles or short-lived credentials",
        confidence=0.95,
        keywords=["AKIA", "ASIA"],
    ),
    SecretPattern(
        name="AWS Secret Access Key",
        secret_type=SecretType.AWS_SECRET_KEY,
        pattern=r"(?i)\b(?:aws|amazon)?_?secret_?(?:access)?_?key[\x22\x27]?\s{0,10}(?:=|:|=>)\s{0,10}[\x22\x27]?(?P<secret>[a-z0-9/+]{40})(?![a-z0-9/+=])",
        severity=Severity.CRITICAL,
        description="AWS secret access key found",
        suggestion="Deactivate the key in IAM, then use IAM roles or short-lived credentials",
        confidence=0.97,
        keywords=["secret"],
    ),
    SecretPattern(
        name="AWS Session Token",
        secret_type=SecretType.AWS_SESSION_TOKEN,
        pattern=r"(?i)\baws_?session_?token[\x22\x27]?\s{0,10}(?:=|:|=>)\s{0,10}[\x22\x27]?(?P<secret>[a-z0-9/+=]{100,2000})",
        severity=Severity.HIGH,
        description="AWS session token found",
        suggestion="Session tokens must not be stored. Revoke the role session",
        confidence=0.95,
        keywords=["session"],
    ),
]

PRIVATE_KEY_PATTERNS = [
    SecretPattern(
        name="Private Key",
        secret_type=SecretType.PRIVATE_KEY,
        pattern=r"-----BEGIN (?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----[\s\S]{0,200}?[A-Za-z0-9+/]{40}[A-Za-z0-9+/=\\\s]{0,20000}",
        severity=Severity.CRITICAL,
        description="Private key with key material found",
        suggestion="Generate a new key pair, replace the public key everywhere, and store the new key in a secrets manager",
        confidence=0.99,
        keywords=["PRIVATE KEY-----"],
    ),
    SecretPattern(
        name="Private Key Header",
        secret_type=SecretType.PRIVATE_KEY,
        pattern=r"-----BEGIN (?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----",
        severity=Severity.LOW,
        description="Private key header without readable key material. Often code or documentation",
        suggestion="Check that no key material is stored next to this header",
        confidence=0.3,
        keywords=["PRIVATE KEY-----"],
    ),
    SecretPattern(
        name="PGP Private Key",
        secret_type=SecretType.PGP_PRIVATE_KEY,
        pattern=r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]{0,400}?[A-Za-z0-9+/]{40}[A-Za-z0-9+/=\\\s]{0,40000}",
        severity=Severity.CRITICAL,
        description="PGP private key found",
        suggestion="Revoke the key and publish a new one",
        confidence=0.99,
        keywords=["PGP PRIVATE KEY"],
    ),
]

GITHUB_PATTERNS = [
    SecretPattern(
        name="GitHub Personal Access Token",
        secret_type=SecretType.GITHUB_TOKEN,
        pattern=r"(?:ghp_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})(?![A-Za-z0-9_])",
        severity=Severity.CRITICAL,
        description="GitHub personal access token found",
        suggestion="Revoke the token on GitHub and check the security log",
        confidence=0.98,
        keywords=["ghp_", "github_pat_"],
    ),
    SecretPattern(
        name="GitHub OAuth Token",
        secret_type=SecretType.GITHUB_TOKEN,
        pattern=_START + r"gho_[A-Za-z0-9]{36,255}(?![A-Za-z0-9_])",
        severity=Severity.CRITICAL,
        description="GitHub OAuth token found",
        suggestion="Revoke the token on GitHub and check the security log",
        confidence=0.98,
        keywords=["gho_"],
    ),
    SecretPattern(
        name="GitHub App Token",
        secret_type=SecretType.GITHUB_APP_TOKEN,
        pattern=_START + r"gh[us]_[A-Za-z0-9]{36,255}(?![A-Za-z0-9_])",
        severity=Severity.CRITICAL,
        description="GitHub App token found",
        suggestion="Revoke the token on GitHub and check the security log",
        confidence=0.98,
        keywords=["ghu_", "ghs_"],
    ),
    SecretPattern(
        name="GitHub Refresh Token",
        secret_type=SecretType.GITHUB_TOKEN,
        pattern=_START + r"ghr_[A-Za-z0-9]{36,255}(?![A-Za-z0-9_])",
        severity=Severity.HIGH,
        description="GitHub refresh token found",
        suggestion="Revoke the token on GitHub and check the security log",
        confidence=0.98,
        keywords=["ghr_"],
    ),
]

GITLAB_PATTERNS = [
    SecretPattern(
        name="GitLab Personal Access Token",
        secret_type=SecretType.GITLAB_TOKEN,
        pattern=_START + r"glpat-[A-Za-z0-9_-]{20,300}(?:\.[A-Za-z0-9.]{2,40})?",
        severity=Severity.CRITICAL,
        description="GitLab personal access token found",
        suggestion="Revoke the token in GitLab and use CI/CD variables",
        confidence=0.98,
        keywords=["glpat-"],
    ),
]

SLACK_PATTERNS = [
    SecretPattern(
        name="Slack Token",
        secret_type=SecretType.SLACK_TOKEN,
        pattern=_START + r"xox[abposr]-(?:\d{8,15}-){1,3}[A-Za-z0-9-]{20,80}",
        severity=Severity.HIGH,
        description="Slack bot, user or workspace token found",
        suggestion="Rotate the token in the Slack app settings",
        confidence=0.97,
        keywords=["xox"],
    ),
    SecretPattern(
        name="Slack Webhook URL",
        secret_type=SecretType.SLACK_WEBHOOK,
        pattern=r"https://hooks\.slack\.com/(?:services|workflows|triggers)/(?P<secret>[A-Za-z0-9/+_-]{35,90})",
        severity=Severity.MEDIUM,
        description="Slack webhook URL found",
        suggestion="Regenerate the webhook and store it as an environment variable",
        confidence=0.97,
        keywords=["hooks.slack.com"],
    ),
]

GOOGLE_PATTERNS = [
    SecretPattern(
        name="Google API Key",
        secret_type=SecretType.GOOGLE_API_KEY,
        pattern=r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])",
        severity=Severity.HIGH,
        description="Google API key found. Some keys, such as Firebase web keys, are public by design",
        suggestion="Restrict the key by API and by referrer, or rotate it in the Google Cloud console",
        confidence=0.9,
        keywords=["AIza"],
    ),
    SecretPattern(
        name="OAuth Client Secret",
        secret_type=SecretType.GOOGLE_OAUTH,
        pattern=r"(?i)\bclient_?secret[\x22\x27]?\s{0,10}(?:=|:|=>)\s{0,10}[\x22\x27](?P<secret>[a-z0-9_~.-]{16,100})[\x22\x27]",
        severity=Severity.HIGH,
        description="OAuth client secret found",
        suggestion="Rotate the client secret at the identity provider",
        confidence=0.82,
        keywords=["client"],
        placeholders=True,
    ),
]

JWT_PATTERNS = [
    SecretPattern(
        name="JSON Web Token",
        secret_type=SecretType.JWT,
        pattern=r"\beyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,10000}\.[A-Za-z0-9_-]{20,2000}",
        severity=Severity.MEDIUM,
        description="JSON Web Token found",
        suggestion="Do not store tokens. If it is still valid, revoke the session or rotate the signing key",
        confidence=0.9,
        keywords=["eyJ"],
    ),
]

DATABASE_PATTERNS = [
    SecretPattern(
        name="Database Connection String",
        secret_type=SecretType.DATABASE_URL,
        pattern=r"(?i)\b(?:mssql|sqlserver|oracle|cockroachdb|clickhouse|cassandra|neo4j|bolt)(?:\+[a-z0-9]{1,20})?://[^\s:/@\x22\x27]{1,100}:(?P<secret>[^\s/@\x22\x27]{3,200})@[^\s\x22\x27<>]{1,300}",
        severity=Severity.CRITICAL,
        description="Database connection string with credentials found",
        suggestion="Use environment variables or a secrets manager for database credentials",
        confidence=0.95,
        keywords=["://"],
        placeholders=True,
    ),
    SecretPattern(
        name="JDBC URL with Password",
        secret_type=SecretType.DATABASE_URL,
        pattern=r"(?i)\bjdbc:[^\s\x22\x27<>]{1,300}?[?&;](?:password|pwd)=(?P<secret>[^\s&;\x22\x27<>]{4,200})",
        severity=Severity.CRITICAL,
        description="JDBC connection string with a password found",
        suggestion="Use environment variables or a secrets manager for database credentials",
        confidence=0.9,
        keywords=["jdbc:"],
        placeholders=True,
    ),
]

STRIPE_PATTERNS = [
    SecretPattern(
        name="Stripe Secret Key",
        secret_type=SecretType.STRIPE_KEY,
        pattern=_START + r"[sr]k_live_[0-9a-zA-Z]{20,250}",
        severity=Severity.CRITICAL,
        description="Stripe live secret or restricted key found",
        suggestion="Roll the key in the Stripe Dashboard",
        confidence=0.98,
        keywords=["sk_live_", "rk_live_"],
    ),
    SecretPattern(
        name="Stripe Test Key",
        secret_type=SecretType.STRIPE_KEY,
        pattern=_START + r"[sr]k_test_[0-9a-zA-Z]{20,250}",
        severity=Severity.MEDIUM,
        description="Stripe test mode secret key found",
        suggestion="Use environment variables for Stripe keys",
        confidence=0.96,
        keywords=["sk_test_", "rk_test_"],
    ),
    SecretPattern(
        name="Stripe Publishable Key",
        secret_type=SecretType.STRIPE_KEY,
        pattern=_START + r"pk_(?:live|test)_[0-9a-zA-Z]{20,250}",
        severity=Severity.INFO,
        description="Stripe publishable key found. It is public by design",
        suggestion="No rotation needed. Check that the matching secret key is not exposed",
        confidence=0.98,
        keywords=["pk_live_", "pk_test_"],
    ),
]

GENERIC_PATTERNS = [
    SecretPattern(
        name="Generic API Key",
        secret_type=SecretType.GENERIC_API_KEY,
        pattern=r"(?i)(?<![a-z])(?:[a-z0-9]{1,30}[_-]){0,4}(?:api|access|auth)_?-?(?:key|token)[\x22\x27]?\s{0,10}(?:=|:|=>)\s{0,10}[\x22\x27](?P<secret>[a-z0-9_.~+/=-]{16,200})[\x22\x27]",
        severity=Severity.MEDIUM,
        description="API key or token assigned in code",
        suggestion="Move the value to an environment variable or a secrets manager",
        confidence=0.7,
        keywords=["key", "token"],
        placeholders=True,
    ),
    SecretPattern(
        name="Generic Secret",
        secret_type=SecretType.GENERIC_SECRET,
        pattern=r"(?i)^[ \t]*(?:export[ \t]+|-[ \t]+)?[\x22\x27]?(?:[a-z0-9]{1,30}[_.-]){0,5}(?:secret|password|passwd|pwd|passphrase|api_?key|token)[\x22\x27]?[ \t]{0,10}[:=][ \t]{0,10}[\x22\x27]?(?P<secret>[^\s\x22\x27#,;{}()\[\]<>]{8,200})[\x22\x27]?[ \t]*(?:#.*)?$",
        severity=Severity.MEDIUM,
        description="Possible password or secret in a configuration file",
        suggestion="Remove the value and load it from a secrets manager",
        confidence=0.6,
        keywords=["secret", "password", "passwd", "pwd", "passphrase", "key", "token"],
        file_patterns=CONFIG_FILES,
        placeholders=True,
    ),
    SecretPattern(
        name="Secret in a PHP Constant",
        secret_type=SecretType.GENERIC_SECRET,
        pattern=r"(?i)\bdefine\s{0,5}\(\s{0,5}[\x22\x27][a-z0-9_]{0,40}(?:password|secret|_key|_salt|token)[\x22\x27]\s{0,5},\s{0,5}[\x22\x27](?P<secret>[^\s\x22\x27]{8,200})[\x22\x27]",
        severity=Severity.MEDIUM,
        description="Password or key in a PHP constant",
        suggestion="Remove the value and load it from the environment or a secrets manager",
        confidence=0.7,
        keywords=["define"],
        placeholders=True,
    ),
    SecretPattern(
        name="Secret in an XML Setting",
        secret_type=SecretType.GENERIC_SECRET,
        pattern=r"(?i)<add\s[^>]{0,100}?key=[\x22\x27][^\x22\x27]{0,60}(?:password|secret|api_?key|token)[\x22\x27]\s{1,20}value=[\x22\x27](?P<secret>[^\s\x22\x27]{8,200})[\x22\x27]",
        severity=Severity.MEDIUM,
        description="Password or key in an application setting",
        suggestion="Remove the value and load it from a secrets manager",
        confidence=0.7,
        keywords=["<add"],
        placeholders=True,
    ),
    SecretPattern(
        name="Password in a curl Command",
        secret_type=SecretType.BASIC_AUTH,
        pattern=r"\bcurl\s[^\n]{0,300}?(?<=\s)(?:-u|--user)[ =]?[\x22\x27]?[^\s:\x22\x27$]{1,100}:(?P<secret>[^\s\x22\x27]{6,200})",
        severity=Severity.HIGH,
        description="User name and password in a curl command",
        suggestion="Change the password and read it from a file or the environment",
        confidence=0.8,
        keywords=["curl"],
        placeholders=True,
    ),
    SecretPattern(
        name="Bearer Token",
        secret_type=SecretType.BEARER_TOKEN,
        pattern=r"(?i)\bbearer\s{1,5}(?P<secret>[a-z0-9_.~+/-]{32,2000}=*)",
        severity=Severity.HIGH,
        description="Bearer token found",
        suggestion="Revoke the token and load it at run time",
        confidence=0.8,
        keywords=["bearer"],
        placeholders=True,
    ),
]

OTHER_PATTERNS = [
    SecretPattern(
        name="Twilio Auth Token",
        secret_type=SecretType.TWILIO_KEY,
        pattern=r"(?i)\btwilio[^\n]{0,40}?(?:auth|token|secret)[^\n]{0,10}?[=:]\s{0,5}[\x22\x27]?(?P<secret>[0-9a-f]{32})\b",
        severity=Severity.HIGH,
        description="Twilio auth token found",
        suggestion="Rotate the auth token in the Twilio console",
        confidence=0.9,
        keywords=["twilio"],
    ),
    SecretPattern(
        name="NPM Token",
        secret_type=SecretType.NPM_TOKEN,
        pattern=_START
        + r"(?:npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_])|(?<=:_authToken=)[A-Za-z0-9-]{36})",
        severity=Severity.HIGH,
        description="npm access token found",
        suggestion="Revoke the token in the npm settings",
        confidence=0.97,
        keywords=["npm_", ":_authToken="],
    ),
    SecretPattern(
        name="PyPI Token",
        secret_type=SecretType.PYPI_TOKEN,
        pattern=_START + r"pypi-AgE[A-Za-z0-9_-]{50,1000}",
        severity=Severity.HIGH,
        description="PyPI API token found",
        suggestion="Revoke the token in the PyPI account settings",
        confidence=0.98,
        keywords=["pypi-AgE"],
    ),
    SecretPattern(
        name="Heroku API Key",
        secret_type=SecretType.HEROKU_KEY,
        pattern=r"(?i)\bheroku[^\n]{0,30}?key[\x22\x27]?\s{0,5}[:=]\s{0,5}[\x22\x27]?(?P<secret>[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})",
        severity=Severity.HIGH,
        description="Heroku API key found",
        suggestion="Regenerate the API key in the Heroku dashboard",
        confidence=0.9,
        keywords=["heroku"],
    ),
    SecretPattern(
        name="Telegram Bot Token",
        secret_type=SecretType.TELEGRAM_TOKEN,
        pattern=r"(?<![A-Za-z0-9:])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])",
        severity=Severity.HIGH,
        description="Telegram bot token found",
        suggestion="Revoke the token with @BotFather",
        confidence=0.95,
        keywords=[":AA"],
    ),
    SecretPattern(
        name="Discord Bot Token",
        secret_type=SecretType.DISCORD_TOKEN,
        pattern=r"(?<![A-Za-z0-9_.-])[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}(?![A-Za-z0-9_.-])",
        severity=Severity.HIGH,
        description="Discord bot token found",
        suggestion="Reset the token in the Discord developer portal",
        confidence=0.85,
        keywords=["discord"],
    ),
    SecretPattern(
        name="Sentry DSN with Secret",
        secret_type=SecretType.SENTRY_DSN,
        pattern=r"https://[a-f0-9]{32}:(?P<secret>[a-f0-9]{32})@[a-z0-9.-]{1,100}sentry\.io/\d{1,20}",
        severity=Severity.LOW,
        description="Legacy Sentry DSN with its secret part found",
        suggestion="Use the public DSN without the secret part",
        confidence=0.95,
        keywords=["sentry.io"],
    ),
]

ALL_PATTERNS: list[SecretPattern] = [
    *AWS_PATTERNS,
    *PRIVATE_KEY_PATTERNS,
    *GITHUB_PATTERNS,
    *GITLAB_PATTERNS,
    *SLACK_PATTERNS,
    *GOOGLE_PATTERNS,
    *JWT_PATTERNS,
    *DATABASE_PATTERNS,
    *STRIPE_PATTERNS,
    *GENERIC_PATTERNS,
    *OTHER_PATTERNS,
]


def get_all_patterns() -> list[SecretPattern]:
    """Get all built-in secret detection patterns."""
    return list(ALL_PATTERNS)


def get_patterns_by_type(secret_type: SecretType) -> list[SecretPattern]:
    """Get patterns for a specific secret type."""
    return [p for p in ALL_PATTERNS if p.secret_type == secret_type]


def get_patterns_by_severity(severity: Severity) -> list[SecretPattern]:
    """Get patterns for a specific severity level."""
    return [p for p in ALL_PATTERNS if p.severity == severity]
