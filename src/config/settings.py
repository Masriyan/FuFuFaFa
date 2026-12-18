"""
Pydantic-based configuration management for FuFuFaFa.

Environment variables can be loaded from a .env file or set directly.
All settings use the FUFUFAFA_ prefix.
"""

import os
from functools import lru_cache
from typing import Optional
from urllib.parse import quote

from dotenv import dotenv_values
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from src import __version__
from src.core.exceptions import ConfigurationError


class Settings(BaseSettings):
    """Application settings with validation."""

    model_config = SettingsConfigDict(
        env_prefix="FUFUFAFA_",
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "FuFuFaFa"
    debug: bool = False
    log_level: str = "INFO"

    # PostgreSQL Database
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_user: str = "fufufafa"
    postgres_password: str = ""  # set FUFUFAFA_POSTGRES_PASSWORD
    postgres_db: str = "fufufafa"
    # Full SQLAlchemy async URL. Overrides the postgres_* values when set.
    database_url: Optional[str] = None

    @property
    def postgres_url(self) -> str:
        """Database URL. Credentials are escaped, so '@' or '/' in a password is safe."""
        if self.database_url:
            return self.database_url
        return (
            f"postgresql+asyncpg://{quote(self.postgres_user, safe='')}"
            f":{quote(self.postgres_password, safe='')}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    # Redis
    redis_host: str = "localhost"
    redis_port: int = 6379
    redis_db: int = 0
    redis_password: Optional[str] = None

    @property
    def redis_url(self) -> str:
        """Construct Redis connection URL."""
        if self.redis_password:
            password = quote(self.redis_password, safe="")
            return f"redis://:{password}@{self.redis_host}:{self.redis_port}/{self.redis_db}"
        return f"redis://{self.redis_host}:{self.redis_port}/{self.redis_db}"

    # Celery
    celery_broker_url: Optional[str] = None
    celery_result_backend: Optional[str] = None

    @property
    def celery_broker(self) -> str:
        """Get Celery broker URL."""
        return self.celery_broker_url or self.redis_url

    @property
    def celery_backend(self) -> str:
        """Get Celery result backend URL."""
        return self.celery_result_backend or self.redis_url

    # AWS Configuration
    aws_profile: Optional[str] = None
    aws_access_key_id: Optional[str] = None
    aws_secret_access_key: Optional[str] = None
    aws_session_token: Optional[str] = None
    aws_region: str = "us-east-1"
    aws_assume_role_arn: Optional[str] = None
    aws_external_id: Optional[str] = None  # for aws_assume_role_arn

    # Scanning Configuration
    max_concurrent_scans: int = Field(default=5, ge=1, le=50)  # parallel AWS region workers
    scan_timeout: int = Field(default=3600, ge=60, le=86400)  # Celery limit, Checkov and Trivy

    # Secret Scanner Configuration
    secret_entropy_threshold: float = Field(default=4.5, ge=3.0, le=6.0)
    secret_max_file_size_mb: int = Field(default=10, ge=1, le=100)
    secret_scan_git_history: bool = True
    secret_max_commits: int = Field(default=1000, ge=1, le=1000000)
    secret_rules_path: Optional[str] = None  # extra rule file or directory
    git_token: Optional[str] = None  # used to clone private https repositories
    git_token_host: str = "github.com"  # the only host that gets the token

    # IaC Scanner Configuration
    iac_skip_checks: list[str] = Field(default_factory=list)
    iac_custom_rules_path: Optional[str] = None

    # Report Configuration
    report_output_dir: str = "./reports"
    report_format: str = "json"  # json, markdown, html, sarif

    # Webhook notification (sent with --notify)
    webhook_url: Optional[str] = None
    webhook_type: str = "generic"  # slack, teams, discord, pagerduty, generic
    webhook_min_severity: str = "high"
    webhook_secret: Optional[str] = None  # HMAC key (generic) or routing key (PagerDuty)

    @property
    def app_version(self) -> str:
        """Application version."""
        return __version__

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Validate log level is valid."""
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        v_upper = v.upper()
        if v_upper not in valid_levels:
            raise ValueError(f"log_level must be one of {valid_levels}")
        return v_upper

    @field_validator("report_format")
    @classmethod
    def validate_report_format(cls, v: str) -> str:
        """Validate report format."""
        valid_formats = {"json", "markdown", "html", "sarif"}
        v_lower = v.lower()
        if v_lower not in valid_formats:
            raise ValueError(f"report_format must be one of {valid_formats}")
        return v_lower


@lru_cache
def get_settings() -> Settings:
    """
    Get cached settings instance.

    FUFUFAFA_ENV_FILE names another file than ``.env``, or no file when it is empty.
    """
    name = os.environ.get("FUFUFAFA_ENV_FILE", ".env")
    if name and name != ".env" and not os.path.isfile(name):
        raise ConfigurationError(f"FUFUFAFA_ENV_FILE does not exist: {name}")
    # The current directory may be a project from somebody else. Its .env must not be
    # able to run code, and Checkov runs the Python files in this directory.
    unsafe = "FUFUFAFA_IAC_CUSTOM_RULES_PATH"
    if name and unsafe in {k.upper() for k in dotenv_values(name)}:
        raise ConfigurationError(
            f"{unsafe} runs code, so it is not read from {name}. Set it in the environment"
        )
    return Settings(_env_file=name or None)  # type: ignore[call-arg]
