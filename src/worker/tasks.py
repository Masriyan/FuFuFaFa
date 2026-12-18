"""
Celery task definitions for FuFuFaFa.

Provides async task execution for long-running scans.
"""

import asyncio
from typing import Any, Optional

from celery import Celery

from src.config import get_settings

settings = get_settings()

# Initialize Celery
celery_app = Celery(
    "fufufafa",
    broker=settings.celery_broker,
    backend=settings.celery_backend,
)

# Configure Celery
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=settings.scan_timeout + 60,
    task_soft_time_limit=settings.scan_timeout,
    worker_prefetch_multiplier=1,
)


@celery_app.task(bind=True, name="fufufafa.tasks.secret_scan")
def run_secret_scan(
    self: Any,
    target_path: str,
    scan_git_history: Optional[bool] = None,
    max_commits: Optional[int] = None,
    entropy_threshold: Optional[float] = None,
    use_ignores: Optional[bool] = None,
) -> dict[str, Any]:
    """
    Run secret scan as async task.

    Args:
        target_path: Path to scan for secrets
        scan_git_history: Whether to scan git history
        max_commits: Maximum commits to scan
        entropy_threshold: Entropy threshold for detection
        use_ignores: Honour ignore files and comments of the target

    Returns:
        Scan results dictionary
    """
    from src.scanners.secrets.scanner import SecretScanner

    self.update_state(state="SCANNING", meta={"target": target_path})

    scanner = SecretScanner(
        scan_git_history=scan_git_history,
        max_commits=max_commits,
        entropy_threshold=entropy_threshold,
        use_ignores=use_ignores,
        show_progress=False,
    )

    result = asyncio.run(scanner.scan(target_path))
    return result


@celery_app.task(bind=True, name="fufufafa.tasks.cloud_scan")
def run_cloud_scan(
    self: Any,
    profile: Optional[str] = None,
    regions: Optional[list[str]] = None,
    services: Optional[list[str]] = None,
) -> dict[str, Any]:
    """
    Run AWS cloud scan as async task.

    Args:
        profile: AWS profile name
        regions: List of regions to scan
        services: List of services to scan

    Returns:
        Scan results dictionary
    """
    from src.scanners.aws_cloud.scanner import AWSCloudScanner

    self.update_state(state="SCANNING", meta={"profile": profile or "default"})

    scanner = AWSCloudScanner(
        profile=profile,
        regions=regions,
        services=services,
        show_progress=False,
    )

    result = asyncio.run(scanner.scan())
    return result


@celery_app.task(bind=True, name="fufufafa.tasks.iac_scan")
def run_iac_scan(
    self: Any,
    target_path: str,
    framework: Optional[str] = None,
    skip_checks: Optional[list[str]] = None,
    config_file: Optional[str] = None,
) -> dict[str, Any]:
    """
    Run IaC scan as async task.

    Args:
        target_path: Path to IaC files
        framework: IaC framework
        skip_checks: Checks to skip
        config_file: Trusted Checkov configuration

    Returns:
        Scan results dictionary
    """
    from src.scanners.iac.scanner import IaCScanner

    self.update_state(state="SCANNING", meta={"target": target_path})

    scanner = IaCScanner(
        framework=framework,
        skip_checks=skip_checks,
        config_file=config_file,
    )

    result = asyncio.run(scanner.scan(target_path))
    return result


@celery_app.task(bind=True, name="fufufafa.tasks.iam_analyze")
def run_iam_analysis(
    self: Any,
    profile: Optional[str] = None,
    check_escalation: bool = True,
    check_unused: bool = True,
    validate: bool = False,
) -> dict[str, Any]:
    """
    Run IAM analysis as async task.

    Args:
        profile: AWS profile name
        check_escalation: Check for escalation paths
        check_unused: Check for unused permissions
        validate: Check each step with the IAM policy simulator

    Returns:
        Analysis results dictionary
    """
    from src.scanners.iam_analyzer.analyzer import IAMAnalyzer

    self.update_state(state="ANALYZING", meta={"profile": profile or "default"})

    analyzer = IAMAnalyzer(
        profile=profile,
        check_escalation=check_escalation,
        check_unused=check_unused,
        validate=validate,
    )

    result = asyncio.run(analyzer.scan())
    return result


@celery_app.task(bind=True, name="fufufafa.tasks.container_scan")
def run_container_scan(self: Any, target: str) -> dict[str, Any]:
    """
    Run container scan as async task.

    Args:
        target: Dockerfile, manifest, directory or image name

    Returns:
        Scan results dictionary
    """
    from src.scanners.container.scanner import ContainerScanner

    self.update_state(state="SCANNING", meta={"target": target})
    return asyncio.run(ContainerScanner().scan(target))


@celery_app.task(bind=True, name="fufufafa.tasks.attack_paths")
def run_attack_path_analysis(
    self: Any,
    profile: Optional[str] = None,
    regions: Optional[list[str]] = None,
    validate: bool = False,
) -> dict[str, Any]:
    """
    Run attack path analysis as async task.

    Args:
        profile: AWS profile name
        regions: List of regions to read
        validate: Check IAM steps with the IAM policy simulator

    Returns:
        Analysis results dictionary
    """
    from src.scanners.attack_path import AttackPathScanner

    self.update_state(state="ANALYZING", meta={"profile": profile or "default"})
    scanner = AttackPathScanner(profile=profile, regions=regions, validate=validate)
    return asyncio.run(scanner.scan())
