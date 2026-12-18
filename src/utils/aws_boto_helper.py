"""
AWS Boto3 helper utilities for FuFuFaFa.

Provides session management, pagination handling, and rate limiting for AWS API calls.
"""

import threading
from typing import Any, Generator, Optional

import boto3
from botocore.config import Config
from botocore.credentials import DeferredRefreshableCredentials
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import get_session

from src.config import get_settings
from src.core.exceptions import AWSError
from src.core.logger import get_logger

logger = get_logger(__name__)


def error_code(error: Exception) -> str:
    """Short reason for an AWS error, without resource names."""
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code", "ClientError"))
    return type(error).__name__


_DENIED = ("AccessDenied", "UnauthorizedOperation", "Forbidden", "AuthorizationError", "NotAuth")
_THROTTLED = ("Throttl", "TooManyRequests", "RequestLimitExceeded", "SlowDown")
_UNAVAILABLE = (
    "OptInRequired",
    "SubscriptionRequired",
    "EndpointConnection",
    "InvalidClientTokenId",
)


def error_kind(error: Exception) -> str:
    """Tell a missing permission from throttling and from a region that is not available."""
    code = error_code(error)
    for kind, parts in (
        ("access_denied", _DENIED),
        ("throttled", _THROTTLED),
        ("unavailable", _UNAVAILABLE),
    ):
        if any(part in code for part in parts):
            return kind
    return "error"


def partition_of(region: str) -> str:
    """The first part of every ARN: aws, or another one for China and the US government."""
    for prefix, partition in (
        ("cn-", "aws-cn"),
        ("us-gov-", "aws-us-gov"),
        ("us-iso-", "aws-iso"),
        ("us-isob-", "aws-iso-b"),
        ("eusc-", "aws-eusc"),
    ):
        if region.startswith(prefix):
            return partition
    return "aws"


class AWSClient:
    """
    AWS client wrapper with session management and utilities.

    Provides a unified interface for AWS API operations with:
    - Profile/credentials management
    - Assume role support
    - Automatic pagination
    - Rate limiting and retry logic
    - Error handling
    """

    def __init__(
        self,
        profile: Optional[str] = None,
        region: Optional[str] = None,
        assume_role_arn: Optional[str] = None,
        external_id: Optional[str] = None,
    ):
        """
        Initialize AWS client.

        Args:
            profile: AWS profile name (optional)
            region: AWS region (optional, uses config default)
            assume_role_arn: ARN of role to assume (optional)
            external_id: External ID for assume role (default: FUFUFAFA_AWS_EXTERNAL_ID)
        """
        settings = get_settings()

        self.profile = profile or settings.aws_profile
        self.region = region or settings.aws_region
        self.assume_role_arn = assume_role_arn or settings.aws_assume_role_arn
        self.external_id = external_id or settings.aws_external_id

        # Configure retries
        self._config = Config(
            retries={
                "max_attempts": 8,
                "mode": "adaptive",
            },
            connect_timeout=10,
            read_timeout=30,
        )

        self._session: Optional[boto3.Session] = None
        self._assumed_session: Optional[boto3.Session] = None
        self._clients: dict[tuple[str, str], Any] = {}
        # Creating clients is not thread-safe in boto3; using them is.
        self._lock = threading.Lock()

    @property
    def session(self) -> boto3.Session:
        """Get or create boto3 session."""
        if self._session is None:
            if self.profile:
                self._session = boto3.Session(
                    profile_name=self.profile,
                    region_name=self.region,
                )
            else:
                settings = get_settings()
                self._session = boto3.Session(
                    aws_access_key_id=settings.aws_access_key_id,
                    aws_secret_access_key=settings.aws_secret_access_key,
                    aws_session_token=settings.aws_session_token,
                    region_name=self.region,
                )
        return self._session

    def _assume_role(self) -> dict[str, Any]:
        """Get credentials of the role, in the form that botocore expects."""
        parameters = {
            "RoleArn": self.assume_role_arn,
            "RoleSessionName": "FuFuFaFaSession",
            "DurationSeconds": 3600,
        }
        if self.external_id:
            parameters["ExternalId"] = self.external_id
        try:
            answer = self.session.client("sts", config=self._config).assume_role(**parameters)
        except ClientError as e:
            raise AWSError(
                f"Failed to assume role: {e}",
                service="sts",
                operation="assume_role",
                details={"role_arn": self.assume_role_arn},
            ) from e
        credentials = answer["Credentials"]
        return {
            "access_key": credentials["AccessKeyId"],
            "secret_key": credentials["SecretAccessKey"],
            "token": credentials["SessionToken"],
            "expiry_time": credentials["Expiration"].isoformat(),
        }

    def _active_session(self) -> boto3.Session:
        """The session for all scans. Role credentials are renewed before they expire."""
        if not self.assume_role_arn:
            return self.session
        if self._assumed_session is None:
            core = get_session()
            core.set_config_variable("region", self.region)
            core._credentials = DeferredRefreshableCredentials(  # type: ignore[attr-defined]
                self._assume_role, "sts-assume-role"
            )
            self._assumed_session = boto3.Session(botocore_session=core)
        return self._assumed_session

    def get_client(self, service_name: str, region: Optional[str] = None) -> Any:
        """
        Get a boto3 client for the specified service.

        Args:
            service_name: AWS service name (e.g., 's3', 'ec2', 'iam')
            region: Optional region override

        Returns:
            Boto3 service client
        """
        key = (service_name, region or self.region)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self._create_client(*key)
            return self._clients[key]

    def _create_client(self, service_name: str, region: str) -> Any:
        try:
            return self._active_session().client(
                service_name, region_name=region, config=self._config
            )
        except BotoCoreError as e:  # unknown profile, missing SSO session and similar
            raise AWSError(f"Cannot create AWS client: {e}", service=service_name) from e

    def paginate(
        self,
        client: Any,
        operation: str,
        result_key: str,
        **kwargs: Any,
    ) -> Generator[Any, None, None]:
        """
        Paginate through AWS API results.

        Args:
            client: Boto3 client
            operation: Operation name (e.g., 'list_buckets')
            result_key: Key in response containing results
            **kwargs: Additional arguments for the operation

        Yields:
            Individual items from paginated results
        """
        for page in client.get_paginator(operation).paginate(**kwargs):
            yield from page.get(result_key, [])

    def get_account_id(self) -> str:
        """Get the current AWS account ID."""
        sts = self.get_client("sts")
        try:
            response = sts.get_caller_identity()
            return str(response["Account"])
        except (ClientError, BotoCoreError) as e:
            raise AWSError(
                f"Failed to get account ID: {e}",
                service="sts",
                operation="get_caller_identity",
            ) from e

    def get_enabled_regions(self) -> list[str]:
        """Regions that are enabled for this account."""
        try:
            regions = self.get_client("ec2").describe_regions()["Regions"]
        except (ClientError, BotoCoreError) as e:
            raise AWSError(
                f"Failed to list regions: {e}. Pass --regions to choose them yourself",
                service="ec2",
                operation="describe_regions",
            ) from e
        return sorted(r["RegionName"] for r in regions)
