"""
Webhook notifications for Slack, Microsoft Teams, Discord, PagerDuty and generic receivers.

Only counts and the target name are sent, never the findings. A webhook URL is itself
a secret, so it does not appear in errors or logs.
"""

import hashlib
import hmac
import json
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional

import httpx

from src.config import get_settings
from src.core.exceptions import ConfigurationError, FuFuFaFaError
from src.scanners.base import SEVERITY_ORDER, Severity

PAGERDUTY_URL = "https://events.pagerduty.com/v2/enqueue"


class NotificationError(FuFuFaFaError):
    """Raised when a notification could not be delivered."""


class WebhookType(str, Enum):
    """Supported webhook types."""

    SLACK = "slack"
    TEAMS = "teams"
    DISCORD = "discord"
    PAGERDUTY = "pagerduty"
    GENERIC = "generic"


@dataclass
class WebhookConfig:
    """
    Webhook configuration.

    ``secret`` is the PagerDuty routing key, or the HMAC-SHA256 key that signs generic
    webhooks in the X-FuFuFaFa-Signature header.
    """

    webhook_type: WebhookType
    url: str
    min_severity: Severity = Severity.HIGH
    secret: Optional[str] = None

    @classmethod
    def from_settings(cls) -> "WebhookConfig":
        """Read the webhook from FUFUFAFA_WEBHOOK_* settings."""
        settings = get_settings()
        try:
            kind = WebhookType(settings.webhook_type.lower())
            severity = Severity(settings.webhook_min_severity.lower())
        except ValueError as e:
            raise ConfigurationError(f"Invalid webhook setting: {e}") from None
        url = settings.webhook_url or (PAGERDUTY_URL if kind is WebhookType.PAGERDUTY else "")
        if not url.startswith(("https://", "http://")):
            raise ConfigurationError("Set FUFUFAFA_WEBHOOK_URL to use --notify")
        if kind is WebhookType.PAGERDUTY and not settings.webhook_secret:
            raise ConfigurationError("Set FUFUFAFA_WEBHOOK_SECRET to the PagerDuty routing key")
        return cls(kind, url, severity, settings.webhook_secret)


def highest_severity(results: dict[str, Any]) -> Optional[Severity]:
    """The most severe level that has findings."""
    counts = results.get("severity_counts", {})
    return next((s for s in SEVERITY_ORDER if counts.get(s.value)), None)


def build_payload(config: WebhookConfig, results: dict[str, Any]) -> dict[str, Any]:
    """Build the request body for a webhook type."""
    counts = results.get("severity_counts", {})
    severity = highest_severity(results)
    incomplete = bool(results.get("errors"))
    title = f"FuFuFaFa {results.get('scan_type')} scan: {results.get('total_findings', 0)} findings"
    if incomplete:
        title += " (incomplete)"
    facts = [("Target", str(results.get("target")))]
    facts += [(s.value.title(), str(counts.get(s.value, 0))) for s in SEVERITY_ORDER]
    text = "\n".join(f"{k}: {v}" for k, v in facts)

    if config.webhook_type is WebhookType.SLACK:
        safe = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return {
            "text": title,
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": title[:150]}},
                {"type": "section", "text": {"type": "mrkdwn", "text": safe[:2900]}},
            ],
        }
    if config.webhook_type is WebhookType.TEAMS:
        card = {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.4",
            "body": [
                {"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True},
                {"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in facts]},
            ],
        }
        return {
            "type": "message",
            "attachments": [
                {"contentType": "application/vnd.microsoft.card.adaptive", "content": card},
            ],
        }
    if config.webhook_type is WebhookType.DISCORD:
        return {
            "allowed_mentions": {"parse": []},  # a target named @everyone must not ping
            "embeds": [{"title": title[:250], "description": text[:4000]}],
        }
    if config.webhook_type is WebhookType.PAGERDUTY:
        level = {Severity.CRITICAL: "critical", Severity.HIGH: "error", Severity.MEDIUM: "warning"}
        return {
            "routing_key": config.secret,
            "event_action": "trigger",
            "dedup_key": f"fufufafa:{results.get('scan_type')}:{results.get('target')}"[:255],
            "payload": {
                "summary": title[:1000],
                "source": "fufufafa",
                "severity": level[severity] if severity in level else "info",
                "custom_details": dict(facts),
            },
        }
    return {
        "event": "scan_complete",
        "scan_type": results.get("scan_type"),
        "target": results.get("target"),
        "status": results.get("status"),
        "severity": severity.value if severity else None,
        "total_findings": results.get("total_findings", 0),
        "severity_counts": counts,
        "completed_at": results.get("completed_at"),
    }


def notify(
    results: dict[str, Any],
    config: Optional[WebhookConfig] = None,
    transport: Optional[httpx.BaseTransport] = None,
) -> bool:
    """
    Send a notification.

    Returns False when nothing reached the severity threshold. An incomplete scan is
    always announced. Raises NotificationError when delivery fails.
    """
    config = config or WebhookConfig.from_settings()
    severity = highest_severity(results)
    reached = severity is not None and severity.rank <= config.min_severity.rank
    if not reached and not results.get("errors"):
        return False
    body = json.dumps(build_payload(config, results), default=str).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "FuFuFaFa"}
    if config.webhook_type is WebhookType.GENERIC and config.secret:
        digest = hmac.new(config.secret.encode(), body, hashlib.sha256).hexdigest()
        headers["X-FuFuFaFa-Signature"] = f"sha256={digest}"
    try:
        with httpx.Client(timeout=15.0, transport=transport) as client:
            response = client.post(config.url, content=body, headers=headers)
    except (httpx.HTTPError, httpx.InvalidURL) as e:
        raise NotificationError(f"Notification failed: {type(e).__name__}") from None
    if not response.is_success:
        raise NotificationError(f"Notification failed: HTTP {response.status_code}")
    return True
