"""
slack_alerts.py - Continuous Slack Compliance Drift Alerting.

Posts formatted compliance drift alerts to a Slack channel via webhook.
Gracefully no-ops if SLACK_WEBHOOK_URL is not configured.
"""

import json
import logging
from typing import List

import urllib.request
import urllib.error

from config import settings
from compliance_brain import BrainReport, ComplianceVerdict

logger = logging.getLogger(__name__)

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
    "OK":       "✅",
}

SEVERITY_COLOR = {
    "CRITICAL": "#ef233c",
    "HIGH":     "#f77f00",
    "MEDIUM":   "#f9c74f",
    "LOW":      "#06d6a0",
    "OK":       "#06d6a0",
}


class SlackAlerter:
    """
    Sends compliance drift notifications to Slack using the Incoming Webhooks API.
    """

    def __init__(self):
        self._webhook_url = settings.SLACK_WEBHOOK_URL

    def _enabled(self) -> bool:
        return bool(self._webhook_url and self._webhook_url.startswith("https://"))

    def post_audit_summary(self, report: BrainReport) -> bool:
        """
        Post a summary block for the full audit report.
        Returns True if message was sent, False if skipped (no webhook configured).
        """
        if not self._enabled():
            logger.info("Slack webhook not configured — skipping alert.")
            return False

        total = len(report.verdicts)
        drifts = len(report.drift_alerts)
        critical = sum(1 for v in report.verdicts if v.severity == "CRITICAL")

        header_emoji = "🔴" if critical > 0 else "🟠" if drifts > 0 else "✅"
        status_text = f"{drifts} drift alerts detected" if drifts > 0 else "All controls compliant"

        payload = {
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"{header_emoji} GRC Audit Complete — {status_text}",
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Controls Evaluated:*\n{total}"},
                        {"type": "mrkdwn", "text": f"*Drift Alerts:*\n{drifts}"},
                        {"type": "mrkdwn", "text": f"*Critical Issues:*\n{critical}"},
                        {"type": "mrkdwn", "text": f"*High Issues:*\n{sum(1 for v in report.verdicts if v.severity == 'HIGH')}"},
                    ],
                },
                {"type": "divider"},
            ],
            "attachments": [],
        }

        # Attach top drift alerts as colored attachments
        for alert in report.drift_alerts[:5]:  # Cap at 5 to avoid flooding
            payload["attachments"].append({
                "color": SEVERITY_COLOR.get(alert.severity, "#cccccc"),
                "blocks": [
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": (
                                f"{SEVERITY_EMOJI.get(alert.severity, '⚠️')} *[{alert.severity}]* "
                                f"`{alert.control}`\n"
                                f"*Resource:* {alert.resource}\n"
                                f"*Framework:* {alert.framework_citation}\n"
                                f"{alert.explanation}"
                            ),
                        },
                    }
                ],
            })

        return self._send(payload)

    def post_critical_drift(self, verdict: ComplianceVerdict) -> bool:
        """
        Immediately post a single critical drift alert.
        Useful for real-time / continuous monitoring mode.
        """
        if not self._enabled():
            return False

        payload = {
            "attachments": [
                {
                    "color": SEVERITY_COLOR.get(verdict.severity, "#ef233c"),
                    "blocks": [
                        {
                            "type": "header",
                            "text": {
                                "type": "plain_text",
                                "text": f"🚨 Compliance Drift Detected — {verdict.severity}",
                            },
                        },
                        {
                            "type": "section",
                            "fields": [
                                {"type": "mrkdwn", "text": f"*Control:*\n{verdict.control}"},
                                {"type": "mrkdwn", "text": f"*Resource:*\n{verdict.resource}"},
                                {"type": "mrkdwn", "text": f"*Framework:*\n{verdict.framework_citation}"},
                                {"type": "mrkdwn", "text": f"*Severity:*\n{verdict.severity}"},
                            ],
                        },
                        {
                            "type": "section",
                            "text": {
                                "type": "mrkdwn",
                                "text": f"*Impact:*\n{verdict.explanation}",
                            },
                        },
                    ],
                }
            ]
        }

        if verdict.remediation_iac:
            payload["attachments"][0]["blocks"].append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Suggested Fix:*\n```{verdict.remediation_iac[:500]}```",
                },
            })

        return self._send(payload)

    # ------------------------------------------------------------------
    # Private helper
    # ------------------------------------------------------------------

    def _send(self, payload: dict) -> bool:
        try:
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                self._webhook_url,
                data=data,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read().decode()
                if body == "ok":
                    logger.info("Slack alert sent successfully.")
                    return True
                else:
                    logger.warning("Slack responded with: %s", body)
                    return False
        except urllib.error.URLError as e:
            logger.error("Failed to send Slack alert: %s", e)
            return False
