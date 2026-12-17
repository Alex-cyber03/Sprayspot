"""Text and JSON reports for a detection result."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from sprayspot.models import DetectionResult, SprayAlert


def render_text(result: DetectionResult) -> str:
    """Render a short human-readable report."""

    lines = [
        (
            f"Scanned {_plural(result.events_scanned, 'sign-in event')} "
            f"({result.failed_attempts} failed, {result.successful_signins} succeeded) "
            f"across {_plural(result.files_read, 'file')}."
        ),
        (
            f"Thresholds: window {result.config.window_minutes}m, "
            f"min accounts {result.config.min_accounts}, "
            f"max attempts/account {result.config.max_attempts_per_account}."
        ),
        "",
    ]
    if not result.alerts:
        lines.append("No password spray detected.")
        return "\n".join(lines) + "\n"

    lines.append(f"Password spray alerts: {len(result.alerts)}")
    lines.append("")
    for index, alert in enumerate(result.alerts, start=1):
        lines.extend(_render_alert(index, alert))
        lines.append("")
    high = sum(1 for alert in result.alerts if alert.severity == "high")
    medium = len(result.alerts) - high
    lines.append(f"Totals: {high} high, {medium} medium.")
    return "\n".join(lines) + "\n"


def render_json(result: DetectionResult) -> str:
    """Render a stable, machine-readable report."""

    payload = {
        "summary": {
            "events_scanned": result.events_scanned,
            "failed_attempts": result.failed_attempts,
            "successful_signins": result.successful_signins,
            "files_read": result.files_read,
            "alert_count": len(result.alerts),
            "high_severity_alerts": sum(1 for alert in result.alerts if alert.severity == "high"),
        },
        "thresholds": {
            "window_minutes": result.config.window_minutes,
            "min_accounts": result.config.min_accounts,
            "max_attempts_per_account": result.config.max_attempts_per_account,
        },
        "alerts": [_alert_dict(alert) for alert in result.alerts],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _render_alert(index: int, alert: SprayAlert) -> list[str]:
    lines = [
        f"[{alert.severity.upper()}] {alert.source_ip} (alert {index})",
        f"  window: {_format_time(alert.window_start)} -> {_format_time(alert.window_end)}",
        f"  distinct accounts: {alert.distinct_accounts}",
        (
            f"  failed attempts: {alert.total_failures} "
            f"(max {alert.max_attempts_per_account}, "
            f"avg {alert.avg_attempts_per_account:.2f} per account)"
        ),
        "  targeted accounts:",
    ]
    for username, attempts in alert.attempts_per_account:
        lines.append(f"    - {username} ({attempts})")
    if alert.post_spray_successes:
        lines.append("  post-spray successful sign-ins:")
        for hit in alert.post_spray_successes:
            lines.append(f"    - {hit.username} at {_format_time(hit.timestamp)}")
    else:
        lines.append("  post-spray successful sign-ins: none")
    return lines


def _alert_dict(alert: SprayAlert) -> dict:
    return {
        "severity": alert.severity,
        "source_ip": alert.source_ip,
        "window_start": _format_time(alert.window_start),
        "window_end": _format_time(alert.window_end),
        "distinct_accounts": alert.distinct_accounts,
        "total_failures": alert.total_failures,
        "max_attempts_per_account": alert.max_attempts_per_account,
        "avg_attempts_per_account": alert.avg_attempts_per_account,
        "accounts": list(alert.accounts),
        "attempts_per_account": {username: attempts for username, attempts in alert.attempts_per_account},
        "post_spray_successes": [
            {
                "username": hit.username,
                "timestamp": _format_time(hit.timestamp),
                "source_ip": hit.source_ip,
            }
            for hit in alert.post_spray_successes
        ],
    }


def _format_time(value: datetime) -> str:
    text = value.astimezone(timezone.utc).isoformat()
    if text.endswith("+00:00"):
        text = text[:-6] + "Z"
    return text


def _plural(count: int, word: str) -> str:
    suffix = "" if count == 1 else "s"
    return f"{count} {word}{suffix}"
