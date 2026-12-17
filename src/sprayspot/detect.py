"""Password-spray detection over normalized sign-in events.

A source IP is spraying when some time span of ``window_minutes`` contains
failed sign-ins for at least ``min_accounts`` distinct accounts and no account
inside that span has more than ``max_attempts_per_account`` failures.

The per-account cap is what separates spraying from brute force. A burst
against one account, or a wide attack that still hammers each account, does
not qualify. Windows are examined forward from every failure, so an earlier
single-account burst on the same IP does not hide a later spray that fits
inside its own window.

Overlapping qualifying spans from the same IP are reported as one campaign.
Counts on that campaign cover every failure that sat inside a qualifying span.
A follow-up success counts only when the same source IP signs in to a targeted
account after that account's first failure in the campaign.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from sprayspot.models import (
    DetectionConfig,
    DetectionResult,
    SignInEvent,
    SprayAlert,
    SuccessHit,
)


def analyze(
    events: list[SignInEvent],
    config: DetectionConfig,
    files_read: int = 1,
) -> DetectionResult:
    """Detect sprays and attach scan totals."""

    alerts = find_alerts(events, config)
    failed = sum(1 for event in events if not event.success)
    return DetectionResult(
        events_scanned=len(events),
        failed_attempts=failed,
        successful_signins=len(events) - failed,
        files_read=files_read,
        config=config,
        alerts=alerts,
    )


def find_alerts(events: list[SignInEvent], config: DetectionConfig) -> list[SprayAlert]:
    """Return spray campaigns, ordered by start time then source IP."""

    failures_by_ip: dict[str, list[SignInEvent]] = defaultdict(list)
    successes_by_ip: dict[str, list[SignInEvent]] = defaultdict(list)
    for event in events:
        if not event.source_ip or not event.username:
            continue
        if event.success:
            successes_by_ip[event.source_ip].append(event)
        else:
            failures_by_ip[event.source_ip].append(event)

    window = timedelta(minutes=config.window_minutes)
    alerts: list[SprayAlert] = []
    for source_ip, failures in failures_by_ip.items():
        failures.sort(key=lambda event: (event.timestamp, event.username))
        if len(failures) < config.min_accounts:
            continue
        qualifying = _qualifying_indices(failures, config, window)
        if not qualifying:
            continue
        for indexes in _cluster(failures, qualifying, window):
            alerts.append(
                _build_alert(
                    source_ip,
                    [failures[index] for index in indexes],
                    successes_by_ip.get(source_ip, []),
                )
            )
    alerts.sort(key=lambda alert: (alert.window_start, alert.source_ip))
    return alerts


def _qualifying_indices(
    failures: list[SignInEvent],
    config: DetectionConfig,
    window: timedelta,
) -> set[int]:
    """Indexes of failures that sit inside at least one qualifying window.

    The scan is quadratic in the number of failures per IP and stops a window
    as soon as an account exceeds the per-account cap, which also drops the
    events that follow that cap inside the same start point.
    """

    qualifying: set[int] = set()
    total = len(failures)
    for start in range(total):
        counts: dict[str, int] = {}
        for end in range(start, total):
            if failures[end].timestamp - failures[start].timestamp > window:
                break
            username = failures[end].username
            attempts = counts.get(username, 0) + 1
            if attempts > config.max_attempts_per_account:
                break
            counts[username] = attempts
            if len(counts) >= config.min_accounts:
                qualifying.update(range(start, end + 1))
    return qualifying


def _cluster(
    failures: list[SignInEvent],
    indexes: set[int],
    window: timedelta,
) -> list[list[int]]:
    """Group qualifying failures that chain together inside the window."""

    ordered = sorted(indexes)
    groups: list[list[int]] = [[ordered[0]]]
    for index in ordered[1:]:
        previous = groups[-1][-1]
        if failures[index].timestamp - failures[previous].timestamp <= window:
            groups[-1].append(index)
        else:
            groups.append([index])
    return groups


def _build_alert(
    source_ip: str,
    failures: list[SignInEvent],
    successes: list[SignInEvent],
) -> SprayAlert:
    attempts: dict[str, int] = {}
    first_failure: dict[str, datetime] = {}
    for event in failures:
        attempts[event.username] = attempts.get(event.username, 0) + 1
        current = first_failure.get(event.username)
        if current is None or event.timestamp < current:
            first_failure[event.username] = event.timestamp
    accounts = tuple(sorted(attempts))
    attempt_rows = tuple((account, attempts[account]) for account in accounts)
    total = sum(attempts.values())
    distinct = len(accounts)
    average = round(total / distinct, 2) if distinct else 0.0
    hits = _post_spray_successes(source_ip, first_failure, successes)
    return SprayAlert(
        severity="high" if hits else "medium",
        source_ip=source_ip,
        window_start=min(event.timestamp for event in failures),
        window_end=max(event.timestamp for event in failures),
        distinct_accounts=distinct,
        total_failures=total,
        max_attempts_per_account=max(attempts.values()) if attempts else 0,
        avg_attempts_per_account=average,
        accounts=accounts,
        attempts_per_account=attempt_rows,
        post_spray_successes=tuple(hits),
    )


def _post_spray_successes(
    source_ip: str,
    first_failure: dict[str, datetime],
    successes: list[SignInEvent],
) -> list[SuccessHit]:
    hits: list[SuccessHit] = []
    seen: set[tuple[str, datetime]] = set()
    for event in successes:
        earliest = first_failure.get(event.username)
        if earliest is None or event.timestamp <= earliest:
            continue
        key = (event.username, event.timestamp)
        if key in seen:
            continue
        seen.add(key)
        hits.append(
            SuccessHit(
                username=event.username,
                timestamp=event.timestamp,
                source_ip=source_ip,
            )
        )
    hits.sort(key=lambda hit: (hit.timestamp, hit.username))
    return hits
