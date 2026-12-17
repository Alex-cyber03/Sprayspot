"""Detection tests for the sliding window, spray shape, and follow-up success."""

from __future__ import annotations

import unittest

from sprayspot.detect import find_alerts
from sprayspot.models import DetectionConfig
from tests.helpers import event

CONFIG = DetectionConfig(window_minutes=60, min_accounts=5, max_attempts_per_account=3)
IP = "203.0.113.80"
OTHER = "198.51.100.20"


def _users(count: int, prefix: str = "user") -> list[str]:
    return [f"{prefix}{index:02d}@example.com" for index in range(1, count + 1)]


def _spray(users: list[str], start: int = 0, step: int = 60, ip: str = IP, attempts: int = 1):
    events = []
    cursor = start
    for _ in range(attempts):
        for username in users:
            events.append(event(cursor, username, ip))
            cursor += step
    return events


class SprayDetectionTests(unittest.TestCase):
    def test_spray_across_many_accounts(self):
        alerts = find_alerts(_spray(_users(8)), CONFIG)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert.source_ip, IP)
        self.assertEqual(alert.severity, "medium")
        self.assertEqual(alert.distinct_accounts, 8)
        self.assertEqual(alert.total_failures, 8)
        self.assertEqual(alert.max_attempts_per_account, 1)
        self.assertEqual(alert.avg_attempts_per_account, 1.0)
        self.assertEqual(alert.post_spray_successes, ())

    def test_single_account_brute_force_is_excluded(self):
        failures = [event(index * 10, "user01@example.com", IP) for index in range(20)]
        self.assertEqual(find_alerts(failures, CONFIG), [])

    def test_per_account_bursts_are_not_spraying(self):
        # Four failures against each account, grouped on that account, is
        # distributed brute force. No window can cover five accounts without
        # also taking a fourth attempt at one of them.
        events = []
        cursor = 0
        for username in _users(6):
            for _ in range(4):
                events.append(event(cursor, username, IP))
                cursor += 1
        self.assertEqual(find_alerts(events, CONFIG), [])

    def test_exact_thresholds_qualify(self):
        events = _spray(_users(5), step=10, attempts=3)
        alerts = find_alerts(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].distinct_accounts, 5)
        self.assertEqual(alerts[0].max_attempts_per_account, 3)
        self.assertEqual(alerts[0].total_failures, 15)

    def test_one_account_below_minimum_is_excluded(self):
        self.assertEqual(find_alerts(_spray(_users(4)), CONFIG), [])

    def test_window_includes_the_exact_boundary(self):
        users = _users(5)
        events = [event(index * 15 * 60, username, IP) for index, username in enumerate(users)]
        # 0, 15, 30, 45, 60 minutes: span is exactly 60 minutes.
        alerts = find_alerts(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].distinct_accounts, 5)

    def test_window_excludes_events_just_outside(self):
        users = _users(5)
        offsets = [0, 15 * 60, 30 * 60, 45 * 60, 60 * 60 + 1]
        events = [event(offset, username, IP) for offset, username in zip(offsets, users)]
        self.assertEqual(find_alerts(events, CONFIG), [])

    def test_earlier_brute_force_does_not_hide_a_later_spray(self):
        # Six failures against one account, then five other accounts inside the
        # same hour. The opening of the burst exceeds the cap and is dropped.
        # The three attempts that still fit are reported with the spray.
        events = [event(index, "noisy@example.com", IP) for index in range(6)]
        events.extend(_spray(_users(5), start=30 * 60, step=30))
        alerts = find_alerts(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        attempts = dict(alerts[0].attempts_per_account)
        self.assertEqual(attempts["noisy@example.com"], 3)
        for username in _users(5):
            self.assertEqual(attempts[username], 1)
        self.assertEqual(alerts[0].max_attempts_per_account, 3)
        self.assertEqual(alerts[0].distinct_accounts, 6)
        self.assertEqual(alerts[0].total_failures, 8)

    def test_chained_windows_merge_into_one_campaign(self):
        first = _spray(_users(5), start=0, step=30)
        second = _spray(_users(5, prefix="other"), start=50 * 60, step=30)
        alerts = find_alerts(first + second, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].distinct_accounts, 10)
        self.assertEqual(alerts[0].total_failures, 10)

    def test_gap_larger_than_the_window_splits_campaigns(self):
        first = _spray(_users(5), start=0, step=30)
        second = _spray(_users(5, prefix="other"), start=4 * 60 * 60, step=30)
        alerts = find_alerts(first + second, CONFIG)
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[0].distinct_accounts, 5)
        self.assertEqual(alerts[1].distinct_accounts, 5)
        self.assertLess(alerts[0].window_end, alerts[1].window_start)

    def test_sources_are_tracked_independently(self):
        events = _spray(_users(5), ip=IP) + _spray(_users(1), ip=OTHER, attempts=15)
        alerts = find_alerts(events, CONFIG)
        self.assertEqual([alert.source_ip for alert in alerts], [IP])


class PostSpraySuccessTests(unittest.TestCase):
    def test_success_after_that_account_is_high_severity(self):
        users = _users(5)
        events = _spray(users, step=60)
        events.append(event(30 * 60, users[2], IP, success=True))
        alerts = find_alerts(events, CONFIG)
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(len(alerts[0].post_spray_successes), 1)
        hit = alerts[0].post_spray_successes[0]
        self.assertEqual(hit.username, users[2])
        self.assertEqual(hit.source_ip, IP)

    def test_success_before_that_accounts_failure_is_ignored(self):
        users = _users(5)
        events = [event(0, users[0], IP, success=True)]
        events.extend(_spray(users, start=60, step=60))
        alerts = find_alerts(events, CONFIG)
        self.assertEqual(alerts[0].severity, "medium")
        self.assertEqual(alerts[0].post_spray_successes, ())

    def test_same_timestamp_as_the_failure_is_not_subsequent(self):
        users = _users(5)
        events = _spray(users, start=0, step=0)
        events.append(event(0, users[0], IP, success=True))
        alerts = find_alerts(events, CONFIG)
        self.assertEqual(alerts[0].post_spray_successes, ())

    def test_success_from_another_ip_is_ignored(self):
        users = _users(5)
        events = _spray(users)
        events.append(event(600, users[0], OTHER, success=True))
        alerts = find_alerts(events, CONFIG)
        self.assertEqual(alerts[0].severity, "medium")

    def test_success_against_an_untargeted_account_is_ignored(self):
        events = _spray(_users(5))
        events.append(event(600, "someone@example.com", IP, success=True))
        alerts = find_alerts(events, CONFIG)
        self.assertEqual(alerts[0].post_spray_successes, ())

    def test_duplicate_success_rows_are_collapsed(self):
        users = _users(5)
        events = _spray(users)
        events.append(event(600, users[0], IP, success=True))
        events.append(event(600, users[0], IP, success=True))
        alerts = find_alerts(events, CONFIG)
        self.assertEqual(len(alerts[0].post_spray_successes), 1)

    def test_no_failures_produces_no_alert(self):
        events = [event(0, "alice@example.com", IP, success=True)]
        self.assertEqual(find_alerts(events, CONFIG), [])


if __name__ == "__main__":
    unittest.main()
