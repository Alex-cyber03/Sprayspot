"""Parsing tests for Entra ID and Okta JSON, NDJSON, and CSV logs."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from sprayspot.parse import ParseError, load_events, parse_text
from tests.helpers import SAMPLES


def _identity(event):
    return (event.timestamp, event.username, event.source_ip, event.success, event.log_source, event.result)


class EntraParseTests(unittest.TestCase):
    def test_value_wrapper_and_sample_csv_match(self):
        from_json = load_events(SAMPLES / "entra_signins.json")
        from_csv = load_events(SAMPLES / "entra_signins.csv")
        self.assertEqual(len(from_json), 34)
        self.assertEqual([_identity(event) for event in from_json], [_identity(event) for event in from_csv])
        self.assertTrue(all(event.log_source == "entra" for event in from_json))
        self.assertEqual(sum(event.success for event in from_json), 9)

    def test_json_array_and_single_object(self):
        array = [
            {
                "createdDateTime": "2026-06-15T10:00:00Z",
                "userPrincipalName": "User01@Example.com",
                "userDisplayName": "not-the-login",
                "ipAddress": "192.0.2.10",
                "status": {"errorCode": 50126},
            }
        ]
        events = parse_text(json.dumps(array), label="array.json")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].username, "user01@example.com")
        self.assertFalse(events[0].success)
        self.assertEqual(events[0].result, "50126")

        single = parse_text(json.dumps(array[0]), label="single.json")
        self.assertEqual(_identity(single[0]), _identity(events[0]))

    def test_ndjson_blank_lines_and_seven_digit_fraction(self):
        lines = [
            json.dumps(
                {
                    "createdDateTime": "2026-06-15T10:00:00.1234567Z",
                    "userPrincipalName": "user01@example.com",
                    "ipAddress": "203.0.113.10",
                    "status": {"errorCode": 0},
                }
            ),
            "",
            json.dumps(
                {
                    "createdDateTime": "2026-06-15T10:01:00Z",
                    "userPrincipalName": "user02@example.com",
                    "ipAddress": "203.0.113.10",
                    "ResultType": "50126",
                }
            ),
        ]
        events = parse_text("\n".join(lines), label="events.ndjson")
        self.assertEqual(len(events), 2)
        self.assertTrue(events[0].success)
        self.assertEqual(events[0].timestamp.microsecond, 123456)
        self.assertFalse(events[1].success)

    def test_csv_status_text_and_us_timestamp(self):
        text = (
            "Date (UTC),User principal name,IP address,Status\n"
            "06/15/2026 10:00:00 AM,alice@example.com,198.51.100.10,Success\n"
            "06/15/2026 10:05:00 AM,bob@example.com,198.51.100.10,Failure\n"
        )
        events = parse_text(text, label="portal.csv")
        self.assertEqual(len(events), 2)
        self.assertTrue(events[0].success)
        self.assertFalse(events[1].success)
        self.assertEqual(events[0].timestamp.hour, 10)
        self.assertEqual(events[0].log_source, "entra")

    def test_string_error_code_zero_is_success(self):
        text = (
            "createdDateTime,userPrincipalName,ipAddress,status.errorCode\n"
            "2026-06-15T10:00:00Z,alice@example.com,192.0.2.20,0\n"
        )
        events = parse_text(text, label="codes.csv")
        self.assertTrue(events[0].success)

    def test_bom_is_ignored(self):
        payload = json.dumps(
            {
                "value": [
                    {
                        "createdDateTime": "2026-06-15T10:00:00+00:00",
                        "userPrincipalName": "alice@example.com",
                        "ipAddress": "192.0.2.21",
                        "status": {"errorCode": 0},
                    }
                ]
            }
        )
        events = parse_text("\ufeff" + payload, label="bom.json")
        self.assertEqual(len(events), 1)

    def test_invalid_json_names_the_line(self):
        with self.assertRaises(ParseError) as caught:
            parse_text('{"createdDateTime": \nnot-json\n', label="broken.json")
        self.assertIn("broken.json", str(caught.exception))
        self.assertIn("line", str(caught.exception))


class OktaParseTests(unittest.TestCase):
    def test_json_array_and_sample_csv_match(self):
        from_json = load_events(SAMPLES / "okta_systemlog.json")
        from_csv = load_events(SAMPLES / "okta_systemlog.csv")
        self.assertEqual(len(from_json), 29)
        self.assertEqual([_identity(event) for event in from_json], [_identity(event) for event in from_csv])
        self.assertTrue(all(event.log_source == "okta" for event in from_json))
        self.assertEqual(sum(event.success for event in from_json), 8)
        self.assertEqual(from_json[0].result, "SUCCESS")

    def test_ndjson_and_nested_fields(self):
        record = {
            "published": "2026-06-15T11:00:00.000Z",
            "eventType": "user.session.start",
            "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"},
            "actor": {
                "alternateId": "User21@Example.com",
                "displayName": "not-the-login",
            },
            "client": {"ipAddress": "203.0.113.90"},
        }
        events = parse_text(json.dumps(record) + "\n", label="okta.ndjson")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].username, "user21@example.com")
        self.assertEqual(events[0].source_ip, "203.0.113.90")
        self.assertFalse(events[0].success)

    def test_non_auth_events_are_skipped(self):
        records = [
            {
                "published": "2026-06-15T11:00:00Z",
                "eventType": "user.lifecycle.update",
                "outcome": {"result": "SUCCESS"},
                "actor": {"alternateId": "alice@example.com"},
                "client": {"ipAddress": "192.0.2.40"},
            },
            {
                "published": "2026-06-15T11:01:00Z",
                "eventType": "user.authentication.auth_via_mfa",
                "outcome": {"result": "FAILURE"},
                "actor": {"alternateId": "alice@example.com"},
                "client": {"ipAddress": "192.0.2.40"},
            },
            {
                "published": "2026-06-15T11:02:00Z",
                "eventType": "User.Session.Start",
                "outcome": {"result": "FAILURE"},
                "actor": {"alternateId": "alice@example.com"},
                "client": {"ipAddress": "192.0.2.40"},
            },
        ]
        events = parse_text(json.dumps(records), label="mixed-okta.json")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].timestamp.minute, 2)

    def test_csv_without_event_type_is_kept(self):
        text = (
            "published,actor.alternateId,client.ipAddress,outcome.result\n"
            "2026-06-15T11:00:00Z,alice@example.com,198.51.100.40,SUCCESS\n"
            "2026-06-15T11:01:00Z,bob@example.com,198.51.100.41,FAILURE\n"
        )
        events = parse_text(text, label="okta.csv")
        self.assertEqual([event.success for event in events], [True, False])
        self.assertEqual(events[0].log_source, "okta")


class DetectionAndOverrideTests(unittest.TestCase):
    def test_auto_detects_each_sample(self):
        entra = load_events(SAMPLES / "entra_signins.json", "auto")
        okta = load_events(SAMPLES / "okta_systemlog.csv", "auto")
        self.assertEqual(entra[0].log_source, "entra")
        self.assertEqual(okta[0].log_source, "okta")

    def test_log_type_override_does_not_reinterpret_other_products(self):
        with contextlib.redirect_stderr(io.StringIO()) as buffer:
            events = load_events(SAMPLES / "okta_systemlog.json", "entra")
        self.assertEqual(events, [])
        self.assertIn("no sign-in events recognized as entra", buffer.getvalue())

    def test_mixed_records_ask_for_an_override(self):
        payload = [
            {
                "createdDateTime": "2026-06-15T10:00:00Z",
                "userPrincipalName": "alice@example.com",
                "ipAddress": "192.0.2.10",
                "status": {"errorCode": 0},
            },
            {
                "published": "2026-06-15T10:00:00Z",
                "eventType": "user.session.start",
                "outcome": {"result": "SUCCESS"},
                "actor": {"alternateId": "bob@example.com"},
                "client": {"ipAddress": "192.0.2.11"},
            },
        ]
        with self.assertRaises(ParseError) as caught:
            parse_text(json.dumps(payload), label="mixed.json")
        self.assertIn("--log-type", str(caught.exception))

    def test_unknown_shape_is_an_error(self):
        with self.assertRaises(ParseError):
            parse_text('{"unrelated": true}', label="unknown.json")

    def test_load_events_reads_a_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "one.json"
            path.write_text(
                json.dumps(
                    {
                        "createdDateTime": "2026-06-15T01:02:03Z",
                        "userPrincipalName": "alice@example.com",
                        "ipAddress": "203.0.113.15",
                        "status": {"errorCode": 50053},
                    }
                ),
                encoding="utf-8",
            )
            events = load_events(path)
            self.assertEqual(events[0].result, "50053")
            self.assertFalse(events[0].success)


if __name__ == "__main__":
    unittest.main()
