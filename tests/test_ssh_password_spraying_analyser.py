import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from ssh_password_spraying_analyser import (
    analyse_log,
    find_spraying_window,
    parse_event,
)


BASE_TIME = datetime.fromisoformat(
    "2026-12-11T09:00:00+03:00"
)


def timestamp_after(seconds):
    """Return a valid ISO 8601 timestamp after the base time."""
    return (BASE_TIME + timedelta(seconds=seconds)).isoformat()


def make_line(timestamp, message):
    return f"{timestamp} labhost sshd[1234]: {message}\n"


def make_failure(timestamp, username, source_ip="203.0.113.25"):
    return make_line(
        timestamp,
        f"Failed password for {username} from {source_ip} port 50001 ssh2",
    )


class EventParsingTests(unittest.TestCase):

    def test_parse_failed_login(self):
        event, error = parse_event(make_failure(
            timestamp_after(0),
            "admin",
        ))

        self.assertIsNone(error)
        self.assertEqual(event["event_type"], "FAILURE")
        self.assertEqual(event["username"], "admin")
        self.assertEqual(event["source_ip"], "203.0.113.25")

    def test_parse_successful_login(self):
        line = make_line(
            timestamp_after(60),
            "Accepted password for admin from 203.0.113.25 port 50002 ssh2",
        )

        event, error = parse_event(line)

        self.assertIsNone(error)
        self.assertEqual(event["event_type"], "SUCCESS")

    def test_invalid_timestamp(self):
        event, error = parse_event(make_failure(
            "not-a-timestamp",
            "admin",
        ))

        self.assertIsNone(event)
        self.assertEqual(error, "invalid_timestamp")

    def test_missing_timezone(self):
        event, error = parse_event(make_failure(
            "2026-12-11T09:00:00",
            "admin",
        ))

        self.assertIsNone(event)
        self.assertEqual(error, "invalid_timestamp")

    def test_invalid_ip(self):
        event, error = parse_event(make_failure(
            timestamp_after(0),
            "admin",
            "999.999.999.999",
        ))

        self.assertIsNone(event)
        self.assertEqual(error, "invalid_ip")

    def test_ipv6_address(self):
        event, error = parse_event(make_failure(
            timestamp_after(0),
            "admin",
            "2001:db8::1",
        ))

        self.assertIsNone(error)
        self.assertEqual(event["source_ip"], "2001:db8::1")


class SprayingWindowTests(unittest.TestCase):

    def make_events(self, usernames, seconds=None):
        if seconds is None:
            seconds = list(range(0, len(usernames) * 30, 30))

        return [
            {
                "timestamp": (
                    BASE_TIME + timedelta(seconds=second)
                ).astimezone(timezone.utc),
                "event_type": "FAILURE",
                "username": username,
                "source_ip": "203.0.113.25",
            }
            for username, second in zip(usernames, seconds)
        ]

    def test_five_failures_across_three_users_is_suspicious(self):
        events = self.make_events([
            "admin", "john", "mary", "admin", "john",
        ])

        result = find_spraying_window(events)

        self.assertIsNotNone(result)
        self.assertEqual(result["severity"], "SUSPICIOUS")
        self.assertEqual(result["failure_count"], 5)
        self.assertEqual(result["username_count"], 3)

    def test_five_distinct_users_is_high_suspicion(self):
        events = self.make_events([
            "admin", "john", "mary", "support", "analyst",
        ])

        result = find_spraying_window(events)

        self.assertEqual(result["severity"], "HIGH SUSPICION")

    def test_repeated_username_does_not_increase_distinct_count(self):
        events = self.make_events([
            "admin", "admin", "admin", "john", "mary",
        ])

        result = find_spraying_window(events)

        self.assertEqual(result["severity"], "SUSPICIOUS")
        self.assertEqual(result["username_count"], 3)

    def test_fewer_than_five_failures_no_alert(self):
        events = self.make_events([
            "admin", "john", "mary", "support",
        ])

        self.assertIsNone(find_spraying_window(events))

    def test_fewer_than_three_distinct_users_no_alert(self):
        events = self.make_events([
            "admin", "admin", "john", "john", "admin",
        ])

        self.assertIsNone(find_spraying_window(events))

    def test_failures_outside_five_minute_window(self):
        events = self.make_events(
            ["admin", "john", "mary", "support", "analyst"],
            [0, 90, 180, 270, 301],
        )

        self.assertIsNone(find_spraying_window(events))

    def test_exact_five_minute_boundary_is_included(self):
        events = self.make_events(
            ["admin", "john", "mary", "support", "analyst"],
            [0, 60, 120, 180, 300],
        )

        self.assertIsNotNone(find_spraying_window(events))

    def test_ipv6_events_are_supported(self):
        events = self.make_events([
            "admin", "john", "mary", "support", "analyst",
        ])

        for event in events:
            event["source_ip"] = "2001:db8::1"

        result = find_spraying_window(events)

        self.assertEqual(result["source_ip"], "2001:db8::1")


class LogAnalysisTests(unittest.TestCase):

    def run_with_lines(self, lines):
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".log",
        ) as temporary:

            temporary.writelines(lines)
            temporary.flush()

            return analyse_log(temporary.name)

    def make_failures(self):
        usernames = [
            "admin", "john", "mary", "support", "analyst",
        ]

        return [
            make_failure(
                timestamp_after(index * 30),
                username,
            )
            for index, username in enumerate(usernames)
        ]

    def test_success_from_same_ip_is_correlated(self):
        lines = self.make_failures()

        lines.append(make_line(
            timestamp_after(240),
            "Accepted password for operator from 203.0.113.25 port 50010 ssh2",
        ))

        results = self.run_with_lines(lines)

        self.assertEqual(len(results["findings"]), 1)
        self.assertEqual(
            results["findings"][0]["success_status"],
            "CORRELATED SUCCESS - INVESTIGATE",
        )

        self.assertEqual(
            results["findings"][0]["successes"][0]["username"],
            "operator",
        )

    def test_success_from_different_ip_is_not_correlated(self):
        lines = self.make_failures()

        lines.append(make_line(
            timestamp_after(240),
            "Accepted password for admin from 198.51.100.40 port 50010 ssh2",
        ))

        results = self.run_with_lines(lines)

        self.assertEqual(len(results["findings"]), 1)
        self.assertEqual(
            results["findings"][0]["success_status"],
            "NO CORRELATED SUCCESS OBSERVED",
        )

    def test_success_outside_correlation_window(self):
        lines = self.make_failures()

        lines.append(make_line(
            timestamp_after(750),
            "Accepted password for admin from 203.0.113.25 port 50010 ssh2",
        ))

        results = self.run_with_lines(lines)

        self.assertEqual(
            results["findings"][0]["success_status"],
            "NO CORRELATED SUCCESS OBSERVED",
        )

    def test_success_exactly_at_correlation_boundary(self):
        lines = self.make_failures()

        # The fifth failure occurs at 09:02.
        # Ten minutes later is exactly 09:12.
        lines.append(make_line(
            timestamp_after(720),
            "Accepted password for admin from 203.0.113.25 port 50010 ssh2",
        ))

        results = self.run_with_lines(lines)

        self.assertEqual(
            results["findings"][0]["success_status"],
            "CORRELATED SUCCESS - INVESTIGATE",
        )

    def test_no_spraying_pattern_produces_no_findings(self):
        lines = [
            make_failure(
                timestamp_after(index * 30),
                "admin",
            )
            for index in range(5)
        ]

        results = self.run_with_lines(lines)

        self.assertEqual(results["findings"], [])

    def test_malformed_records_are_counted(self):
        lines = self.make_failures()

        lines.append(
            "malformed sshd record: Failed password for admin "
            "from 203.0.113.25 port 50010 ssh2\n"
        )

        lines.append(make_failure(
            "not-a-timestamp",
            "admin",
        ))

        results = self.run_with_lines(lines)

        self.assertEqual(
            results["quality"]["invalid_timestamps"],
            1,
        )

        self.assertEqual(
            results["quality"]["unparsed_auth_records"],
            1,
        )


if __name__ == "__main__":
    unittest.main()
