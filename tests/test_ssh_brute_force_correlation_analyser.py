
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from ssh_brute_force_correlation_analyser import (
    analyse_log,
    find_threshold_window,
    parse_event,
)


def make_line(timestamp, message):
    return (
        f"{timestamp} labhost sshd[1234]: {message}\n"
    )


class EventParsingTests(unittest.TestCase):

    def test_parse_failed_login(self):
        line = make_line(
            "2026-12-09T21:10:00+03:00",
            "Failed password for admin from 203.0.113.25 port 50001 ssh2",
        )

        event, error = parse_event(line)

        self.assertIsNone(error)
        self.assertEqual(event["event_type"], "FAILURE")
        self.assertEqual(event["username"], "admin")
        self.assertEqual(event["source_ip"], "203.0.113.25")

    def test_parse_successful_password_login(self):
        line = make_line(
            "2026-12-09T21:11:00+03:00",
            "Accepted password for admin from 203.0.113.25 port 50001 ssh2",
        )

        event, error = parse_event(line)

        self.assertIsNone(error)
        self.assertEqual(event["event_type"], "SUCCESS")

    def test_parse_successful_public_key_login(self):
        line = make_line(
            "2026-12-09T21:11:00+03:00",
            "Accepted publickey for admin from 203.0.113.25 port 50001 ssh2",
        )

        event, error = parse_event(line)

        self.assertIsNone(error)
        self.assertEqual(event["event_type"], "SUCCESS")

    def test_invalid_timestamp(self):
        line = make_line(
            "not-a-timestamp",
            "Failed password for admin from 203.0.113.25 port 50001 ssh2",
        )

        event, error = parse_event(line)

        self.assertIsNone(event)
        self.assertEqual(error, "invalid_timestamp")

    def test_missing_timezone(self):
        line = make_line(
            "2026-12-09T21:10:00",
            "Failed password for admin from 203.0.113.25 port 50001 ssh2",
        )

        event, error = parse_event(line)

        self.assertIsNone(event)
        self.assertEqual(error, "invalid_timestamp")

    def test_invalid_ip(self):
        line = make_line(
            "2026-12-09T21:10:00+03:00",
            "Failed password for admin from 999.999.999.999 port 50001 ssh2",
        )

        event, error = parse_event(line)

        self.assertIsNone(event)
        self.assertEqual(error, "invalid_ip")

    def test_ipv6_address(self):
        line = make_line(
            "2026-12-09T21:10:00+03:00",
            "Failed password for admin from 2001:db8::1 port 50001 ssh2",
        )

        event, error = parse_event(line)

        self.assertIsNone(error)
        self.assertEqual(event["source_ip"], "2001:db8::1")


class ThresholdTests(unittest.TestCase):

    def make_events(self, timestamps):
        return [
            {
                "timestamp": datetime.fromisoformat(timestamp).astimezone(
                    timezone.utc
                ),
                "event_type": "FAILURE",
                "username": "admin",
                "source_ip": "203.0.113.25",
            }
            for timestamp in timestamps
        ]

    def test_five_failures_within_window(self):
        events = self.make_events([
            "2026-12-09T21:10:00+03:00",
            "2026-12-09T21:10:30+03:00",
            "2026-12-09T21:11:00+03:00",
            "2026-12-09T21:11:30+03:00",
            "2026-12-09T21:12:00+03:00",
        ])

        result = find_threshold_window(events)

        self.assertIsNotNone(result)
        self.assertEqual(len(result["events"]), 5)

    def test_failures_outside_window(self):
        events = self.make_events([
            "2026-12-09T21:00:00+03:00",
            "2026-12-09T21:02:00+03:00",
            "2026-12-09T21:04:00+03:00",
            "2026-12-09T21:06:00+03:00",
            "2026-12-09T21:08:00+03:00",
        ])

        self.assertIsNone(find_threshold_window(events))

    def test_exact_five_minute_boundary(self):
        events = self.make_events([
            "2026-12-09T21:00:00+03:00",
            "2026-12-09T21:01:00+03:00",
            "2026-12-09T21:02:00+03:00",
            "2026-12-09T21:03:00+03:00",
            "2026-12-09T21:05:00+03:00",
        ])

        self.assertIsNotNone(find_threshold_window(events))


class CorrelationTests(unittest.TestCase):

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
        return [
            make_line(
                f"2026-12-09T21:10:{seconds:02d}+03:00",
                "Failed password for admin from 203.0.113.25 "
                f"port {50000 + index} ssh2",
            )
            for index, seconds in enumerate(
                [1, 12, 20, 35, 48]
            )
        ]

    def test_success_after_threshold(self):
        lines = self.make_failures()

        lines.append(
            make_line(
                "2026-12-09T21:11:02+03:00",
                "Accepted password for admin from 203.0.113.25 "
                "port 50006 ssh2",
            )
        )

        results = self.run_with_lines(lines)

        self.assertEqual(len(results["findings"]), 1)
        self.assertEqual(
            results["findings"][0]["status"],
            "CORRELATED SUCCESS",
        )

    def test_no_success_after_threshold(self):
        results = self.run_with_lines(self.make_failures())

        self.assertEqual(
            results["findings"][0]["status"],
            "FAILURE THRESHOLD ONLY",
        )

    def test_different_username_does_not_correlate(self):
        lines = self.make_failures()

        lines.append(
            make_line(
                "2026-12-09T21:11:02+03:00",
                "Accepted password for operator from 203.0.113.25 "
                "port 50006 ssh2",
            )
        )

        results = self.run_with_lines(lines)

        self.assertEqual(
            results["findings"][0]["status"],
            "FAILURE THRESHOLD ONLY",
        )

    def test_different_ip_does_not_correlate(self):
        lines = self.make_failures()

        lines.append(
            make_line(
                "2026-12-09T21:11:02+03:00",
                "Accepted password for admin from 198.51.100.40 "
                "port 50006 ssh2",
            )
        )

        results = self.run_with_lines(lines)

        self.assertEqual(
            results["findings"][0]["status"],
            "FAILURE THRESHOLD ONLY",
        )

    def test_success_before_threshold_does_not_correlate(self):
        lines = self.make_failures()

        lines.append(
            make_line(
                "2026-12-09T21:10:40+03:00",
                "Accepted password for admin from 203.0.113.25 "
                "port 50006 ssh2",
            )
        )

        results = self.run_with_lines(lines)

        self.assertEqual(
            results["findings"][0]["status"],
            "FAILURE THRESHOLD ONLY",
        )

    def test_success_outside_correlation_window(self):
        lines = self.make_failures()

        lines.append(
            make_line(
                "2026-12-09T21:20:49+03:00",
                "Accepted password for admin from 203.0.113.25 "
                "port 50008 ssh2",
            )
        )

        results = self.run_with_lines(lines)

        self.assertEqual(
            results["findings"][0]["status"],
            "FAILURE THRESHOLD ONLY",
        )

    def test_success_exactly_at_correlation_window_boundary(self):
        lines = self.make_failures()

        lines.append(
            make_line(
                "2026-12-09T21:20:48+03:00",
                "Accepted password for admin from 203.0.113.25 "
                "port 50007 ssh2",
            )
        )

        results = self.run_with_lines(lines)

        self.assertEqual(
            results["findings"][0]["status"],
            "CORRELATED SUCCESS",
        )

    def test_malformed_records_are_counted(self):
        lines = self.make_failures()
        lines.append("malformed sshd record: Failed password for admin from 203.0.113.25 port 50007 ssh2\n")

        lines.append(
            make_line(
                "not-a-timestamp",
                "Failed password for admin from 203.0.113.25 port 50007 ssh2",
            )
        )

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
