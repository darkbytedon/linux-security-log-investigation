
import unittest
from datetime import datetime, timedelta, timezone

from tools.ssh_ip_correlation_analyser import (
    THRESHOLD,
    MIN_SOURCE_IPS,
    FAILURE_WINDOW,
    parse_event,
    find_ip_correlation_window,
)


BASE_TIME = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)


def make_event(minutes, username, source_ip, event_type="FAILURE"):
    return {
        "timestamp": BASE_TIME + timedelta(minutes=minutes),
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
    }


class EventParsingTests(unittest.TestCase):

    def test_parse_failed_login(self):
        event, error = parse_event(
            "2026-12-14T10:00:00+00:00 host sshd[123]: "
            "Failed password for admin from 192.0.2.10 port 22 ssh2"
        )

        self.assertIsNone(error)
        self.assertEqual(event["event_type"], "FAILURE")
        self.assertEqual(event["username"], "admin")
        self.assertEqual(event["source_ip"], "192.0.2.10")

    def test_parse_successful_login(self):
        event, error = parse_event(
            "2026-12-14T10:00:00+00:00 host sshd[123]: "
            "Accepted password for admin from 192.0.2.10 port 22 ssh2"
        )

        self.assertIsNone(error)
        self.assertEqual(event["event_type"], "SUCCESS")

    def test_invalid_ip(self):
        event, error = parse_event(
            "2026-12-14T10:00:00+00:00 host sshd[123]: "
            "Failed password for admin from invalid-ip port 22 ssh2"
        )

        self.assertIsNone(event)
        self.assertEqual(error, "invalid_ip")


class IPCorrelationWindowTests(unittest.TestCase):
    def test_events_after_qualification_are_excluded(self):
        events = [
            make_event(0, "admin", "192.0.2.10"),
            make_event(1, "admin", "192.0.2.10"),
            make_event(2, "admin", "198.51.100.20"),
            make_event(3, "admin", "198.51.100.20"),
            make_event(4, "admin", "198.51.100.20"),
            make_event(5, "admin", "203.0.113.30"),
            make_event(5, "admin", "203.0.113.40"),
        ]

        result = find_ip_correlation_window(events)

        self.assertIsNotNone(result)
        self.assertEqual(len(result["events"]), 6)
        self.assertEqual(
            result["qualifying_at"],
            BASE_TIME + timedelta(minutes=5),
        )
        self.assertEqual(
            result["source_ips"],
            ["192.0.2.10", "198.51.100.20", "203.0.113.30"],
        )



    def test_detects_five_failures_from_three_ips(self):
        events = [
            make_event(0, "admin", "192.0.2.10"),
            make_event(1, "admin", "192.0.2.11"),
            make_event(2, "admin", "192.0.2.10"),
            make_event(3, "admin", "192.0.2.12"),
            make_event(4, "admin", "192.0.2.11"),
        ]

        result = find_ip_correlation_window(events)

        self.assertIsNotNone(result)
        self.assertEqual(len(result["events"]), 5)
        self.assertEqual(len(result["source_ips"]), 3)
        self.assertEqual(result["qualifying_at"], BASE_TIME + timedelta(minutes=4))

    def test_third_ip_arriving_on_sixth_failure_qualifies_on_sixth(self):
        events = [
            make_event(0, "admin", "192.0.2.10"),
            make_event(1, "admin", "192.0.2.10"),
            make_event(2, "admin", "192.0.2.11"),
            make_event(3, "admin", "192.0.2.11"),
            make_event(4, "admin", "192.0.2.10"),
            make_event(5, "admin", "192.0.2.12"),
        ]

        result = find_ip_correlation_window(events)

        self.assertIsNotNone(result)
        self.assertEqual(result["qualifying_at"], BASE_TIME + timedelta(minutes=5))

    def test_fewer_than_three_source_ips_no_alert(self):
        events = [
            make_event(0, "admin", "192.0.2.10"),
            make_event(1, "admin", "192.0.2.10"),
            make_event(2, "admin", "192.0.2.11"),
            make_event(3, "admin", "192.0.2.11"),
            make_event(4, "admin", "192.0.2.10"),
        ]

        self.assertIsNone(find_ip_correlation_window(events))

    def test_fewer_than_five_failures_no_alert(self):
        events = [
            make_event(0, "admin", "192.0.2.10"),
            make_event(1, "admin", "192.0.2.11"),
            make_event(2, "admin", "192.0.2.12"),
            make_event(3, "admin", "192.0.2.10"),
        ]

        self.assertIsNone(find_ip_correlation_window(events))

    def test_different_usernames_are_not_combined(self):
        events = [
            make_event(0, "admin", "192.0.2.10"),
            make_event(1, "root", "192.0.2.11"),
            make_event(2, "admin", "192.0.2.12"),
            make_event(3, "root", "192.0.2.10"),
            make_event(4, "admin", "192.0.2.11"),
        ]

        self.assertIsNone(find_ip_correlation_window(events))

    def test_failures_outside_five_minute_window(self):
        events = [
            make_event(0, "admin", "192.0.2.10"),
            make_event(2, "admin", "192.0.2.11"),
            make_event(4, "admin", "192.0.2.12"),
            make_event(6, "admin", "192.0.2.10"),
            make_event(8, "admin", "192.0.2.11"),
        ]

        self.assertIsNone(find_ip_correlation_window(events))

    def test_exact_five_minute_boundary_is_included(self):
        events = [
            make_event(0, "admin", "192.0.2.10"),
            make_event(1, "admin", "192.0.2.11"),
            make_event(2, "admin", "192.0.2.12"),
            make_event(3, "admin", "192.0.2.10"),
            make_event(5, "admin", "192.0.2.11"),
        ]

        result = find_ip_correlation_window(events)

        self.assertIsNotNone(result)
        self.assertEqual(len(result["events"]), 5)

    def test_success_events_do_not_count_toward_threshold(self):
        events = [
            make_event(0, "admin", "192.0.2.10"),
            make_event(1, "admin", "192.0.2.11"),
            make_event(2, "admin", "192.0.2.12"),
            make_event(3, "admin", "192.0.2.10"),
            make_event(4, "admin", "192.0.2.11", "SUCCESS"),
        ]

        self.assertIsNone(find_ip_correlation_window(events))


if __name__ == "__main__":
    unittest.main()
