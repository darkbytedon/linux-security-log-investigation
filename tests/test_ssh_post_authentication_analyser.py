
import tempfile
import unittest
from pathlib import Path

from tools.ssh_post_authentication_analyser import (
    parse_log_line,
    classify_event,
    extract_details,
    analyse_log_file
)


class TestLogParser(unittest.TestCase):

    def test_parse_valid_log_line(self):
        line = (
            "2026-12-08T17:28:10+03:00 dondada "
            "sshd-session[2545]: Accepted password for sshlab "
            "from 127.0.0.1 port 37328 ssh2"
        )

        result = parse_log_line(line)

        self.assertIsNotNone(result)
        self.assertEqual(result["process"], "sshd-session")
        self.assertEqual(result["pid"], 2545)
        self.assertEqual(result["hostname"], "dondada")

    def test_reject_malformed_log_line(self):
        self.assertIsNone(parse_log_line("This is not a valid log"))

    def test_reject_invalid_timestamp(self):
        line = (
            "invalid-time dondada sshd-session[2545]: "
            "Accepted password for sshlab from 127.0.0.1"
        )

        self.assertIsNone(parse_log_line(line))


class TestEventClassification(unittest.TestCase):

    def test_ssh_success(self):
        result = classify_event(
            "sshd-session",
            "Accepted password for sshlab from 127.0.0.1 port 22 ssh2"
        )

        self.assertEqual(result, "SSH_SUCCESS")

    def test_ssh_failure(self):
        result = classify_event(
            "sshd-session",
            "Failed password for sshlab from 127.0.0.1 port 22 ssh2"
        )

        self.assertEqual(result, "SSH_FAILURE")

    def test_ssh_session_open(self):
        result = classify_event(
            "sshd-session",
            "pam_unix(sshd:session): session opened for user sshlab(uid=1001)"
        )

        self.assertEqual(result, "SSH_SESSION_OPEN")

    def test_sudo_command(self):
        result = classify_event(
            "sudo",
            "dondon : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id"
        )

        self.assertEqual(result, "SUDO_COMMAND")

    def test_command_text_does_not_create_false_ssh_success(self):
        result = classify_event(
            "sudo",
            "dondon : USER=root ; COMMAND=grep Accepted password"
        )

        self.assertEqual(result, "SUDO_COMMAND")

    def test_account_creation(self):
        result = classify_event(
            "useradd",
            "new user: name=sshlab, UID=1001, GID=1001"
        )

        self.assertEqual(result, "ACCOUNT_CREATED")


class TestDetailExtraction(unittest.TestCase):

    def test_extract_ssh_username_and_ipv4(self):
        result = extract_details(
            "SSH_SUCCESS",
            "Accepted password for sshlab from 127.0.0.1 port 22 ssh2"
        )

        self.assertEqual(result["username"], "sshlab")
        self.assertEqual(result["source_ip"], "127.0.0.1")

    def test_extract_ipv6_address(self):
        result = extract_details(
            "SSH_SUCCESS",
            "Accepted publickey for dondon from ::1 port 22 ssh2"
        )

        self.assertEqual(result["source_ip"], "::1")

    def test_reject_invalid_ip_address(self):
        result = extract_details(
            "SSH_FAILURE",
            "Failed password for sshlab from 999.999.999.999 port 22 ssh2"
        )

        self.assertIsNone(result["source_ip"])

    def test_clean_session_username(self):
        result = extract_details(
            "SUDO_SESSION_OPEN",
            "pam_unix(sudo:session): session opened for user root(uid=0)"
        )

        self.assertEqual(result["username"], "root")

    def test_extract_sudo_actor_and_target(self):
        result = extract_details(
            "SUDO_COMMAND",
            "dondon : TTY=/dev/pts/0 ; PWD=/home/dondon ; "
            "USER=root ; COMMAND=/usr/bin/id"
        )

        self.assertEqual(result["actor"], "dondon")
        self.assertEqual(result["target_user"], "root")
        self.assertEqual(result["command"], "/usr/bin/id")

    def test_extract_created_account(self):
        result = extract_details(
            "ACCOUNT_CREATED",
            "new user: name=sshlab, UID=1001, GID=1001"
        )

        self.assertEqual(result["username"], "sshlab")


class TestFullLogAnalysis(unittest.TestCase):

    def test_events_are_sorted_and_other_lines_are_ignored(self):

        sample_log = (
            "2026-12-08T17:28:10+03:00 dondada "
            "sshd-session[2545]: Accepted password for sshlab "
            "from 127.0.0.1 port 37328 ssh2\n"

            "2026-12-08T17:27:45+03:00 dondada "
            "sshd-session[2545]: Failed password for sshlab "
            "from 127.0.0.1 port 37328 ssh2\n"

            "This is a malformed log line\n"

            "2026-12-08T17:25:02+03:00 dondada "
            "useradd[2499]: new user: name=sshlab, UID=1001, GID=1001\n"

            "2026-12-08T17:22:00+03:00 dondada "
            "sshd[1000]: Server listening on 127.0.0.1 port 22.\n"
        )

        with tempfile.TemporaryDirectory() as directory:

            log_path = Path(directory) / "sample.log"
            log_path.write_text(sample_log, encoding="utf-8")

            events = analyse_log_file(log_path)

        self.assertEqual(len(events), 3)

        event_types = [
            event["event_type"] for event in events
        ]

        self.assertEqual(
            event_types,
            ["ACCOUNT_CREATED", "SSH_FAILURE", "SSH_SUCCESS"]
        )

        timestamps = [
            event["timestamp"] for event in events
        ]

        self.assertEqual(timestamps, sorted(timestamps))


if __name__ == "__main__":
    unittest.main()
