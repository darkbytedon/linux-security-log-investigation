import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "ssh_authentication_analyser.py"


def run_analyser(log_file=None):
    command = [sys.executable, str(SCRIPT)]

    if log_file:
        command.append(str(ROOT / "tests" / log_file))

    return subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True
    )


class SSHAnalyserTests(unittest.TestCase):

    def test_multi_account_targeting(self):
        result = run_analyser("test_threshold.log")

        self.assertEqual(result.returncode, 0)
        self.assertIn("ALERT: 192.0.2.30", result.stdout)
        self.assertIn("MULTI-ACCOUNT TARGETING", result.stdout)

    def test_multiple_source_ips(self):
        result = run_analyser("test_multiple_ips.log")

        self.assertEqual(result.returncode, 0)
        self.assertIn("NORMAL: 192.0.2.40", result.stdout)
        self.assertIn("NORMAL: 192.0.2.50", result.stdout)

    def test_invalid_ip_handling(self):
        result = run_analyser("test_invalid_ip.log")

        self.assertEqual(result.returncode, 0)
        self.assertIn("Invalid source IP entries: 1", result.stdout)

    def test_single_account_targeting(self):
        result = run_analyser("test_single_account.log")

        self.assertEqual(result.returncode, 0)
        self.assertIn("SINGLE-ACCOUNT TARGETING", result.stdout)
        self.assertIn("Unique usernames targeted: 1", result.stdout)

    def test_default_log_file(self):
        result = run_analyser()

        self.assertEqual(result.returncode, 0)
        self.assertIn("ALERT: 192.0.2.10", result.stdout)
        self.assertIn("MULTI-ACCOUNT TARGETING", result.stdout)

    def test_failures_outside_window(self):
        result = run_analyser("test_outside_window.log")

        self.assertEqual(result.returncode, 0)
        self.assertIn("NORMAL: 192.0.2.80", result.stdout)
        self.assertNotIn("ALERT: 192.0.2.80", result.stdout)

    def test_exact_five_minute_boundary(self):
        result = run_analyser("test_boundary_window.log")

        self.assertEqual(result.returncode, 0)
        self.assertIn("ALERT: 192.0.2.90", result.stdout)
        self.assertIn("Failures within five minutes: 5", result.stdout)


if __name__ == "__main__":
    unittest.main()
