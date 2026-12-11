
import argparse
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


MIN_FAILURES = 5
MIN_DISTINCT_USERNAMES = 3
FAILURE_WINDOW = timedelta(minutes=5)
SUCCESS_WINDOW = timedelta(minutes=10)

DEFAULT_LOG = (
    Path(__file__).resolve().parent.parent
    / "sample-data"
    / "sample_ssh_password_spraying.log"
)

LOG_PATTERN = re.compile(
    r"^(\S+)\s+\S+\s+sshd(?:-session)?(?:\[\d+\])?:\s+(.*)$"
)

FAILURE_PATTERN = re.compile(
    r"Failed password for "
    r"(?:invalid user )?(\S+) from (\S+) port \d+"
)

SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for "
    r"(\S+) from (\S+) port \d+"
)


def parse_event(line):
    """Parse one SSH authentication event."""

    match = LOG_PATTERN.search(line)

    if not match:
        return None, "unparsed"

    timestamp_text, message = match.groups()

    failure_match = FAILURE_PATTERN.search(message)
    success_match = SUCCESS_PATTERN.search(message)

    if failure_match:
        event_type = "FAILURE"
        username, source_ip = failure_match.groups()

    elif success_match:
        event_type = "SUCCESS"
        username, source_ip = success_match.groups()

    else:
        return None, "unparsed"

    try:
        timestamp = datetime.fromisoformat(timestamp_text)

        if timestamp.tzinfo is None:
            return None, "invalid_timestamp"

        timestamp = timestamp.astimezone(timezone.utc)

    except ValueError:
        return None, "invalid_timestamp"

    try:
        source_ip = str(ipaddress.ip_address(source_ip))

    except ValueError:
        return None, "invalid_ip"

    return {
        "timestamp": timestamp,
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
    }, None


def find_spraying_window(events):
    """Find the strongest qualifying password-spraying pattern."""

    events = sorted(
        events,
        key=lambda event: event["timestamp"],
    )

    best_result = None

    for left in range(len(events)):
        start = events[left]["timestamp"]
        end = start + FAILURE_WINDOW

        matching = [
            event
            for event in events[left:]
            if event["timestamp"] <= end
        ]

        usernames = {
            event["username"]
            for event in matching
        }

        failure_count = len(matching)
        username_count = len(usernames)

        if (
            failure_count < MIN_FAILURES
            or username_count < MIN_DISTINCT_USERNAMES
        ):
            continue

        if username_count >= 5:
            severity = "HIGH SUSPICION"
            severity_rank = 2
        else:
            severity = "SUSPICIOUS"
            severity_rank = 1

        result = {
            "severity": severity,
            "severity_rank": severity_rank,
            "source_ip": events[left]["source_ip"],
            "start": start,
            "end": end,
            "events": matching,
            "failure_count": failure_count,
            "distinct_usernames": sorted(usernames),
            "username_count": username_count,
            "qualifying_at": matching[MIN_FAILURES - 1]["timestamp"],
        }

        if (
            best_result is None
            or severity_rank > best_result["severity_rank"]
        ):
            best_result = result

    return best_result


def analyse_log(log_path):
    """Detect spraying-like activity and correlate successful logins."""

    failures = defaultdict(list)
    successes = defaultdict(list)

    quality = {
        "invalid_timestamps": 0,
        "invalid_ips": 0,
        "unparsed_auth_records": 0,
    }

    total_lines = 0
    parsed_events = 0

    with open(log_path, "r", encoding="utf-8") as log:

        for line in log:
            total_lines += 1

            event, error = parse_event(line)

            if error:

                if error == "invalid_timestamp":
                    quality["invalid_timestamps"] += 1

                elif error == "invalid_ip":
                    quality["invalid_ips"] += 1

                elif (
                    "Failed password" in line
                    or "Accepted " in line
                ):
                    quality["unparsed_auth_records"] += 1

                continue

            if event is None:
                continue

            parsed_events += 1

            source_ip = event["source_ip"]

            if event["event_type"] == "FAILURE":
                failures[source_ip].append(event)

            else:
                successes[source_ip].append(event)

    findings = []

    for source_ip, failed_events in failures.items():

        result = find_spraying_window(failed_events)

        if result is None:
            continue

        qualifying_at = result["qualifying_at"]
        success_deadline = qualifying_at + SUCCESS_WINDOW

        matching_successes = [
            event
            for event in successes.get(source_ip, [])
            if qualifying_at <= event["timestamp"] <= success_deadline
        ]

        result["successes"] = matching_successes

        if matching_successes:
            result["success_status"] = (
                "CORRELATED SUCCESS - INVESTIGATE"
            )
        else:
            result["success_status"] = (
                "NO CORRELATED SUCCESS OBSERVED"
            )

        findings.append(result)

    findings.sort(
        key=lambda item: item["qualifying_at"]
    )

    return {
        "total_lines": total_lines,
        "parsed_events": parsed_events,
        "findings": findings,
        "quality": quality,
    }


def display_results(results):

    print("\nSSH PASSWORD-SPRAYING DETECTION ANALYSIS")
    print("=" * 60)

    print(f"Total log lines: {results['total_lines']}")
    print(f"Parsed authentication events: {results['parsed_events']}")

    print("\nDETECTION FINDINGS")
    print("-" * 60)

    if not results["findings"]:
        print("No password-spraying detection thresholds were reached.")

    for finding in results["findings"]:

        print(f"\nSeverity: {finding['severity']}")
        print(f"Source IP: {finding['source_ip']}")
        print(f"Failed attempts: {finding['failure_count']}")
        print(f"Distinct usernames targeted: {finding['username_count']}")

        print(
            "Usernames: "
            + ", ".join(finding["distinct_usernames"])
        )

        print(f"Window start: {finding['start']}")
        print(f"Window end: {finding['end']}")
        print(f"Threshold reached at: {finding['qualifying_at']}")

        print(f"Successful-login status: {finding['success_status']}")

        if finding["successes"]:

            for event in finding["successes"]:
                print(
                    f"Successful login: {event['timestamp']} "
                    f"| Username: {event['username']}"
                )

        else:
            print("Matching successful login: None found")

        print("-" * 60)

    print("\nLOG DATA QUALITY")
    print("-" * 60)

    for name, count in results["quality"].items():
        print(f"{name.replace('_', ' ').title()}: {count}")


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Detect SSH password-spraying patterns "
            "and correlate successful logins by source IP."
        )
    )

    parser.add_argument(
        "log_file",
        nargs="?",
        type=Path,
        default=DEFAULT_LOG,
        help="Path to the SSH authentication log file",
    )

    args = parser.parse_args()

    if not args.log_file.is_file():
        parser.error(f"Log file not found: {args.log_file}")

    try:
        results = analyse_log(args.log_file)

    except PermissionError:
        parser.error(f"Permission denied: {args.log_file}")

    except OSError as error:
        parser.error(f"Unable to read log file: {error}")

    display_results(results)


if __name__ == "__main__":
    main()
