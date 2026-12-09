
import argparse
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


THRESHOLD = 5
FAILURE_WINDOW = timedelta(minutes=5)
SUCCESS_WINDOW = timedelta(minutes=10)

DEFAULT_LOG = (
    Path(__file__).resolve().parent.parent
    / "sample-data"
    / "sample_ssh_correlation.log"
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


def find_threshold_window(events):
    """Find the first window containing at least THRESHOLD failures."""

    events = sorted(events, key=lambda event: event["timestamp"])

    for left in range(len(events)):
        start = events[left]["timestamp"]
        end = start + FAILURE_WINDOW

        matching = [
            event
            for event in events[left:]
            if event["timestamp"] <= end
        ]

        if len(matching) >= THRESHOLD:
            qualifying_event = matching[THRESHOLD - 1]

            return {
                "start": start,
                "end": end,
                "events": matching,
                "qualifying_at": qualifying_event["timestamp"],
            }

    return None


def analyse_log(log_path):
    """Parse authentication records and correlate failures with successes."""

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

                elif "Failed password" in line or "Accepted " in line:
                    quality["unparsed_auth_records"] += 1

                continue

            if event is None:
                continue

            parsed_events += 1

            key = (event["username"], event["source_ip"])

            if event["event_type"] == "FAILURE":
                failures[key].append(event)

            else:
                successes[key].append(event)

    findings = []

    for key, failed_events in failures.items():

        threshold_result = find_threshold_window(failed_events)

        if not threshold_result:
            continue

        username, source_ip = key
        qualifying_at = threshold_result["qualifying_at"]

        success_deadline = qualifying_at + SUCCESS_WINDOW

        matching_successes = [
            event
            for event in successes.get(key, [])
            if qualifying_at <= event["timestamp"] <= success_deadline
        ]

        if matching_successes:
            status = "CORRELATED SUCCESS"
        else:
            status = "FAILURE THRESHOLD ONLY"

        findings.append({
            "username": username,
            "source_ip": source_ip,
            "status": status,
            "failure_count": len(threshold_result["events"]),
            "window_start": threshold_result["start"],
            "window_end": threshold_result["end"],
            "qualifying_at": qualifying_at,
            "successes": matching_successes,
        })

    findings.sort(key=lambda item: item["qualifying_at"])

    return {
        "total_lines": total_lines,
        "parsed_events": parsed_events,
        "findings": findings,
        "quality": quality,
    }


def display_results(results):

    print("\nSSH BRUTE-FORCE AND SUCCESSFUL-LOGIN CORRELATION")
    print("=" * 55)

    print(f"Total log lines: {results['total_lines']}")
    print(f"Parsed authentication events: {results['parsed_events']}")

    print("\nCORRELATION FINDINGS")
    print("-" * 55)

    if not results["findings"]:
        print("No username/IP combinations reached the failure threshold.")

    for finding in results["findings"]:

        print(f"\nStatus: {finding['status']}")
        print(f"Username: {finding['username']}")
        print(f"Source IP: {finding['source_ip']}")
        print(f"Failed attempts in qualifying window: {finding['failure_count']}")
        print(f"Failure window start: {finding['window_start']}")
        print(f"Failure window end: {finding['window_end']}")
        print(f"Threshold reached at: {finding['qualifying_at']}")

        if finding["successes"]:
            for event in finding["successes"]:
                print(f"Successful login: {event['timestamp']}")
        else:
            print("Matching successful login: None found")

        print("-" * 55)

    print("\nLOG DATA QUALITY")
    print("-" * 55)

    for name, count in results["quality"].items():
        print(f"{name.replace('_', ' ').title()}: {count}")


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Detect repeated SSH authentication failures "
            "followed by successful logins."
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
