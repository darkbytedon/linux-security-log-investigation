\
import argparse
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


THRESHOLD = 5
MIN_SOURCE_IPS = 3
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



def find_ip_correlation_window(events):
    """Find the first qualifying window for one target username."""

    usernames = {event["username"] for event in events}

    if len(usernames) > 1:
        return None

    failures = sorted(
        (
            event for event in events
            if event["event_type"] == "FAILURE"
        ),
        key=lambda event: event["timestamp"],
    )

    for left in range(len(failures)):
        start = failures[left]["timestamp"]
        end = start + FAILURE_WINDOW

        matching = [
            event for event in failures[left:]
            if event["timestamp"] <= end
        ]

        source_ips = set()

        for count, event in enumerate(matching, start=1):
            source_ips.add(event["source_ip"])

            if count >= THRESHOLD and len(source_ips) >= MIN_SOURCE_IPS:
                return {
                    "start": start,
                    "end": end,
                    "events": matching[:count],
                    "source_ips": sorted(source_ips),
                    "qualifying_at": event["timestamp"],
                }

    return None


def analyse_log(log_path):
    """Analyse SSH events for distributed targeting of individual usernames."""

    failures_by_username = defaultdict(list)
    successes_by_username = defaultdict(list)

    quality = {
        "total_lines": 0,
        "parsed_events": 0,
        "invalid_timestamps": 0,
        "invalid_ips": 0,
        "unparsed_records": 0,
    }

    with Path(log_path).open("r", encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            quality["total_lines"] += 1

            event, error = parse_event(line)

            if error:
                quality[
                    {
                        "invalid_timestamp": "invalid_timestamps",
                        "invalid_ip": "invalid_ips",
                        "unparsed": "unparsed_records",
                    }[error]
                ] += 1
                continue

            quality["parsed_events"] += 1

            if event["event_type"] == "FAILURE":
                failures_by_username[event["username"]].append(event)

            else:
                successes_by_username[event["username"]].append(event)

    findings = []

    for username, failures in failures_by_username.items():
        window = find_ip_correlation_window(failures)

        if window is None:
            continue

        qualifying_ips = set(window["source_ips"])
        qualifying_at = window["qualifying_at"]

        correlated_successes = [
            event
            for event in successes_by_username.get(username, [])
            if (
                event["source_ip"] in qualifying_ips
                and any(
                    failure["source_ip"] == event["source_ip"]
                    and failure["timestamp"] < event["timestamp"]
                    for failure in window["events"]
                )
                and qualifying_at <= event["timestamp"]
                <= qualifying_at + SUCCESS_WINDOW
            )
        ]

        findings.append({
            "username": username,
            "window": window,
            "correlated_successes": sorted(
                correlated_successes,
                key=lambda event: event["timestamp"],
            ),
        })

    findings.sort(key=lambda finding: finding["window"]["qualifying_at"])

    return {
        "findings": findings,
        "quality": quality,
    }


def display_results(results):
    """Display distributed SSH targeting findings."""

    print("\nDISTRIBUTED SSH BRUTE-FORCE CORRELATION ANALYSIS")
    print("=" * 65)

    findings = results["findings"]

    if not findings:
        print("\nNo qualifying distributed SSH targeting patterns detected.")

    for finding in findings:
        window = finding["window"]

        print("\nPOTENTIAL DISTRIBUTED SSH BRUTE-FORCE ACTIVITY")
        print("-" * 65)
        print(f"Target username: {finding['username']}")
        print(f"Failed attempts: {len(window['events'])}")
        print(f"Distinct source IPs: {len(window['source_ips'])}")
        print(f"Window start: {window['start'].isoformat()}")
        print(f"Qualifying time: {window['qualifying_at'].isoformat()}")

        print("\nSource IP addresses:")
        for source_ip in window["source_ips"]:
            print(f"  - {source_ip}")

        print("\nFailed authentication evidence:")
        for event in window["events"]:
            print(
                f"  {event['timestamp'].isoformat()} | "
                f"{event['source_ip']} | {event['username']}"
            )

        print("\nSuccessful-login correlation:")

        if finding["correlated_successes"]:
            for event in finding["correlated_successes"]:
                print(
                    f"  CORRELATED SUCCESS - INVESTIGATE | "
                    f"{event['timestamp'].isoformat()} | "
                    f"{event['source_ip']} | {event['username']}"
                )
        else:
            print("  No matching successful login found.")

    print("\nLOG DATA QUALITY")
    print("-" * 65)

    for name, count in results["quality"].items():
        print(f"{name.replace('_', ' ').title()}: {count}")


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Detect distributed SSH brute-force patterns "
            "targeting individual usernames from multiple source IPs."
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
