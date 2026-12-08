import argparse
import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


THRESHOLD = 5
WINDOW = timedelta(minutes=5)

DEFAULT_LOG = (
    Path(__file__).resolve().parent.parent
    / "sample-data"
    / "sample_auth.log"
)

PATTERN = re.compile(
    r"^(\S+).*Failed password for "
    r"(?:invalid user )?(\S+) from (\S+) port"
)


def find_threshold_window(events):
    """Find the first window containing at least THRESHOLD events."""

    events = sorted(events, key=lambda event: event[0])

    right = 0

    for left in range(len(events)):
        window_end = events[left][0] + WINDOW

        while (
            right < len(events)
            and events[right][0] <= window_end
        ):
            right += 1

        matching_events = events[left:right]

        if len(matching_events) >= THRESHOLD:
            return (
                events[left][0],
                window_end,
                matching_events
            )

    return None


def analyse_log(log_path):
    failed_attempts = defaultdict(list)
    ip_attempts = defaultdict(list)

    invalid_ip_count = 0
    invalid_timestamp_count = 0
    unparsed_failure_count = 0

    with open(log_path, "r", encoding="utf-8") as log:

        for line in log:
            match = PATTERN.search(line)

            if not match:
                if "Failed password" in line:
                    unparsed_failure_count += 1
                continue

            timestamp_text, username, source_ip = match.groups()

            try:
                timestamp = datetime.fromisoformat(timestamp_text)

                if timestamp.tzinfo is None:
                    raise ValueError("Timezone information missing")

            except ValueError:
                invalid_timestamp_count += 1
                continue

            try:
                source_ip = str(ipaddress.ip_address(source_ip))

            except ValueError:
                invalid_ip_count += 1
                continue

            timestamp = timestamp.astimezone(timezone.utc)

            # Username-based tracking
            failed_attempts[username].append(
                (timestamp, username)
            )

            # Source IP-based tracking
            ip_attempts[source_ip].append(
                (timestamp, username)
            )

    print("\nUSERNAME-BASED SSH FAILURE ANALYSIS")
    print("-----------------------------------")

    for username, events in failed_attempts.items():

        result = find_threshold_window(events)

        if result:
            start, end, matching_events = result

            print(f"ALERT: {username}")
            print(f"Failures within five minutes: {len(matching_events)}")
            print(f"Window starts: {start}")
            print(f"Window ends:   {end}")

        else:
            print(f"NORMAL: {username}")
            print(f"Total failed attempts: {len(events)}")

        print("-" * 40)

    print("\nSOURCE IP-BASED SSH FAILURE ANALYSIS")
    print("-----------------------------------")

    for source_ip, events in ip_attempts.items():

        result = find_threshold_window(events)

        if result:
            start, end, matching_events = result

            usernames = Counter(
                username
                for timestamp, username in matching_events
            )

            if len(usernames) > 1:
                pattern_type = "MULTI-ACCOUNT TARGETING"
            else:
                pattern_type = "SINGLE-ACCOUNT TARGETING"

            print(f"ALERT: {source_ip}")
            print(f"Pattern: {pattern_type}")
            print(f"Failures within five minutes: {len(matching_events)}")
            print(f"Unique usernames targeted: {len(usernames)}")
            print(f"Window starts: {start}")
            print(f"Window ends:   {end}")
            print("Targeted usernames:")

            for username, count in usernames.items():
                print(f"  {username}: {count}")

        else:
            print(f"NORMAL: {source_ip}")
            print(f"Total failed attempts: {len(events)}")

        print("-" * 40)

    print("\nLOG DATA QUALITY")
    print("----------------")
    print(f"Invalid source IP entries: {invalid_ip_count}")
    print(f"Invalid timestamps: {invalid_timestamp_count}")
    print(f"Unparsed failure records: {unparsed_failure_count}")


def main():
    parser = argparse.ArgumentParser(
        description="SSH authentication failure analyser"
    )

    parser.add_argument(
        "log_file",
        nargs="?",
        type=Path,
        default=DEFAULT_LOG,
        help="Path to the authentication log file"
    )

    args = parser.parse_args()

    if not args.log_file.is_file():
        parser.error(f"Log file not found: {args.log_file}")

    analyse_log(args.log_file)


if __name__ == "__main__":
    main()
