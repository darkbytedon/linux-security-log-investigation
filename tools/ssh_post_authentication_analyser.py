
import argparse
import ipaddress
import re
from collections import Counter
from datetime import datetime


def parse_log_line(line):
    """Parse a journal entry in short-iso format."""

    pattern = (
        r'^(\S+)\s+'
        r'(\S+)\s+'
        r'([a-zA-Z0-9_-]+)'
        r'\[(\d+)\]:\s+'
        r'(.*)$'
    )

    match = re.match(pattern, line.strip())

    if not match:
        return None

    timestamp, hostname, process, pid, message = match.groups()

    try:
        timestamp = datetime.fromisoformat(timestamp)
    except ValueError:
        return None

    return {
        "timestamp": timestamp,
        "hostname": hostname,
        "process": process,
        "pid": int(pid),
        "message": message
    }


def classify_event(process, message):
    """Classify SSH, sudo and account-management events."""

    if process in ("sshd", "sshd-session"):

        if message.startswith(("Accepted password", "Accepted publickey")):
            return "SSH_SUCCESS"

        if message.startswith("Failed password"):
            return "SSH_FAILURE"

        if "session opened for user" in message:
            return "SSH_SESSION_OPEN"

        if "session closed for user" in message:
            return "SSH_SESSION_CLOSE"

    if process == "sudo":

        if "session opened for user" in message:
            return "SUDO_SESSION_OPEN"

        if "session closed for user" in message:
            return "SUDO_SESSION_CLOSE"

        if "COMMAND=" in message:
            return "SUDO_COMMAND"

    if process == "useradd" and "new user:" in message:
        return "ACCOUNT_CREATED"

    return "OTHER"


def extract_details(event_type, message):
    """Extract relevant usernames, addresses and command details."""

    details = {
        "username": None,
        "actor": None,
        "target_user": None,
        "source_ip": None,
        "command": None
    }

    if event_type in ("SSH_SUCCESS", "SSH_FAILURE"):

        username_match = re.search(
            r'for (?:invalid user )?(\S+?) from ',
            message
        )

        if username_match:
            details["username"] = username_match.group(1)

        ip_match = re.search(
            r'\bfrom\s+(\S+)',
            message
        )

        if ip_match:
            candidate = ip_match.group(1)

            try:
                details["source_ip"] = str(
                    ipaddress.ip_address(candidate)
                )
            except ValueError:
                pass

    elif event_type in (
        "SSH_SESSION_OPEN",
        "SSH_SESSION_CLOSE",
        "SUDO_SESSION_OPEN",
        "SUDO_SESSION_CLOSE"
    ):

        username_match = re.search(
            r'session (?:opened|closed) for user ([^\s(]+)',
            message
        )

        if username_match:
            details["username"] = username_match.group(1)

    elif event_type == "SUDO_COMMAND":

        sudo_match = re.search(
            r'^\s*(\S+)\s*:.*?USER=(\S+)\s*;\s*COMMAND=(.*)$',
            message
        )

        if sudo_match:
            details["actor"] = sudo_match.group(1)
            details["target_user"] = sudo_match.group(2)
            details["command"] = sudo_match.group(3).strip()

    elif event_type == "ACCOUNT_CREATED":

        account_match = re.search(
            r'name=([^,\s]+)',
            message
        )

        if account_match:
            details["username"] = account_match.group(1)

    return details


def analyse_log_file(filepath):
    """Read, classify and chronologically sort security events."""

    events = []

    with open(filepath, "r", encoding="utf-8") as log_file:

        for line in log_file:

            record = parse_log_line(line)

            if record is None:
                continue

            event_type = classify_event(
                record["process"],
                record["message"]
            )

            if event_type == "OTHER":
                continue

            record["event_type"] = event_type

            record.update(
                extract_details(
                    event_type,
                    record["message"]
                )
            )

            events.append(record)

    events.sort(key=lambda event: event["timestamp"])

    return events


def display_timeline(events):
    """Display the chronological security-event timeline."""

    print("\nSSH POST-AUTHENTICATION SECURITY TIMELINE")
    print("=" * 65)

    if not events:
        print("No recognised security events found.")
        return

    for event in events:

        print()
        print("Time:", event["timestamp"].isoformat())
        print("Event:", event["event_type"])
        print("Process:", event["process"])
        print("PID:", event["pid"])

        if event["username"]:
            print("Username:", event["username"])

        if event["source_ip"]:
            print("Source IP:", event["source_ip"])

        if event["actor"]:
            print("Sudo actor:", event["actor"])

        if event["target_user"]:
            print("Sudo target user:", event["target_user"])

        if event["command"]:
            print("Command:", event["command"])

    print("\n" + "=" * 65)
    print("EVENT SUMMARY")
    print("-" * 65)

    counts = Counter(
        event["event_type"] for event in events
    )

    for event_type, count in sorted(counts.items()):
        print(f"{event_type}: {count}")

    print("-" * 65)
    print("Total recognised events:", len(events))


def main():
    parser = argparse.ArgumentParser(
        description="Analyse SSH post-authentication security events."
    )

    parser.add_argument(
        "logfile",
        help="Path to the journal log file"
    )

    args = parser.parse_args()

    try:
        events = analyse_log_file(args.logfile)

    except FileNotFoundError:
        parser.error(f"Log file not found: {args.logfile}")

    except PermissionError:
        parser.error(f"Permission denied reading: {args.logfile}")

    display_timeline(events)


if __name__ == "__main__":
    main()
