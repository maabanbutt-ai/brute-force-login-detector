"""Brute-force login detector: reads a Linux SSH auth log and flags suspicious IPs."""

import argparse
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import NamedTuple


class FailedLogin(NamedTuple):
    time: datetime
    user: str
    ip: str


# Matches e.g.
#   Dec  7 14:21:04 host sshd[1]: Failed password for root from 203.0.113.66 port 1 ssh2
#   Dec  7 14:21:11 host sshd[1]: Failed password for invalid user admin from 203.0.113.66 ...
FAILED_LINE = re.compile(
    r"^(?P<stamp>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) .*?"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port"
)


def parse_failed_logins(lines, year=None):
    """Return a FailedLogin for every 'Failed password' line in `lines`."""
    if year is None:
        year = datetime.now().year
    failures = []
    for line in lines:
        match = FAILED_LINE.search(line)
        if not match:
            continue
        # Syslog pads single-digit days with an extra space; squash it.
        stamp = " ".join(match.group("stamp").split())
        time = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
        failures.append(FailedLogin(time, match.group("user"), match.group("ip")))
    return failures


def read_failed_logins(path, year=None):
    """Open the log file at `path` and return its failed logins."""
    with open(path, encoding="utf-8", errors="replace") as log_file:
        return parse_failed_logins(log_file, year=year)


def count_by_ip(failures):
    """Return {ip: number of failed logins} for a list of FailedLogin."""
    return dict(Counter(f.ip for f in failures))


class Incident(NamedTuple):
    ip: str
    failures: list          # every failed login from this IP, oldest first
    peak_count: int         # most failures seen inside one window
    peak_start: datetime    # time of the first failure in that busiest window


def find_incidents(failures, threshold=5, window_minutes=10):
    """Flag each IP with `threshold` or more failures inside any sliding window.

    A window of 10 minutes starting at 14:00:00 covers up to 14:09:59,
    so two failures exactly 10 minutes apart are NOT in the same window.
    """
    window = timedelta(minutes=window_minutes)
    by_ip = defaultdict(list)
    for failure in failures:
        by_ip[failure.ip].append(failure)

    incidents = []
    for ip, ip_failures in by_ip.items():
        ip_failures.sort(key=lambda f: f.time)
        peak_count, peak_start = 0, None
        start = 0
        # Slide the window: for each failure (the window's end), move the
        # start forward until everything inside is less than `window` apart.
        for end, failure in enumerate(ip_failures):
            while failure.time - ip_failures[start].time >= window:
                start += 1
            in_window = end - start + 1
            if in_window > peak_count:
                peak_count, peak_start = in_window, ip_failures[start].time
        if peak_count >= threshold:
            incidents.append(Incident(ip, ip_failures, peak_count, peak_start))

    incidents.sort(key=lambda i: i.peak_start)
    return incidents


TIME_FORMAT = "%d %b %Y %H:%M:%S"


def _duration(delta):
    minutes, seconds = divmod(int(delta.total_seconds()), 60)
    return f"{minutes} min {seconds} s"


def format_report(incidents, total_failures, threshold=5, window_minutes=10):
    """Build the plain-text incident report."""
    lines = [
        "BRUTE-FORCE LOGIN REPORT",
        "=" * 60,
        f"Rule: {threshold} or more failed logins from one IP within "
        f"{window_minutes} minutes",
        f"Failed logins read:   {total_failures}",
        f"Suspicious IPs found: {len(incidents)}",
    ]
    if not incidents:
        lines += ["", "No suspicious activity found."]

    for number, incident in enumerate(incidents, start=1):
        first = incident.failures[0].time
        last = incident.failures[-1].time
        users = Counter(f.user for f in incident.failures).most_common()
        user_list = ", ".join(f"{name} ({count})" for name, count in users)
        lines += [
            "",
            f"INCIDENT {number}: {incident.ip}",
            "-" * 60,
            f"  Total:          {len(incident.failures)} failed logins",
            f"  First seen:     {first.strftime(TIME_FORMAT)}",
            f"  Last seen:      {last.strftime(TIME_FORMAT)}",
            f"  Lasted:         {_duration(last - first)}",
            f"  Busiest burst:  {incident.peak_count} failures within "
            f"{window_minutes} minutes, from {incident.peak_start.strftime(TIME_FORMAT)}",
            f"  Usernames tried ({len(users)}): {user_list}",
        ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Flag IPs with too many failed SSH logins in a short time.")
    parser.add_argument("logfile", help="path to an SSH auth log, e.g. sample_auth.log")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failures needed to flag an IP (default: 5)")
    parser.add_argument("--window", type=int, default=10,
                        help="window length in minutes (default: 10)")
    args = parser.parse_args(argv)

    try:
        failures = read_failed_logins(args.logfile)
    except OSError as error:
        print(f"Could not read {args.logfile}: {error.strerror}")
        return 1

    incidents = find_incidents(failures, args.threshold, args.window)
    print(format_report(incidents, len(failures), args.threshold, args.window))
    return 0


if __name__ == "__main__":
    sys.exit(main())
