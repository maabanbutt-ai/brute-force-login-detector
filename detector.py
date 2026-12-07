"""Brute-force login detector: reads a Linux SSH auth log and flags suspicious IPs."""

import re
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
