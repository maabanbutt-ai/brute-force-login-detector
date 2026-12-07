"""Brute-force login detector: reads a Linux SSH auth log and flags suspicious IPs."""

import re
from collections import Counter
from datetime import datetime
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
