"""Tests for detector.py. Run with: python -m unittest -v"""

import unittest
from datetime import datetime

from detector import (
    FailedLogin,
    count_by_ip,
    parse_failed_logins,
    read_failed_logins,
)


def at(minute, second=0):
    """Handy helper: a time on 7 Dec 2026 at 14:mm:ss."""
    return datetime(2026, 12, 7, 14, minute, second)


class TestParseFailedLogins(unittest.TestCase):
    def test_normal_failed_password_line(self):
        line = ("Dec  7 14:21:04 webserver01 sshd[20578]: Failed password for root "
                "from 203.0.113.66 port 53491 ssh2")
        result = parse_failed_logins([line], year=2026)
        self.assertEqual(result, [
            FailedLogin(datetime(2026, 12, 7, 14, 21, 4), "root", "203.0.113.66"),
        ])

    def test_invalid_user_line(self):
        line = ("Dec  7 14:21:11 webserver01 sshd[20598]: Failed password for invalid "
                "user admin from 203.0.113.66 port 45216 ssh2")
        result = parse_failed_logins([line], year=2026)
        self.assertEqual(result, [
            FailedLogin(datetime(2026, 12, 7, 14, 21, 11), "admin", "203.0.113.66"),
        ])

    def test_other_lines_are_ignored(self):
        lines = [
            "Dec  7 09:02:33 webserver01 sshd[20999]: Accepted password for emma "
            "from 198.51.100.77 port 53185 ssh2",
            "Dec  7 14:21:11 webserver01 sshd[20598]: Invalid user admin "
            "from 203.0.113.66 port 45216",
            "Dec  7 06:00:00 webserver01 CRON[20288]: pam_unix(cron:session): "
            "session opened for user root(uid=0) by (uid=0)",
            "",
        ]
        self.assertEqual(parse_failed_logins(lines, year=2026), [])

    def test_year_defaults_to_current_year(self):
        line = ("Dec  7 14:21:04 webserver01 sshd[1]: Failed password for root "
                "from 203.0.113.66 port 1 ssh2")
        result = parse_failed_logins([line])
        self.assertEqual(result[0].time.year, datetime.now().year)


class TestSampleLog(unittest.TestCase):
    def setUp(self):
        self.failures = read_failed_logins("sample_auth.log", year=2026)

    def test_total_number_of_failures(self):
        # 20 from the attacker + 6 typos from emma
        self.assertEqual(len(self.failures), 26)

    def test_attacker_failures(self):
        attacker = [f for f in self.failures if f.ip == "203.0.113.66"]
        self.assertEqual(len(attacker), 20)
        self.assertEqual(attacker[0].time, datetime(2026, 12, 7, 14, 21, 4))
        self.assertEqual(attacker[-1].time, datetime(2026, 12, 7, 14, 23, 29))

    def test_emma_failures(self):
        emma = [f for f in self.failures if f.ip == "198.51.100.77"]
        self.assertEqual(len(emma), 6)
        self.assertTrue(all(f.user == "emma" for f in emma))

    def test_no_other_ips(self):
        ips = {f.ip for f in self.failures}
        self.assertEqual(ips, {"203.0.113.66", "198.51.100.77"})


class TestCountByIp(unittest.TestCase):
    def test_empty_list(self):
        self.assertEqual(count_by_ip([]), {})

    def test_counts_each_ip(self):
        failures = [
            FailedLogin(at(0), "root", "203.0.113.1"),
            FailedLogin(at(1), "admin", "203.0.113.1"),
            FailedLogin(at(2), "bob", "192.0.2.5"),
        ]
        self.assertEqual(count_by_ip(failures), {"203.0.113.1": 2, "192.0.2.5": 1})

    def test_sample_log_counts(self):
        failures = read_failed_logins("sample_auth.log", year=2026)
        self.assertEqual(count_by_ip(failures),
                         {"203.0.113.66": 20, "198.51.100.77": 6})


if __name__ == "__main__":
    unittest.main()
