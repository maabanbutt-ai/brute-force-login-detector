"""Tests for detector.py. Run with: python -m unittest -v"""

import io
import unittest
from contextlib import redirect_stdout
from datetime import datetime

from detector import (
    FailedLogin,
    count_by_ip,
    find_incidents,
    format_report,
    main,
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


def failures_at(ip, times):
    return [FailedLogin(t, "root", ip) for t in times]


class TestFindIncidents(unittest.TestCase):
    def flagged_ips(self, failures, **rule):
        return [incident.ip for incident in find_incidents(failures, **rule)]

    def test_five_quick_failures_are_flagged(self):
        failures = failures_at("203.0.113.1", [at(0), at(1), at(2), at(3), at(4)])
        self.assertEqual(self.flagged_ips(failures), ["203.0.113.1"])

    def test_four_quick_failures_are_not_flagged(self):
        failures = failures_at("203.0.113.1", [at(0), at(1), at(2), at(3)])
        self.assertEqual(self.flagged_ips(failures), [])

    def test_five_failures_spread_out_are_not_flagged(self):
        # 5 failures, 3 minutes apart: never 5 inside one 10-minute window
        failures = failures_at("203.0.113.1", [at(0), at(3), at(6), at(9), at(12)])
        self.assertEqual(self.flagged_ips(failures), [])

    def test_window_edge(self):
        # First to last just under 10 minutes -> flagged
        inside = failures_at("203.0.113.1", [at(0), at(2), at(4), at(6), at(9, 59)])
        self.assertEqual(self.flagged_ips(inside), ["203.0.113.1"])
        # First to last exactly 10 minutes -> two different windows -> not flagged
        edge = failures_at("203.0.113.1", [at(0), at(2), at(4), at(6), at(10)])
        self.assertEqual(self.flagged_ips(edge), [])

    def test_burst_in_middle_of_slow_failures(self):
        slow = [at(0), at(20), at(40)]
        burst = [at(50, s) for s in (0, 10, 20, 30, 40)]
        failures = failures_at("203.0.113.1", slow + burst)
        incidents = find_incidents(failures)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].peak_count, 5)
        self.assertEqual(incidents[0].peak_start, at(50, 0))
        self.assertEqual(len(incidents[0].failures), 8)

    def test_out_of_order_lines_still_work(self):
        failures = failures_at("203.0.113.1", [at(4), at(0), at(3), at(1), at(2)])
        self.assertEqual(self.flagged_ips(failures), ["203.0.113.1"])

    def test_ips_are_judged_separately(self):
        failures = (failures_at("203.0.113.1", [at(0), at(1), at(2)])
                    + failures_at("203.0.113.2", [at(0), at(1), at(2)]))
        self.assertEqual(self.flagged_ips(failures), [])

    def test_custom_threshold_and_window(self):
        failures = failures_at("203.0.113.1", [at(0), at(3), at(6)])
        self.assertEqual(self.flagged_ips(failures, threshold=3, window_minutes=10),
                         ["203.0.113.1"])
        self.assertEqual(self.flagged_ips(failures, threshold=3, window_minutes=5), [])

    def test_sample_log_flags_attacker_only(self):
        failures = read_failed_logins("sample_auth.log", year=2026)
        incidents = find_incidents(failures)
        self.assertEqual([i.ip for i in incidents], ["203.0.113.66"])
        self.assertEqual(incidents[0].peak_count, 20)

    def test_slow_mistyper_emma_is_not_flagged(self):
        failures = read_failed_logins("sample_auth.log", year=2026)
        self.assertNotIn("198.51.100.77", [i.ip for i in find_incidents(failures)])


class TestReport(unittest.TestCase):
    def setUp(self):
        failures = read_failed_logins("sample_auth.log", year=2026)
        self.failures = failures
        self.report = format_report(find_incidents(failures), total_failures=len(failures),
                                    total_ips=2, log_name="sample_auth.log")
        self.lines = self.report.splitlines()

    def test_report_names_attacker_but_not_emma(self):
        self.assertIn("203.0.113.66", self.report)
        self.assertNotIn("198.51.100.77", self.report)

    def test_report_has_clear_title(self):
        self.assertIn("BRUTE-FORCE LOGIN REPORT  -  sample_auth.log", self.lines[1])
        self.assertTrue(self.lines[0].startswith("====="))
        self.assertTrue(self.lines[2].startswith("====="))

    def test_one_line_summary(self):
        summaries = [line for line in self.lines if line.startswith("SUMMARY:")]
        self.assertEqual(summaries, [
            "SUMMARY: 1 IP address flagged (2 IPs had failed logins, 26 in total).",
        ])

    def test_summary_wording_for_none_and_many(self):
        self.assertIn("SUMMARY: No IP addresses flagged",
                      format_report([], total_failures=3, total_ips=1))
        two = find_incidents(self.failures, threshold=1)
        self.assertIn("SUMMARY: 2 IP addresses flagged",
                      format_report(two, total_failures=26, total_ips=2))

    def test_report_shows_key_facts(self):
        row = next(line for line in self.lines if line.strip().startswith("203.0.113.66 "))
        self.assertEqual(row.split(), ["203.0.113.66", "20", "20",
                                       "07", "Dec", "14:21:04",    # first seen
                                       "07", "Dec", "14:23:29",    # last seen
                                       "2m", "25s"])               # how long it lasted
        self.assertIn("root (5)", self.report)                     # most-tried username

    def test_table_columns_line_up(self):
        # Every row of the table starts each column at the same position.
        report = format_report(find_incidents(self.failures, threshold=1),
                               total_failures=26, total_ips=2)
        lines = report.splitlines()
        start = lines.index("FLAGGED IP ADDRESSES") + 1
        header, divider, *rows = lines[start:start + 4]
        for column in ("Failures", "First seen", "Last seen"):
            position = header.index(column)
            self.assertEqual(divider[position], "-")
            self.assertEqual(divider[position - 1], " ")
        # Right-aligned columns end at the same place in every row.
        for row in rows:
            self.assertEqual(len(row), len(header))

    def test_no_line_is_wider_than_the_title_bar(self):
        report = format_report(find_incidents(self.failures, threshold=1),
                               total_failures=26, total_ips=2, log_name="sample_auth.log")
        for line in report.splitlines():
            self.assertLessEqual(len(line), 78, line)

    def test_usernames_are_never_split_across_lines(self):
        # A split entry would leave "guest" on one line and "(1)" on the next.
        for line in self.lines:
            self.assertFalse(line.lstrip().startswith("("), line)

    def test_report_states_the_rule(self):
        self.assertIn("5 or more failed logins from one IP within 10 minutes", self.report)

    def test_report_with_nothing_flagged(self):
        report = format_report([], total_failures=3)
        self.assertIn("No IP addresses flagged", report)
        self.assertIn("No suspicious activity", report)

    def test_main_prints_report(self):
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = main(["sample_auth.log"])
        self.assertEqual(exit_code, 0)
        self.assertIn("203.0.113.66", output.getvalue())

    def test_main_with_custom_rule(self):
        # With a threshold of 30, not even the attacker (20) is flagged.
        output = io.StringIO()
        with redirect_stdout(output):
            main(["sample_auth.log", "--threshold", "30"])
        self.assertIn("SUMMARY: No IP addresses flagged", output.getvalue())

    def test_main_missing_file(self):
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = main(["no_such_file.log"])
        self.assertEqual(exit_code, 1)
        self.assertIn("Could not read", output.getvalue())


if __name__ == "__main__":
    unittest.main()
