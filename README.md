# Brute-Force Login Detector

Reads a server login log and tells you if someone is trying to break in by guessing passwords.

## Example output

This is the real output of `python detector.py sample_auth.log`:

```
==============================================================================
                 BRUTE-FORCE LOGIN REPORT  -  sample_auth.log
==============================================================================
SUMMARY: 1 IP address flagged (2 IPs had failed logins, 26 in total).
Rule:    5 or more failed logins from one IP within 10 minutes.

FLAGGED IP ADDRESSES
  IP address    Failures  In 10 min  First seen       Last seen        Lasted
  ------------  --------  ---------  ---------------  ---------------  ------
  203.0.113.66        20         20  07 Dec 14:21:04  07 Dec 14:23:29  2m 25s

USERNAMES TRIED (most tried first)
  203.0.113.66 (13 names): root (5), admin (3), test (2), oracle (1),
                           ubuntu (1), user (1), postgres (1), guest (1),
                           ftpuser (1), pi (1), support (1), git (1),
                           mysql (1)
==============================================================================
```

## How to run it

You only need Python 3 (tested with 3.11). Nothing else needs installing.

1. Open a terminal in the project folder.
2. Run the detector on the included `sample_auth.log`, a fake test log. It contains one attacker (`203.0.113.66`) who should be flagged, and one user who mistypes their password now and then (`198.51.100.77`) who should not:
   ```
   python detector.py sample_auth.log
   ```
3. Optionally, change the rule. For example, to flag 3 or more failures within 5 minutes:
   ```
   python detector.py sample_auth.log --threshold 3 --window 5
   ```
4. Run the tests:
   ```
   python -m unittest -v
   ```

**Input format:** a Linux SSH auth log (such as `/var/log/auth.log`) with classic syslog timestamps like `Dec  7 14:21:04`. Only `Failed password` lines are counted. The log has no year, so the current year is assumed.

## Security context

Detects brute-force attacks (MITRE ATT&CK technique T1110).

## Built with Claude Code

### What I decided
<!-- Fill in yourself -->

### What I tested
<!-- Fill in yourself -->

### What I changed
<!-- Fill in yourself -->
