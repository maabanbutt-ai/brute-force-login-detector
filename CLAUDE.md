# Brute-Force Login Detector

Command-line Python tool that reads a Linux SSH auth log and flags IPs with too many failed logins in a short time.

## Rules
- Python standard library only — no pip packages.
- A "failed login" means a `Failed password` line only (including "for invalid user X").
- Default rule: 5 or more failures from one IP within any 10-minute sliding window. `--threshold` and `--window` can change it.
- Timestamps are classic syslog style (`Dec  7 14:21:04`), with no year; assume the current year.
- Output is plain text on screen only.
- Not doing: Windows event logs, live monitoring, blocking IPs, sending alerts.

## Files
- `sample_auth.log` — fake test log (example IP ranges only: 192.0.2.x, 198.51.100.x, 203.0.113.x).
  - `203.0.113.66` — attacker: 20 failures in about 2.5 minutes → **must be flagged**.
  - `198.51.100.77` (user `emma`) — 6 typos, 24 minutes apart, over 2 hours → **must NOT be flagged**.
  - Everyone else logs in successfully.
- Planned: `SPEC.md`, `detector.py`, `test_detector.py`.

## Commands
- Run: `python detector.py sample_auth.log`
- Test: `python -m unittest -v`
