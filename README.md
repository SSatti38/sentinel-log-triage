# Sentinel Log Triage

First-pass triage for auth/syslog-style logs — the checks a SOC analyst runs first, in one command.

## What it flags
Failed and successful logins by IP and user, invalid-user probing, and sudo commands. It raises alerts for brute-force patterns (5+ / 10+ failures from one IP) and the critical case: failures followed by a successful login from the same IP.

## How to use
```bash
python3 sentinel_log_triage.py auth.log
python3 sentinel_log_triage.py auth.log --format markdown
python3 sentinel_log_triage.py auth.log --format json -o report.json
cat /var/log/auth.log | python3 sentinel_log_triage.py
```

No dependencies beyond Python 3.

More projects & skills: https://github.com/SSatti38
Portfolio: https://ssatti38.github.io/Salahuddin-Satti-Portfolio-IT/
