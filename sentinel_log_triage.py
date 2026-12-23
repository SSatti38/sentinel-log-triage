#!/usr/bin/env python3
"""Sentinel Log Triage v1 — first-pass triage for auth/syslog-style logs.

Reads a log file (or stdin), groups the events a SOC analyst checks first —
failed/successful logins, sudo use, invalid users — ranks source IPs and
users, flags brute-force patterns, and prints a ticket-ready summary
(text, Markdown, or JSON). No dependencies beyond Python 3.
"""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)", re.I)
ACCEPTED_RE = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+)", re.I)
INVALID_RE = re.compile(r"Invalid user (\S+) from (\S+)", re.I)
SUDO_RE = re.compile(r"sudo:.*?(?:USER=(\S+))?.*?COMMAND=(.+)$", re.I)
GENERIC_FAIL_RE = re.compile(r"\b(failed|failure|denied|authentication error)\b", re.I)


def valid_ip(ip):
    parts = ip.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def triage(lines):
    failed_by_ip, failed_by_user = Counter(), Counter()
    accepted_by_ip, accepted_by_user = Counter(), Counter()
    invalid_users, sudo_commands = Counter(), Counter()
    fail_then_success = set()
    total = generic_failures = 0

    for line in lines:
        if not line.strip():
            continue
        total += 1
        m = FAILED_RE.search(line)
        if m and valid_ip(m.group(2)):
            failed_by_user[m.group(1)] += 1
            failed_by_ip[m.group(2)] += 1
            continue
        m = ACCEPTED_RE.search(line)
        if m and valid_ip(m.group(2)):
            accepted_by_user[m.group(1)] += 1
            accepted_by_ip[m.group(2)] += 1
            if failed_by_ip[m.group(2)]:
                fail_then_success.add(m.group(2))
            continue
        m = INVALID_RE.search(line)
        if m:
            invalid_users[m.group(1)] += 1
            if valid_ip(m.group(2)):
                failed_by_ip[m.group(2)] += 1
            continue
        m = SUDO_RE.search(line)
        if m:
            sudo_commands[m.group(2).strip()] += 1
            continue
        if GENERIC_FAIL_RE.search(line):
            generic_failures += 1

    alerts = []
    for ip, count in failed_by_ip.most_common():
        if count >= 10:
            alerts.append(f"HIGH: {count} failed logins from {ip} — possible brute force")
        elif count >= 5:
            alerts.append(f"MEDIUM: {count} failed logins from {ip}")
    for ip in sorted(fail_then_success):
        alerts.append(
            f"CRITICAL: {ip} had {failed_by_ip[ip]} failures then a successful login — verify this was legitimate"
        )
    for user, count in invalid_users.most_common(3):
        if count >= 3:
            alerts.append(f"MEDIUM: invalid user '{user}' probed {count} times")

    return {
        "total_lines": total,
        "failed_logins": sum(failed_by_ip.values()),
        "successful_logins": sum(accepted_by_ip.values()),
        "generic_failures": generic_failures,
        "top_failed_ips": failed_by_ip.most_common(5),
        "top_failed_users": failed_by_user.most_common(5),
        "top_successful_ips": accepted_by_ip.most_common(5),
        "invalid_users": invalid_users.most_common(5),
        "sudo_commands": sudo_commands.most_common(5),
        "alerts": alerts,
    }


def render_text(r):
    out = [
        "Sentinel Log Triage — summary",
        f"Lines analysed: {r['total_lines']}  |  Failed logins: {r['failed_logins']}  |  "
        f"Successful: {r['successful_logins']}  |  Other failures: {r['generic_failures']}",
        "",
        "Alerts:" if r["alerts"] else "Alerts: none above threshold",
    ]
    out += [f"  - {a}" for a in r["alerts"]]
    for title, key in [
        ("Top failed-login IPs", "top_failed_ips"),
        ("Top failed-login users", "top_failed_users"),
        ("Successful-login IPs", "top_successful_ips"),
        ("Invalid users probed", "invalid_users"),
        ("Sudo commands", "sudo_commands"),
    ]:
        if r[key]:
            out += ["", title + ":"]
            out += [f"  {name}: {count}" for name, count in r[key]]
    return "\n".join(out)


def render_markdown(r):
    lines = [
        "## Sentinel Log Triage",
        "",
        f"- Lines analysed: **{r['total_lines']}**",
        f"- Failed logins: **{r['failed_logins']}** | Successful: **{r['successful_logins']}**",
        "",
        "### Alerts",
    ]
    lines += [f"- {a}" for a in r["alerts"]] or ["- None above threshold"]
    if r["top_failed_ips"]:
        lines += ["", "### Top failed-login IPs", "", "| IP | Failures |", "|---|---|"]
        lines += [f"| {ip} | {c} |" for ip, c in r["top_failed_ips"]]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="First-pass triage for auth/syslog-style logs.")
    ap.add_argument("file", nargs="?", help="Log file to analyse (default: stdin)")
    ap.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    ap.add_argument("-o", "--output", help="Write report to this file instead of stdout")
    args = ap.parse_args()

    if args.file:
        with open(args.file, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    else:
        lines = sys.stdin.readlines()

    report = triage(lines)
    if args.format == "json":
        text = json.dumps(report, indent=2)
    elif args.format == "markdown":
        text = render_markdown(report)
    else:
        text = render_text(report)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)


if __name__ == "__main__":
    main()
