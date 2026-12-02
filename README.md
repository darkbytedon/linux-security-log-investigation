# Linux Security Log Investigation

A practical cybersecurity investigation portfolio documenting Linux authentication events, privileged activity, system logs, login sessions, and security event analysis using Ubuntu on WSL2.

## Project Overview

This repository contains hands-on Linux security investigations completed as part of a 60-day cybersecurity learning programme.

The investigations demonstrate how security analysts can use Linux command-line tools and system logs to identify activity, investigate suspicious events, correlate evidence, and document findings.

## Investigations

### Day 11 – Linux Security Log Investigation

**Report:** [SECURITY-LOG-REPORT.md](SECURITY-LOG-REPORT.md)

Topics covered:
- Linux authentication logs
- Sudo command activity
- Privileged sessions
- System journal investigation
- Service warnings and log interpretation

### Day 23 – Linux Log Analysis and Security Event Investigation

**Report:** [DAY23-LINUX-LOG-ANALYSIS.md](DAY23-LINUX-LOG-ANALYSIS.md)

Topics covered:
- Authentication failure analysis
- Successful privileged activity investigation
- SSH authentication log review
- Login accounting investigation
- Terminal session and process correlation
- System journal error investigation
- Evidence preservation and application cleanup

**Supporting evidence:**
- [Authentication findings](evidence/day23-authentication-findings.txt)
- [Journal findings](evidence/day23-journal-findings.txt)
- [Session findings](evidence/day23-session-findings.txt)
- [Cleanup verification](evidence/day23-cleanup-verification.txt)

## Tools and Technologies

- Ubuntu Linux on WSL2
- Bash
- `grep`
- `journalctl`
- `systemctl`
- `ps`
- `ss`
- `who`
- `w`
- `lslogins`
- `pgrep`
- Git and GitHub

## Skills Demonstrated

- Linux log analysis
- Authentication monitoring
- Privileged activity investigation
- Process and session investigation
- Security event correlation
- Evidence collection and documentation
- Security findings and limitations reporting

## Environment and Scope

These investigations were conducted in a local Ubuntu WSL2 training environment.

Findings are limited to the available system logs, retained records, and observed environment. Missing log entries are not treated as proof that an event never occurred.

All security testing was conducted in an authorised local learning environment.

## Author

**Cybersecurity Learning Portfolio**

GitHub: [@darkbytedon](https://github.com/darkbytedon)

---

*Hands-on cybersecurity learning through investigation, practical exercises, evidence collection, and technical documentation.*
