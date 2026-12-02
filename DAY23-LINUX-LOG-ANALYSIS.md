# Day 23: Linux Log Analysis and Security Event Investigation

**Researcher:** Donald Victor Muchura
**Assessment date:** 2 December 2026
**Environment:** Ubuntu 26.04 WSL2
**Hostname:** dondada
**Investigation type:** Linux system and authentication log analysis

## 1. Objectives

- Identify important Linux log sources.
- Investigate authentication events.
- Examine failed authentication attempts.
- Identify successful privileged commands.
- Investigate login and logout activity.
- Examine terminal sessions and processes.
- Distinguish normal activity from potentially suspicious events.
- Document evidence and investigation limitations.

## 2. Log Sources Identified

The following files were identified under /var/log:

| Log source | Observed size | Purpose |
|---|---:|---|
| auth.log | 22 KB | Authentication and privilege events |
| syslog | 387 KB | General system events |
| kern.log | 5.2 KB | Kernel events |
| dmesg | 92 KB | Kernel messages |
| wtmp | 2.7 KB | Login-session accounting |
| btmp | 0 bytes | Failed-login accounting |

The system also contained rotated authentication, system and kernel logs.

## 3. Tools and Commands Used

The investigation used:

- journalctl
- grep
- tail
- lslogins
- who
- w
- ps
- readlink
- sudo

Examples:

`sudo journalctl --list-boots`

`sudo journalctl -b -p err --no-pager -n 30`

`sudo grep -Ein 'authentication failure|failed password|invalid user' /var/log/auth.log`

`sudo grep -E 'sudo: .*COMMAND=' /var/log/auth.log`

`sudo grep -E 'session (opened|closed)' /var/log/auth.log`

`sudo lslogins --last`

`sudo lslogins --failed`

## 4. Authentication Event Findings

One failed sudo authentication event was recorded on 2 December 2026.

Observed timestamps:

- 10:28:51 EAT: PAM conversation failed.
- 10:28:52 EAT: PAM could not identify the password for dondon.

Subsequent successful sudo sessions were recorded.

The available evidence is consistent with an unsuccessful local sudo password prompt followed by successful privileged commands.

This event was not classified as an external attack.

## 5. Successful Privileged Activity

The authentication log contained sudo command records associated with dondon.

Examples included:

- `journalctl --list-boots`
- `journalctl -b -p err --no-pager -n 30`
- `test -f /var/log/auth.log`
- `tail -n 30 /var/log/auth.log`
- Authentication log filtering using grep.

These activities were consistent with the ongoing local security investigation.

## 6. Scheduled Root Activity

Recurring CRON session events were observed.

Examples included:

- 1 December 2026 at 23:17 EAT.
- 2 December 2026 at 00:17 EAT.
- 2 December 2026 at 09:17 EAT.
- 2 December 2026 at 10:17 EAT.

The entries showed root sessions opening and closing.

Their regular timing is consistent with scheduled task activity. The session records alone do not establish which specific scheduled tasks executed.

## 7. SSH Authentication Investigation

An initial broad search matched the sudo record containing the SSH search command itself.

This was identified as a false positive.

A more precise search using an sshd process identifier pattern returned no matching events.

No matching SSH failed-password, accepted-password, accepted-public-key or invalid-user events were identified in the reviewed authentication log.

This does not prove that SSH activity never occurred outside the reviewed log source or retention period.

## 8. Login Accounting Investigation

The following observations were recorded:

- `/var/log/wtmp` existed and was approximately 2.7 KB.
- `/var/log/btmp` existed but was empty.
- `/var/log/wtmp.db` was absent.
- Traditional `last` and `lastb` commands were unavailable.
- The `wtmpdb` packages were not installed.
- `utmpdump` was unavailable.

The `lslogins --last` output displayed account names but no last-login details.

The `lslogins --failed` output displayed no failed-login details.

An empty btmp file does not prove that no failed authentication attempts occurred. The failed sudo event found in auth.log demonstrates why multiple log sources must be correlated.

## 9. Terminal Session Correlation

The current terminal was identified as:

`/dev/pts/0`

A separate terminal was recorded:

`/dev/pts/1`

Process inspection identified:

| Process | PID | Parent PID | Command |
|---|---:|---:|---|
| Login process | 368 | 2 | login - |
| Bash process | 472 | 368 | -bash |

The Bash process was associated with `/dev/pts/1`.

Its standard input resolved to:

`/dev/pts/1`

The process started on 29 November 2026.

The login-accounting entry displayed 26 November 2026, and the `w` output reported approximately five days of inactivity.

The difference between the accounting timestamp and process start time indicates inconsistent or stale session-accounting information in the WSL environment.

The process was not terminated during this investigation.

## 10. System Error Investigation

The system journal contained WSL networking errors.

Observed messages included:

- `connect() failed: 101`
- `getaddrinfo() failed: -3`
- Chrony network-unreachable errors.

These messages indicate network connectivity or name-resolution problems.

They were not treated as proof of malicious activity.

## 11. Investigation Conclusions

The supplied evidence established:

- One failed local sudo authentication prompt.
- Subsequent successful sudo activity.
- Recurring root CRON sessions.
- No matching SSH authentication events in the reviewed log.
- No failed-login accounting records displayed.
- A separate live Bash terminal session.
- WSL networking and DNS errors.
- Inconsistent WSL login-accounting timestamps.

No confirmed external compromise was identified in the evidence examined.

## 12. Limitations

- The environment is Ubuntu running under WSL2.
- Available login-accounting records were incomplete or inconsistent.
- Traditional last and lastb utilities were unavailable.
- The wtmp database replacement was not installed.
- SSH authentication records were not present in the reviewed log.
- The investigation covered available local logs rather than a complete forensic image.
- Absence of recorded events does not establish absence of activity.

## 13. Security Analyst Learning Outcomes

This investigation provided practical experience in:

- Linux log discovery.
- Authentication event filtering.
- Privileged command auditing.
- Session activity analysis.
- Process and terminal correlation.
- Identifying false-positive search results.
- Interpreting missing or incomplete logging evidence.
- Distinguishing system errors from confirmed security incidents.

## 14. Final Assessment

Day 23 demonstrated how Linux logs can help analysts reconstruct system activity and investigate authentication events.

The investigation emphasized the importance of correlating authentication logs, system journals, login accounting and process information.

A security conclusion must be based on available evidence and its limitations, rather than assuming that every error or failed login represents an attack.

---

**Programme:** 60 Days of Cybersecurity Learning
**Project:** Day 23 Linux Log Analysis and Security Event Investigation

## 15. Evidence Artifacts

The following command outputs were captured during the investigation:

| Evidence file | Description |
|---|---|
| `evidence/day23-journal-findings.txt` | Boot history and system errors |
| `evidence/day23-authentication-findings.txt` | Authentication failures, sudo activity, sessions and SSH investigation |
| `evidence/day23-session-findings.txt` | Login accounting, terminal sessions and process investigation |
| `evidence/day23-cleanup-verification.txt` | Verification of vulnerable demo process and port cleanup |

The evidence files preserve the observed command output from 2 December 2026.

The findings are limited to the available WSL2 environment and its retained log records.


## 16. Post-investigation Application Cleanup

After identifying previously opened terminal windows running the SQL Injection and Reflected XSS vulnerable demonstrations, the applications were stopped.

Cleanup verification was captured on 2 December 2026 at 12:20:55 EAT.

Results:
- No matching `python.*vulnerable-demo/app.py` processes remained.
- No TCP listener was found on port 5002.
- No TCP listener was found on port 5003.

The cleanup was verified using `pgrep` and `ss`.

Evidence:

`evidence/day23-cleanup-verification.txt`

This verification covers the identified vulnerable demonstrations and their respective ports, not every possible running application.
