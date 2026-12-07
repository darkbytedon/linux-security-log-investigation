# Linux Authentication Security Investigation

**Investigation date:** 7 December 2026
**Environment:** Ubuntu 26.04.1 LTS on WSL2
**Hostname:** dondada
**Analyst:** Independent Security Practitioner
**Investigation type:** Linux authentication and security log analysis
**Status:** Completed — no confirmed malicious authentication activity identified

---

## 1. Executive Summary

A Linux authentication log investigation was conducted on an Ubuntu WSL2 environment to identify potential failed authentication attempts, invalid usernames, suspicious login activity and unexpected privilege escalation indicators.

The investigation examined the system journal, `/var/log/auth.log`, login-session records, failed-login records, service availability and SSH exposure.

No matching authentication-failure or invalid-user events were identified in the available evidence examined.

Several recurring WSL connectivity errors were observed. These included network connectivity failures and DNS resolution failures. They were classified as operational issues rather than confirmed security incidents.

The investigation also identified expected scheduled root cron sessions and sudo activity associated with the analyst's own investigation commands.

**Overall assessment:** No confirmed malicious authentication activity was identified. This conclusion is limited to the available logs and telemetry in the inspected WSL2 environment.

## 2. Investigation Objectives

The objectives were to:

1. Review available Linux authentication and system log sources.
2. Identify relevant Linux authentication log sources.
3. Search for failed authentication attempts.
4. Identify invalid usernames and suspicious login patterns.
5. Examine sudo and privileged session activity.
6. Identify available login and SSH services.
7. Distinguish genuine security indicators from false positives.
8. Document findings and recommend improvements.

## 3. Scope and Environment

The investigation was limited to the analyst's own Ubuntu WSL2 environment.

| Item | Value |
|---|---|
| Operating system | Ubuntu 26.04.1 LTS |
| Environment | Windows Subsystem for Linux 2 |
| Hostname | dondada |
| Username | dondon |
| Investigation date | 7 December 2026 |
| Main authentication log | `/var/log/auth.log` |
| Journal source | systemd journal |

No external systems were tested. No unauthorised access attempts were performed.

## 4. Evidence Sources and Collection

The following sources and commands were examined:

| Evidence source | Purpose |
|---|---|
| `journalctl` | Review system events and security-related messages |
| `/var/log/auth.log` | Review authentication and privilege-use events |
| `/var/log/btmp` | Check available failed-login records |
| `/var/log/wtmp` | Identify available login-session history |
| `systemd-logind` | Check login-session management activity |
| `systemctl` | Identify relevant running services |
| `dpkg-query` | Verify SSH server package installation |
| `ss -tulpn` | Check for listening services on port 22 |
| `stat` | Record authentication log metadata |

### 4.1 Authentication log metadata

The final metadata inspection reported:

- File: `/var/log/auth.log`
- Size: 56,581 bytes
- Owner: `syslog`
- Group: `adm`
- Permissions: `0640`
- Creation time: 26 November 2026
- Last modification: 7 December 2026, 11:59:05 EAT

The `0640` permissions allow the owner to read and write, the group to read, and deny access to other users.

This is a restrictive access configuration for an authentication log.

### 4.2 Failed-login database

The following observations were recorded:

- `/var/log/btmp` existed and had a size of zero bytes.
- `/var/log/wtmp` existed and had a size of approximately 2.7 KB.
- The `lastb` command was unavailable.

An empty `btmp` file does not prove that no failed login attempts occurred. It only establishes that no failed-login records were stored in that file at the time of inspection.

## 5. Investigation and Analysis

### 5.1 General system journal

The recent system journal contained:

- Scheduled cron activity.
- Sudo session activity.
- WSL connectivity errors.
- WSL Pro service warnings.

The cron and sudo records were consistent with expected system activity and the analyst's own administrative commands.

### 5.2 Authentication failure searches

The investigation searched for indicators including:

- `authentication failure`
- `failed password`
- `invalid user`
- `user unknown`
- PAM authentication failure messages
- Failed SSH password attempts

The initial broad searches produced WSL connectivity errors and some sudo command-history matches.

A more specific search was then performed for recognisable authentication event formats:

`pam_unix(...:auth): authentication failure`

`FAILED LOGIN`

`Failed password for`

`Invalid user ... from`

The refined search returned no matching entries in the current `/var/log/auth.log`.

**Finding:** No matching authentication-failure events were identified in the inspected authentication log.

### 5.3 Sudo activity

The authentication log recorded sudo sessions opened by UID 1000 for root.

The associated commands included journal inspection, service checks and authentication-log searches performed during this investigation.

These records were consistent with the analyst's own activity.

**Finding:** No suspicious sudo activity was identified in the displayed records.

### 5.4 Scheduled cron activity

The authentication log contained regularly recurring root cron sessions.

The sessions showed PAM session opening and closing events at recurring hourly intervals.

**Finding:** The observed pattern was consistent with scheduled system activity. No malicious activity was established from these records.

### 5.5 Login-session management

The `systemd-logind` service was active and running.

However, the command:

`journalctl --since today -u systemd-logind --no-pager`

returned no entries.

**Finding:** No systemd-logind journal events were available for the queried date and time range. This is a telemetry limitation, not proof that no login sessions occurred.

### 5.6 SSH service assessment

The SSH server package check returned:

`openssh-server unknown ok not-installed`

A listening-socket check for port 22 returned no results.

**Finding:** The OpenSSH server package was not installed, and no listener matching port 22 was identified during the check.

SSH server authentication logs were therefore not an available source for this investigation.

### 5.7 WSL connectivity errors

The journal contained 14 matching WSL connectivity-related entries:

- 12 occurrences of `connect() failed: 101`
- 2 occurrences of `getaddrinfo() failed: -3`

The first error indicates a network-unreachable condition. The second indicates a name-resolution failure.

The recurring errors were consistent with the WSL connectivity and integration issues previously observed in this environment.

**Finding:** These entries were classified as operational connectivity and DNS issues. They did not independently establish malicious activity.

### 5.8 False-positive analysis

An initial broad search returned several lines containing words such as `failed password`, `invalid user` and `authentication failure`.

Inspection showed that these strings appeared inside sudo command records documenting previous grep searches.

They were not actual failed authentication events.

**Finding:** The broad search produced command-history false positives. A refined search using specific authentication message formats returned no matches.

This demonstrates why SOC analysts must validate the complete event and its context instead of treating every keyword match as a security incident.

## 6. Findings and Severity Assessment

| ID | Observation | Classification | Assessment |
|---|---|---|---|
| F-01 | No matching PAM authentication failures | Informational | No failure identified in inspected records |
| F-02 | OpenSSH server not installed | Telemetry limitation | SSH server authentication events were unavailable for examination |
| F-03 | No port 22 listener identified | Configuration observation | No SSH service listener was identified during the inspection |
| F-04 | Regular root cron sessions | Expected activity | No suspicious pattern established |
| F-05 | Sudo records match analyst commands | Expected activity | No suspicious privilege use identified |
| F-06 | Repeated WSL connectivity errors | Operational issue | Network and DNS troubleshooting may be required |
| F-07 | Empty btmp file | Evidence limitation | Does not establish absence of failed logins |
| F-08 | No systemd-logind entries today | Evidence limitation | No events available in queried journal range |
| F-09 | Broad grep matched sudo command history | False positive | Refined search returned no authentication-event matches |

**Overall severity:** No confirmed security incident identified.

This assessment does not establish that the environment is free from compromise. It reflects the evidence available and examined during this investigation.

## 7. Recommendations

1. Continue monitoring `/var/log/auth.log` for authentication failures and unusual sudo activity.
2. Preserve and review authentication logs regularly.
3. Verify that failed-login logging is configured and functioning as expected before relying on `/var/log/btmp`.
4. Investigate the recurring WSL connectivity and DNS errors separately.
5. Review privileged commands and scheduled root cron activity periodically.
6. If SSH access is required, deploy and configure the SSH service securely, restrict access appropriately and monitor authentication records.
7. Identify telemetry gaps that could affect centralised monitoring and incident investigation.
8. Avoid classifying keyword matches as incidents until the full event and surrounding context have been examined.

## 8. Investigation Limitations

- The assessment covered one Ubuntu WSL2 environment only.
- SSH server authentication telemetry was unavailable because OpenSSH server was not installed.
- The failed-login database was empty at inspection.
- `lastb` was unavailable.
- No systemd-logind journal entries were available for the queried date.
- The investigation did not include Windows host security logs, network firewall telemetry or external identity-provider logs.
- Searches were based on the available current authentication log and journal records.
- Absence of matching events does not prove that no unauthorised activity occurred.

## 9. Conclusion

This investigation identified no confirmed malicious authentication activity in the evidence examined.

The most notable events were recurring WSL connectivity and DNS errors, expected cron sessions, and sudo records associated with the analyst's own investigation.

The investigation also demonstrated the importance of identifying log sources, validating search results, recognising false positives and documenting telemetry limitations.

The findings highlight opportunities to improve log retention, centralised monitoring, authentication visibility and security event detection.

---

**Document type:** Technical Security Investigation Report
**Assessment domain:** Linux Authentication and Security Log Analysis
**Report status:** Completed
