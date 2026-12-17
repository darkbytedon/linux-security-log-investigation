# Incident Response and Evidence Preservation Report

## 1. Executive Summary

A controlled incident-response and evidence-preservation exercise was conducted on an Ubuntu environment running under Windows Subsystem for Linux (WSL2).

The exercise focused on collecting authentication logs, system logs, journal records, and system context; preserving the collected files; verifying their integrity using SHA-256; documenting chain of custody; and reviewing security-relevant events.

The reviewed evidence showed routine administrative activity, recurring WSL Pro integration warnings, and intermittent time-synchronisation connectivity errors. Current Chrony tracking showed a synchronised system clock.

No confirmed security incident or malicious activity was established from the evidence and searches performed.

## 2. Scope and Environment

- Host: lab-host
- Operating environment: Ubuntu on WSL2
- Collection account: analyst
- Evidence directory: evidence/day31-fresh/
- Collection date: 17 December 2026
- Time zone: East Africa Time (UTC+03:00)

The assessment was limited to the available local logs and system information. It was not a full forensic acquisition or comprehensive compromise assessment.

## 3. Evidence Collected

| Evidence ID | Source | Preserved file |
|---|---|---|
| E-001 | /var/log/auth.log | auth.log |
| E-002 | /var/log/syslog | syslog |
| E-003 | systemd journal entries for the current day | journal-today.log |
| E-004 | Local system context | system_context.txt |
| E-005 | Chain-of-custody record | CHAIN_OF_CUSTODY.md |

The journal was exported using journalctl. It is a query-based text export, not a disk image or complete forensic acquisition.

## 4. Collection and Preservation Procedure

The evidence directory was created with restrictive permissions. The collection shell used umask 077, resulting in evidence files being created with mode 600. The evidence directory was assigned mode 700.

The authentication and system log copies were created using cp --preserve=timestamps. The journal was exported using journalctl.

SHA-256 hashes were generated for the collected files and recorded in SHA256SUMS. The original authentication and system log files were also compared with their collected copies at collection time.

The chain-of-custody record documented the collector, host, collection time, evidence identifiers, collection methods, storage location, handling history, and limitations.

A final SHA-256 verification reported OK for all five evidence files.

## 5. Integrity Verification

The SHA-256 manifest covered:

- auth.log
- syslog
- journal-today.log
- system_context.txt
- CHAIN_OF_CUSTODY.md

All five files passed sha256sum verification.

The original authentication and system log copies also matched their respective source files during the initial comparison.

These results support the integrity of the collected files from the time their hashes were calculated. They do not independently establish the authenticity of the original logs or rule out changes before collection.

## 6. Event Review and Timeline

All timestamps below retain the source timezone, UTC+03:00.

| Date and time | Source | Observed event | Assessment |
|---|---|---|---|
| 16 Dec 2026, 21:03 onward | syslog | Repeated WSL Pro warnings indicating that the Windows Agent address file could not be found | WSL integration/configuration issue |
| 16 Dec 2026, 21:21 onward | syslog | WSL connection failures, including connection and name-resolution errors | Connectivity issue requiring operational context |
| 16 Dec 2026, 22:48 | chrony service journal | No selectable time sources reported | Historical time-synchronisation issue |
| 17 Dec 2026, 07:25–07:31 | syslog and chrony journal | Forward time jump and NTS/TLS exchange failures, followed by time-source selection | Intermittent time-synchronisation issue |
| 17 Dec 2026, 08:17:01 | journal | CRON opened a root session | Consistent with scheduled system activity |
| 17 Dec 2026, 08:57:04 | auth.log and journal | Root sudo sessions opened and closed; timing is consistent with the recorded inspection activity | Consistent with administrative evidence collection |

The authentication log search did not identify SSH login successes, SSH login failures, or account-management events in the inspected output.

The journal search did not identify SSH authentication or account-management events in the inspected output.

## 7. Service Validation

### WSL Pro integration

The wsl-pro.service unit was enabled but repeated automatic restart attempts. Its process exited with status 0 while reporting that it could not locate the Windows Agent address file under the Windows user profile.

This is consistent with the repeated WSL Pro warnings in syslog. The observed evidence supports an integration/configuration issue, not a security compromise.

### Time synchronisation

The chrony service was active. Historical logs showed unavailable time sources and NTS/TLS exchange failures.

A later chronyc tracking check reported:

- Stratum: 1
- System time: approximately 0.000001002 seconds fast of NTP time
- Leap status: Normal
- Update interval: 8 seconds

The chronyc sources output showed a selected source. At the time of this check, the system clock was synchronised despite some unusable sources.

## 8. Security Assessment

### Confirmed observations

- Evidence files were stored with restrictive permissions.
- All five evidence files passed SHA-256 verification.
- Administrative sudo activity was recorded in the authentication log and journal.
- A routine CRON root session was present.
- WSL Pro repeatedly failed to locate its Windows Agent address file.
- Chrony experienced historical connectivity and time-source issues but later reported a synchronised clock.

### Not established

- No confirmed unauthorised SSH access.
- No confirmed malicious account creation or modification.
- No confirmed privilege escalation by an unauthorised actor.
- No confirmed system compromise.

The absence of these events in the inspected output is not proof that they never occurred. The assessment is limited to the collected evidence and search criteria.

## 9. Limitations

- The environment was Ubuntu running under WSL2, not a dedicated production Linux server.
- The exercise did not acquire a full disk image or volatile memory.
- The journal export covered entries returned by the current-day query at collection time.
- Log review was limited to selected authentication and system-event patterns.
- No independent external custodian or trusted timestamping mechanism was used.
- Collection and inspection activities performed with sudo generated additional authentication records.
- SHA-256 verification establishes integrity from the point of hashing, not the authenticity of events before collection.

## 10. Conclusion

The exercise successfully demonstrated evidence collection, access restriction, hashing, integrity verification, chain-of-custody documentation, and cross-source event review.

The available evidence indicates routine administrative activity and operational issues affecting WSL Pro integration and time-source connectivity. The current clock synchronisation check was healthy.

No confirmed security incident was established. The appropriate disposition is to retain the evidence securely, document the operational findings, and conduct further investigation if additional indicators or relevant evidence become available.

## 11. Evidence Storage

The preserved evidence package is retained locally at:

evidence/day31-fresh/

The raw evidence package should not be published in a public repository because it contains local system and user context. Any public portfolio submission should use a sanitised report that excludes sensitive host-specific details and raw logs.
