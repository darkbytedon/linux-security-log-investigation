# Day 27 — SSH Session and Post-Authentication Investigation

## 1. Investigation Overview

**Investigation date:** 8 December 2026
**Environment:** Ubuntu on Windows Subsystem for Linux (WSL2)
**Log source:** systemd journal
**Investigation type:** SSH authentication, session and post-authentication activity analysis

### Objective

Investigate SSH authentication activity and related privileged operations by identifying:

- Successful and failed SSH authentication attempts.
- SSH session creation and closure.
- Sudo command execution.
- Account creation activity.
- Chronological relationships between recorded events.

The investigation was conducted in a controlled local laboratory environment.

## 2. Evidence Collection

SSH-related events were collected from the systemd journal using `journalctl`.

The collected records were filtered for relevant SSH, sudo and account-management events and saved to a temporary log file for analysis.

**Evidence file:** `/tmp/day27-journal.log`

**Log format:** `short-iso`

The investigation used the following event sources:

- `sshd` and `sshd-session`
- `sudo`
- `useradd`

## 3. Authentication Findings

The analyser identified:

| Event | Count |
|---|---:|
| Successful SSH authentication | 2 |
| Failed SSH authentication | 7 |
| SSH sessions opened | 2 |
| SSH sessions closed in collected sample | 1 |

Both successful authentications involved the temporary laboratory account `sshlab`.

The recorded source IP address was `127.0.0.1`, indicating connections originating from the local loopback interface.

Seven failed authentication events were also identified. Five failures were associated with a separate SSH process (PID 2948).

The five failures were not attributed to the authenticated connection associated with PID 2814.

## 4. Session Analysis

Two successful SSH sessions were identified.

### Session 1

- Account: `sshlab`
- SSH process PID: `2545`
- Successful authentication: 17:28:10
- Session opened: 17:28:10
- Session closed: 17:29:00

The collected evidence confirms that this session was closed.

### Session 2

- Account: `sshlab`
- SSH process PID: `2814`
- Successful authentication: 17:35:53
- Session opened: 17:35:53

The session closure was subsequently identified at 17:43:05 through a separate PID-specific journal query:

`sudo journalctl _PID=2814 --no-pager`

This supplementary evidence confirmed the session closure, but it was not included in the original 49-line evidence sample.

The original sample therefore contains no closure event for the second session.

## 5. Privileged Activity Analysis

The analyser identified eight sudo command records.

All eight commands showed:

- Sudo actor: `dondon`
- Target account: `root`

The recorded commands included account creation, password management and journal inspection.

No evidence in the reviewed sudo records indicated that `sshlab` executed sudo commands.

The account was created specifically for the controlled SSH investigation.

## 6. Account Management Findings

The journal recorded the creation of the temporary account:

- Account: `sshlab`
- UID: `1001`
- GID: `1001`
- Home directory: `/home/sshlab`
- Shell: `/bin/bash`

After the laboratory investigation, the account was deleted using `userdel -r`.

Subsequent checks confirmed that the account entry and home directory were no longer present.

## 7. Security Assessment

### Observations

1. Two successful SSH authentications were recorded.
2. Seven failed SSH authentication events were identified.
3. Five failed attempts were associated with a separate SSH connection.
4. All observed SSH source addresses were local loopback addresses.
5. Eight sudo commands were attributed to the local administrative user.
6. A temporary laboratory account was created and subsequently removed.
7. No evidence in the reviewed sudo records showed privilege escalation by the temporary account.

### Assessment

The observed activity is consistent with the controlled SSH laboratory exercises conducted during this investigation.

The failed authentication attempts alone do not establish malicious activity.

No confirmed compromise or unauthorised privilege escalation was identified in the reviewed evidence.

## 8. Limitations

- The original log collection window ended before the second SSH session closed.
- The analyser currently supports the collected systemd journal `short-iso` format.
- The analyser recognises selected SSH, sudo and account-creation events; it does not identify every possible Linux security event.
- Temporal proximity between events does not independently prove that they belong to the same user session.
- The investigation does not establish the absence of malicious activity outside the reviewed evidence.

## 9. Recommendations

1. Collect logs over complete investigation windows, including session termination.
2. Correlate SSH authentication, session and process identifiers carefully.
3. Review privileged commands and account-management activity during investigations.
4. Monitor repeated authentication failures and investigate their context.
5. Preserve relevant journal records before temporary laboratory accounts are removed.
6. Extend the analyser to support additional account-management events and more journal formats.

## 10. Tools Developed

The investigation contributed to the development of:

**Tool 3 — SSH Post-Authentication Analyser**

File: `tools/ssh_post_authentication_analyser.py`

The tool parses selected journal records, classifies SSH authentication and session events, extracts sudo command details and account-creation events, and generates a chronological security-event timeline.

### Automated Testing

The project test suite completed successfully:

- Tool 2 SSH Authentication Analyser: 7 tests passed.
- Tool 3 SSH Post-Authentication Analyser: 16 tests passed.
- Combined test suite: 23 tests passed.

Python syntax compilation also completed successfully.

## 11. Conclusion

The investigation successfully identified SSH authentication activity, session events, privileged commands and temporary account creation within the collected evidence.

The exercise demonstrates practical Linux security log analysis, event classification, timeline construction and evidence-based reporting.

All activities were conducted in an authorised local laboratory environment.
