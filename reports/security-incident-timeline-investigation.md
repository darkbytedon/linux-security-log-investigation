# Security Incident Timeline and Investigation

**Investigation Date:** 18 December 2026
**Assessment Type:** Synthetic incident investigation
**Analyst:** Portfolio Author
**Status:** Investigation findings documented; authorisation not established

## 1. Executive Summary

A synthetic Linux security event dataset was examined to reconstruct
a sequence of SSH authentication, privileged command execution, and
account creation events.

Three unsuccessful SSH authentication attempts targeting the
`admin` account were followed by a successful login from the same
source IP address.

Subsequent records showed privileged command execution and creation
of a new account named `backupsvc`.

Additional synthetic Linux Audit records linked the account creation
process to the recorded SSH login session.

The evidence supports a suspicious sequence requiring investigation.
It does not establish whether the activity was authorised or identify
the real-world person operating the account.

## 2. Scope and Evidence Sources

The investigation used two synthetic evidence files:

- `evidence/day32/incident-auth.log`
- `evidence/day32/incident-audit.log`

The review focused on SSH authentication, sudo activity, account
creation, process relationships, and audit session correlation.

No live system compromise was investigated. The dataset was
constructed for cybersecurity training.

## 3. Reconstructed Timeline

| Time | Event | Observation |
|---|---|---|
| 09:00:12 | Failed SSH login | admin, 192.0.2.50 |
| 09:00:35 | Failed SSH login | admin, 192.0.2.50 |
| 09:01:02 | Failed SSH login | admin, 192.0.2.50 |
| 09:02:14 | Successful SSH login | admin, 192.0.2.50 |
| 09:03:01 | Privileged command | sudo /usr/bin/id |
| 09:04:22 | Account creation | backupsvc |
| 09:05:10 | Privileged command | sudo /usr/bin/systemctl status ssh |
| 09:06:45 | Failed SSH login | Invalid user test, 198.51.100.25 |

## 4. Audit Correlation

The audit records provided the following information:

- SSH login process PID: 4104.
- Authenticated account: admin.
- Audit user ID: 1001.
- Audit session ID: 7.
- Account creation process PID: 4120.
- Account creation process parent PID: 4104.
- Account creation process executable: /usr/sbin/useradd.
- Real and effective execution UID: 0.
- Executed command: useradd backupsvc.

The matching audit session ID and audit user ID, together with
the recorded parent process relationship, strongly support a link
between the account creation process and the recorded admin SSH
session within this synthetic dataset. The process relationship
has not been independently validated against a live process tree.

## 5. Findings

### Finding 1: Repeated SSH Authentication Failures

Three failed authentication attempts targeted the admin account
from the same source IP before a successful login.

This pattern is suspicious but does not independently establish
a brute-force attack or account compromise.

### Finding 2: Privileged Command Execution

The admin account executed two commands through sudo with root
as the target user.

The commands were `id` and `systemctl status ssh`.

### Finding 3: New Account Creation

A new account named backupsvc was created.

Synthetic audit records identify the executing process as
`/usr/sbin/useradd` and record the command argument
`backupsvc`.

The process relationship, audit user ID, and session ID strongly
support linking this activity to the recorded admin SSH session
within the synthetic dataset.

### Finding 4: Separate Authentication Attempt

A failed login targeting invalid user test originated from
198.51.100.25.

The available evidence does not establish a relationship between
this event and the admin SSH session.

## 6. Assessment and Limitations

The dataset supports a suspicious SSH login and subsequent
privileged account-creation sequence.

The audit records provide strong session-level correlation
within this synthetic scenario.

The evidence does not establish:

- Whether the login was authorised.
- The real-world identity of the operator.
- The intent behind account creation.
- Whether the account was subsequently used.
- Whether the separate invalid-user attempt was related.

The audit evidence is synthetic and has not been independently
validated against a real operating system.

## 7. Recommended Investigation Actions

1. Confirm whether the admin login was authorised.
2. Review account ownership, group membership, and account settings.
3. Investigate subsequent authentication and activity involving
   backupsvc.
4. Review additional audit records and process execution history.
5. Examine SSH configuration and authentication controls.
6. Preserve relevant logs and verify their integrity.
7. Escalate for incident response if unauthorised activity is confirmed.

## 8. Conclusion

The investigation reconstructed the event sequence and used
audit session and process information to correlate account
creation with the recorded admin SSH session.

The findings demonstrate the importance of correlating
authentication logs, privileged activity, and audit evidence
before making attribution decisions.

The scenario remains a synthetic training investigation.
