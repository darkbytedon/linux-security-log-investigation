# SOC Incident Triage and Investigation Report

## 1. Incident Overview

**Incident Type:** Suspicious SSH Authentication and Post-Authentication Activity
**Severity:** High
**Target Account:** admin
**Detection Source:** SSH Authentication Correlation Analysis
**Assessment Type:** Incident Triage and Investigation
**Evidence Classification:** Synthetic authentication dataset and scenario-based post-authentication findings
**Investigation Status:** Further investigation required

## 2. Executive Summary

Multiple failed SSH authentication attempts targeting the privileged admin account were detected within a five-minute period. Six failed attempts originated from three distinct source IP addresses.

A subsequent successful login was correlated with one of the source IP addresses involved in the failed authentication activity.

Further investigation identified suspicious post-authentication activity, including sudo command execution, creation of a new user account and modification of a system configuration file.

The activity was classified as high severity because it indicated potentially unauthorised access to a privileged account and suspicious changes to the system.

## 3. Initial Detection Evidence

The distributed SSH correlation analyser identified:

- Target username: admin
- Failed authentication attempts: 6
- Distinct source IP addresses: 3
- Source IP addresses: 192.0.2.10, 198.51.100.20, 203.0.113.30
- Detection window: 5 minutes
- Window start: 2026-12-14 10:00 UTC
- Qualifying time: 2026-12-14 10:05 UTC
- Correlated successful login: 2026-12-14 10:06 UTC
- Successful login source: 203.0.113.30

## 4. Investigation Findings

The investigation scenario identified the following activity:

1. Successful SSH authentication to the admin account.
2. Execution of privileged sudo commands.
3. Creation of a new user account.
4. Modification of a system configuration file.

These findings require further investigation to establish whether the activity was malicious and determine its full impact.

## 5. Severity Assessment

**Classification: High**

The classification is based on:

- Access involving a privileged account.
- A successful login correlated with suspicious authentication activity.
- Unauthorised activity reported after authentication.
- Changes to user accounts and system configuration.

## 6. Recommended Incident Response Actions

1. Preserve relevant authentication, system and audit logs.
2. Escalate the incident to the incident response team.
3. Review the newly created account and its permissions.
4. Investigate the sudo commands executed during the session.
5. Examine the modified configuration file and establish what changed.
6. Initiate authorised containment procedures.
7. Review other accounts and systems for related activity.
8. Document all investigation and response actions.

## 7. Investigation Limitations

- The initial SSH correlation dataset is synthetic.
- The post-authentication findings are scenario-based and have not been independently validated against a live compromised system.
- A successful login correlated with failed attempts does not independently prove compromise.
- Further evidence is required to establish the actor, method of access and full impact.

## 8. Final Assessment

The available scenario evidence indicates a high-severity security incident requiring escalation and further investigation.

The combination of suspicious SSH authentication activity, privileged command execution, account creation and system configuration modification warrants urgent attention.

No definitive attribution or full compromise assessment can be made without additional supporting evidence.

## 9. Supporting Tool

**Tool:** `tools/ssh_ip_correlation_analyser.py`

**Execution:**

```bash
python3 tools/ssh_ip_correlation_analyser.py

```
