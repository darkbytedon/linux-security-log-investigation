# Incident Severity Assessment and Escalation

**Assessment Date:** 18 December 2026
**Assessment Type:** Synthetic SOC incident triage
**Analyst:** Portfolio Author
**Severity:** High
**Priority:** Urgent investigation and escalation
**Status:** Escalation recommended; authorisation not established

## 1. Executive Summary

A synthetic Linux security event scenario was assessed to determine
incident severity, response priority, and appropriate escalation
actions.

The scenario includes repeated failed SSH authentication attempts
targeting the `admin` account, followed by a successful login and
creation of a new privileged account.

Synthetic Linux Audit records strongly support linking the account
creation process to the recorded SSH session.

The activity presents a significant security concern and warrants
prompt escalation. However, the available evidence does not establish
whether the login or account creation was authorised.

## 2. Incident Overview

The assessed activity includes:

- Multiple failed SSH authentication attempts against `admin`.
- A subsequent successful SSH login from the same source IP.
- Privileged command execution through sudo.
- Creation of a new account named `backupsvc`.
- Audit records associating the account creation process with the
  recorded SSH session.

The scenario is based on synthetic training evidence and does not
represent a confirmed compromise of a live system.

## 3. Severity and Priority Assessment

**Assigned severity: High**

The combination of successful authentication, privileged activity,
and account creation creates a significant potential security risk.

**Recommended priority: Urgent investigation and escalation**

The activity should be referred promptly to a senior SOC analyst
or authorised incident response team for validation and response.

The severity classification is provisional and should be reviewed
against the organisation's incident response policy.

## 4. Assessment Factors

### Potential impact

An unauthorised privileged account could enable persistent access,
additional account changes, or further system modification.

The actual impact has not been established.

### Likelihood

The sequence of authentication failures, successful access, and
subsequent account creation increases concern that the activity
may be related.

This sequence alone does not establish malicious intent.

### Asset criticality

The criticality of the affected system and its business role have
not been independently established.

### Evidence confidence

The synthetic audit records provide strong support for associating
the account creation process with the recorded SSH session.

Authorisation, operator identity, and malicious intent remain
unverified.

## 5. Recommended Escalation Actions

1. Preserve the relevant authentication and audit records.
2. Record timestamps, source IP addresses, account names, process IDs,
   parent process IDs, and audit session identifiers.
3. Escalate the findings to a senior SOC analyst or authorised
   incident response team.
4. Confirm whether the SSH login and account creation were approved.
5. Review the `backupsvc` account, group membership, privileges,
   authentication configuration, and subsequent activity.
6. Review relevant system and application logs for additional
   indicators of compromise.
7. Allow authorised responders to determine whether containment
   or account suspension is necessary.
8. Document all investigative actions and decisions.

## 6. Evidence Gaps and Limitations

The assessment does not establish:

- Whether the login was authorised.
- The real-world identity of the operator.
- Whether the account was created for legitimate administration.
- Whether the new account was subsequently used.
- Whether data was accessed, modified, or exfiltrated.
- The business criticality of the affected system.

The evidence is synthetic and has not been independently validated
against a live environment.

## 7. Escalation Handover

**Incident:** Suspicious SSH authentication and privileged account creation

**Severity:** High

**Priority:** Urgent investigation and escalation

**Key account:** `admin`

**New account:** `backupsvc`

**Assessment:** Audit evidence strongly supports linking the account
creation process to the recorded SSH session.

**Outstanding question:** Was the activity authorised?

**Requested action:** Validate the activity, investigate the new
account, preserve relevant evidence, and determine whether
containment is required.

## 8. Conclusion

The available synthetic evidence supports a High severity
classification and prompt escalation.

The assessment distinguishes suspicious activity from confirmed
unauthorised access. Further validation by authorised responders
is required before declaring a security compromise or initiating
containment actions.
