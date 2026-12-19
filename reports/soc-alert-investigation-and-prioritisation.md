# SOC Alert Investigation and Prioritisation

## 1. Executive Summary

This report documents a simulated SOC alert triage and investigation exercise involving suspected administrator account compromise.

Multiple failed authentication attempts against an administrator account were followed by a successful login from an unfamiliar source. The administrator denied initiating the login, and an unusual account configuration change was subsequently identified.

The alert is provisionally assessed as High severity and requires urgent investigation.

## 2. Alert Identification

- Alert category: Suspected administrator account compromise
- Affected asset: System associated with an administrator account
- Initial severity: High
- Investigation status: Ongoing
- Assessment type: Simulated SOC alert investigation
- Escalation recommendation: Senior SOC analyst or authorised incident response team

## 3. Suspicious Indicators

The simulation identifies the following indicators:

1. Multiple failed authentication attempts targeting an administrator account.
2. A successful login from an unfamiliar source.
3. The administrator denied initiating the successful login.
4. An unusual account configuration change followed the login.
5. No confirmed evidence of data theft was established.

These indicators warrant investigation but do not independently establish the identity of an attacker or the full extent of a compromise.

## 4. Initial Severity and Confidence Assessment

**Initial severity: High**

The potential compromise of an administrator account could expose sensitive information, permit unauthorised configuration changes and affect critical organisational resources.

**Evidence confidence: Strong suspicion; compromise not conclusively established.**

The administrator's denial, unfamiliar login source and subsequent configuration change provide mutually supporting indicators. However, the legitimacy of the activity and the full impact require further verification.

Severity and confidence are separate assessment dimensions. A high-severity alert can require urgent investigation even when some facts remain unconfirmed.

## 5. Alert Classification and Prioritisation

The alert is provisionally treated as a potential true positive because the available indicators suggest suspicious activity that may represent unauthorised access.

It should receive urgent investigation priority due to the privileged account involved and the subsequent configuration change.

The assessment must be updated if further evidence establishes a legitimate explanation or confirms unauthorised activity.

## 6. Recommended Investigation Actions

The following actions are recommended:

1. Preserve relevant authentication and system records.
2. Record available timestamps, source information and affected account details.
3. Verify the login with the administrator through an approved communication channel.
4. Review the account configuration change and establish what was modified.
5. Examine relevant activity before and after the login.
6. Correlate available records to establish a reliable event timeline.
7. Document evidence sources, findings and limitations.
8. Escalate findings to authorised incident response personnel.

Any containment or access changes must follow organisational procedures and appropriate authorisation.

## 7. Evidence Gaps and Limitations

The simulation does not establish:

- Whether the successful login was definitively unauthorised.
- Whether the account configuration change was malicious.
- The identity of the person responsible.
- Whether data was accessed, altered or exfiltrated.
- The full scope of any potential compromise.

No live system investigation or containment action was performed as part of this exercise.

## 8. Escalation Recommendation

Escalate the alert promptly to the senior SOC analyst or authorised incident response team.

The escalation should include:

- The provisional High severity assessment.
- The authentication indicators and administrator's denial.
- Details of the unusual account configuration change.
- Preserved evidence and the investigation timeline.
- Outstanding questions and recommended investigation actions.

The authorised response team should determine whether containment is necessary and approve any disruptive actions.

## 9. Conclusion

The simulated alert presents a credible concern involving possible unauthorised administrator account access.

The combination of repeated authentication failures, a subsequent successful login, the administrator's denial and an unusual configuration change justifies urgent investigation.

The alert remains provisionally High severity and unresolved. Further evidence is required before confirming compromise, determining impact or closing the incident.

This report documents a simulated investigation exercise and does not represent findings from a live security incident.
