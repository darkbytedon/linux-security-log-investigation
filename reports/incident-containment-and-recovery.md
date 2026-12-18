# Incident Containment and Recovery Assessment

## 1. Executive Summary

This report documents a scenario-based incident containment and recovery assessment involving suspected unauthorised SSH access to a Linux server.

The scenario includes repeated failed SSH authentication attempts against a privileged account, followed by a successful login, privileged command execution and the creation of an unexpected user account named `backupsvc`.

Previous investigation findings identified audit records that support linking the account creation activity to the recorded SSH session within the synthetic evidence dataset.

The incident is assessed as requiring urgent investigation and authorised response. However, the available scenario evidence does not independently establish malicious intent, the identity of an operator, or whether the account creation was authorised.

The primary response objectives are to preserve relevant evidence, limit potential further unauthorised access, identify and remove any confirmed persistence mechanisms, restore secure operations and monitor for recurring suspicious activity.

All containment and recovery actions described in this report are recommendations. No live system containment, account disabling, eradication or recovery actions were performed as part of this exercise.

## 2. Evidence Preservation

Before implementing disruptive containment measures, authorised responders should preserve relevant evidence where operational conditions permit.

Recommended evidence preservation activities include:

- Secure copies of authentication logs and relevant system journal records.
- Preserve audit records associated with the SSH session and account creation activity.
- Record relevant usernames, source IP addresses, timestamps, process IDs, parent process IDs and audit session identifiers.
- Record the affected host, collection time, time zone and evidence collection method.
- Calculate SHA-256 hashes of collected evidence and verify them during subsequent handling.
- Maintain a chain-of-custody record documenting evidence access, transfers and handling.

Evidence collection should be prioritised according to incident urgency. Where an immediate threat requires containment, responders should coordinate evidence preservation with containment rather than unnecessarily delaying protective action.

## 3. Containment Strategy

The primary containment objective is to limit potential unauthorised access while preserving evidence and maintaining essential business operations.

Recommended actions include:

1. Escalate the incident to the authorised incident response team.
2. Assess whether the affected server requires network isolation or restricted connectivity.
3. Review the suspicious SSH session and determine whether active sessions should be terminated.
4. Investigate the `backupsvc` account and determine whether its creation was authorised.
5. If unauthorised access is established, obtain approval to disable the affected account or restrict its access.
6. Review relevant firewall and SSH access controls for appropriate temporary restrictions.
7. Document every containment decision, its authorisation, implementation time and observed result.

Containment decisions should consider service availability, business impact, evidence preservation and the possibility of disrupting legitimate administrative activity.

A suspicious source IP address should not automatically be blocked without considering attribution uncertainty, shared infrastructure and organisational procedures.

No containment action should be represented as completed unless it has actually been authorised, implemented and verified.

## 4. Eradication Strategy

After containment and further investigation, authorised responders should identify and remove confirmed causes of compromise.

Recommended eradication activities include:

- Determine whether the `backupsvc` account is legitimate or unauthorised.
- Review account privileges, group memberships, authentication methods and associated access.
- Investigate suspicious SSH keys, authorised_keys entries and SSH configuration changes.
- Examine relevant scheduled tasks, system services and startup mechanisms for unauthorised persistence.
- Identify and remove confirmed malicious files, configurations or persistence mechanisms.
- Address the initial access weakness and any other vulnerabilities identified during investigation.
- Rotate credentials and revoke exposed authentication material where compromise is established.

Eradication should be based on verified findings. Removing an account or file without understanding its purpose may disrupt legitimate services or destroy useful evidence.

## 5. Recovery and Validation

Recovery should restore affected systems to a known, secure and operational state.

Recommended recovery activities include:

1. Confirm that identified threats have been removed or appropriately addressed.
2. Restore systems from trusted backups or rebuild them where necessary.
3. Apply security updates and review relevant system configurations.
4. Validate SSH access controls, account permissions and privileged access.
5. Confirm that essential services operate as expected.
6. Verify that monitoring, authentication logging and audit collection are functioning.
7. Obtain approval from the responsible system owner before returning affected services to normal operation.

Recovery validation should include functional testing and security checks. A system should not be considered recovered merely because it is online.

## 6. Post-Incident Monitoring

Following recovery, authorised teams should monitor the affected environment for signs of recurring or continuing suspicious activity.

Monitoring should include:

- Repeated failed SSH authentication attempts.
- Unexpected successful logins or unfamiliar source addresses.
- Unusual privileged command execution.
- Unexpected user or group modifications.
- Changes to SSH configuration or authorised keys.
- Unusual services, scheduled tasks or startup activity.
- Gaps or failures in authentication and audit logging.

Any new suspicious findings should be documented, assessed and escalated according to the organisation's incident response procedures.

## 7. Limitations and Response Considerations

This assessment is based on a synthetic incident scenario and previously documented investigation findings.

The following limitations apply:

- No live production system was investigated or contained.
- No account was disabled and no active session was terminated.
- The legitimacy and authorisation of the `backupsvc` account were not independently established.
- The synthetic evidence does not establish the identity or intent of an operator.
- No eradication or recovery activity was executed or validated.
- The scenario does not establish whether additional systems or credentials were affected.

Actual incident response decisions must be based on the available evidence, organisational policies, business impact and the authority of the responding personnel.

## 8. Lessons Learned

This exercise demonstrates several important incident response principles:

- Preserve relevant evidence before making disruptive changes where operational conditions permit.
- Containment aims to limit further harm; eradication addresses confirmed causes of compromise.
- Recovery requires security validation as well as restoration of service availability.
- Account creation and privileged activity should be correlated with authentication and audit evidence.
- Suspicious activity must be investigated before conclusions about malicious intent are made.
- Junior analysts should document findings and escalate proposed disruptive actions to authorised responders.
- Post-incident monitoring helps identify recurring activity and verify the effectiveness of response measures.

## 9. Conclusion

This scenario demonstrates how a suspected SSH compromise can require coordinated evidence preservation, containment, eradication, recovery and continued monitoring.

The available synthetic findings support further investigation of the recorded SSH session and the creation of the `backupsvc` account. They do not independently establish malicious intent or unauthorised account creation.

The recommended response is to preserve relevant evidence, escalate the incident, obtain appropriate authorisation for containment, investigate and remove any confirmed persistence mechanisms, and validate system security before restoring normal operations.

No live containment, eradication or recovery actions were performed during this assessment.
