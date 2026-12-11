# SSH Password-Spraying Detection and Investigation

## 1. Assessment Overview

**Assessment date:** 11 December 2026
**Assessment type:** SSH authentication log analysis
**Tool:** `tools/ssh_password_spraying_analyser.py`
**Data source:** SSH authentication log records

## 2. Objective

The objective was to develop and validate a Python-based analyser capable of identifying SSH password-spraying patterns.

Password spraying involves attempting authentication against multiple user accounts, commonly using one or a small number of passwords. This differs from traditional brute-force activity, which commonly involves repeated password attempts against a single account.

The analyser identifies suspicious patterns based on source IP addresses, failed authentication attempts, distinct usernames and subsequent successful logins.

## 3. Detection Methodology

The analyser:

1. Parses SSH failed-password and successful-authentication records.
2. Validates timestamps and source IP addresses.
3. Normalises timezone-aware timestamps to UTC.
4. Groups failed authentication events by source IP.
5. Evaluates events within a rolling five-minute window.
6. Counts failed attempts and distinct usernames.
7. Assigns a severity classification when the configured thresholds are met.
8. Checks for successful authentication from the same source IP within the configured correlation period.

## 4. Detection Thresholds

The following starter thresholds were configured for this assessment:

| Detection condition | Classification |
|---|---|
| At least 5 failed attempts against fewer than 3 distinct usernames | No spraying alert |
| At least 5 failed attempts against 3–4 distinct usernames | SUSPICIOUS |
| At least 5 failed attempts against 5 or more distinct usernames | HIGH SUSPICION |

The failed attempts must occur within a rolling five-minute window.

A successful login from the same source IP is correlated when it occurs from the threshold-reaching event up to and including the following ten minutes.

These are starter thresholds defined in the analyser source code. They can be adjusted to suit the environment and are not universal indicators of malicious activity.

## 5. Sample Investigation Findings

The sample authentication log contained a simulated sequence of SSH authentication failures and a subsequent successful login.

**Observed results:**

| Finding | Result |
|---|---|
| Source IP | `198.51.100.25` |
| Failed attempts | 6 |
| Distinct usernames targeted | 6 |
| Detection window | 5 minutes |
| Severity | HIGH SUSPICION |
| Successful login | Observed |
| Successful-login correlation | CORRELATED SUCCESS - INVESTIGATE |

The analyser identified six distinct usernames targeted from one source IP within the configured detection window.

A successful login from the same source IP was also observed within the ten-minute correlation period.

This combination warrants further investigation. It does not, by itself, establish that an account was compromised or that the activity was malicious.

The sample uses a documentation-only IP address and simulated log records.

## 6. Data Quality and Validation

The analyser tracks:

- Total log lines.
- Successfully parsed authentication events.
- Invalid timestamps.
- Invalid source IP addresses.
- Unparsed authentication records.

The sample investigation produced no invalid timestamp, invalid IP or unparsed authentication record findings.

The implementation supports IPv4 and IPv6 addresses and requires timezone-aware timestamps.

## 7. Test Coverage

The dedicated test suite contains 20 tests covering:

- Failed and successful SSH authentication parsing.
- Invalid timestamps and missing timezone information.
- Invalid IP addresses and IPv6 support.
- Minimum failure and distinct-username thresholds.
- Repeated usernames.
- Five-minute window boundaries.
- Successful-login correlation by source IP.
- Ten-minute correlation boundaries.
- Malformed log records.

The complete project test suite passed:

**61 tests passed, 0 failures.**

## 8. Investigation Limitations

1. SSH authentication logs do not normally record the passwords submitted during failed authentication. The analyser therefore detects password-spraying-like behaviour but cannot prove that the same password was used across multiple accounts.
2. A source IP may represent multiple users behind a shared NAT gateway, proxy or other intermediary.
3. A successful login from the same IP is contextual evidence, not proof that the preceding failures caused a compromise.
4. Detection thresholds may require tuning to the environment's normal authentication activity.
5. The analyser does not block IP addresses or modify authentication settings. Findings require human investigation.

## 9. Recommended Follow-up Investigation

When a high-suspicion finding or correlated successful login is identified:

- Verify whether the targeted accounts are valid and expected.
- Review the successful login's username, source IP and timestamp.
- Examine SSH session activity after authentication.
- Review sudo commands and other privileged actions.
- Check for unexpected account creation or configuration changes.
- Compare the source IP against approved administrative access sources.
- Escalate according to the organisation's incident-response procedures.

## 10. Conclusion

The analyser successfully identified a simulated SSH password-spraying pattern involving multiple usernames targeted from a single source IP.

It also identified a subsequent successful login from that source IP within the configured correlation period.

The implementation passed all 20 dedicated tests and the complete 61-test project suite.

The tool provides a focused detection capability for SSH authentication investigations. Its findings should be treated as indicators requiring contextual validation rather than definitive proof of compromise.
