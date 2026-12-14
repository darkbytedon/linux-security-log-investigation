# Distributed SSH Brute-Force Investigation

## 1. Executive Summary

This investigation documents the development and validation of a Python-based SSH authentication log analyser designed to identify potential distributed brute-force activity targeting an individual username from multiple source IP addresses.

The analyser identifies patterns involving at least five failed SSH authentication attempts from at least three distinct source IP addresses within a five-minute window.

It also correlates qualifying activity with subsequent successful SSH authentication events involving the same username and a participating source IP address within a ten-minute period after detection.

Testing against synthetic authentication records identified a qualifying pattern targeting the `admin` account. Six failed authentication attempts originated from three distinct source IP addresses, followed by a successful authentication event from one of the participating addresses.

The successful authentication is treated as an investigation lead, not proof of compromise or evidence that the preceding failures caused the login.

## 2. Investigation Objectives

The objectives were to:

- Identify distributed SSH authentication failures targeting one username.
- Correlate failed authentication events across multiple source IP addresses.
- Apply a defined rolling time window to authentication activity.
- Identify subsequent successful authentication events associated with qualifying source IP addresses.
- Validate detection accuracy using positive and negative test cases.
- Account for malformed log records, invalid timestamps and invalid IP addresses.

## 3. Scope and Methodology

The investigation focused on SSH authentication events represented in timestamped log records.

The analyser was implemented in Python and uses regular expressions to identify SSH authentication messages, Python's datetime functionality to process timestamps, and the ipaddress module to validate source IP addresses.

All accepted timestamps must include timezone information. Valid timestamps are normalised to UTC before correlation.

The analysis groups authentication events by username to prevent activity targeting different accounts from being combined into one finding.

### 3.1 Detection Criteria

The analyser applies the following thresholds:

| Detection parameter | Requirement |
|---|---|
| Failed authentication attempts | At least 5 |
| Distinct source IP addresses | At least 3 |
| Failure correlation window | 5 minutes |
| Successful-login correlation window | 10 minutes after qualification |
| Target account | Same username |

A finding is generated when both failure-count and distinct-source-IP requirements are satisfied within the same five-minute window.

The qualifying timestamp represents the event at which both conditions become satisfied.

### 3.2 Successful Authentication Correlation

After identifying a qualifying failure pattern, the analyser examines successful authentication events for the same username.

A successful event is correlated when:

- The username matches the investigated account.
- Its source IP belongs to the qualifying set of source IP addresses.
- That source IP has a preceding failed authentication event in the qualifying evidence.
- The successful event occurs at or after the qualifying timestamp and within ten minutes of it.

A correlated success should be investigated further. It does not independently establish that an attacker obtained unauthorised access.

## 4. Analysis Findings

### 4.1 Synthetic Log Dataset

The sample dataset contains nine log records:

- Six failed SSH authentication events targeting `admin`.
- One successful SSH authentication event for `admin`.
- One failed authentication event targeting `root`.
- One unparsed record.

The dataset uses documentation-only IP addresses and is intended for controlled testing.

### 4.2 Distributed Authentication Activity

The analyser identified the following pattern:

| Evidence | Result |
|---|---|
| Target username | admin |
| Failed attempts | 6 |
| Distinct source IPs | 3 |
| Correlation window start | 10:00 UTC |
| Qualifying timestamp | 10:05 UTC |

Participating source IP addresses:

- `192.0.2.10`
- `198.51.100.20`
- `203.0.113.30`

The detection threshold was satisfied when the third distinct source IP appeared on the sixth failed authentication event.

The qualifying evidence therefore contains six failed authentication events. The event targeting `root` was not combined with the `admin` activity.

### 4.3 Successful Authentication Correlation

A successful password authentication event for `admin` was recorded at `10:06 UTC` from:

`203.0.113.30`

This address participated in the qualifying failed authentication activity.

The event occurred within the configured ten-minute correlation period and was therefore reported as a correlated successful login requiring further investigation.

The available synthetic evidence does not establish whether the successful authentication was authorised or unauthorised.

## 5. Log Data Quality

The sample dataset produced the following data-quality results:

| Metric | Count |
|---|---:|
| Total lines | 9 |
| Parsed events | 8 |
| Invalid timestamps | 0 |
| Invalid IP addresses | 0 |
| Unparsed records | 1 |

The unparsed record was excluded from authentication correlation.

The analyser records invalid timestamps, invalid IP addresses and unparsed records separately to make data-quality limitations visible during an investigation.

## 6. Validation and Testing

The implementation was validated using automated unit tests and controlled log-file scenarios.

The dedicated test suite contains 17 automated tests covering:
- Failed SSH authentication parsing.
- Successful SSH authentication parsing.
- Invalid IP address handling.
- Detection of five failures from three source IP addresses.
- Qualification when the third source IP appears on the sixth failure.
- Insufficient source IP addresses.
- Insufficient failure counts.
- Separation of different usernames.
- Events outside the five-minute window.
- Inclusion of the exact five-minute boundary.
- Exclusion of successful events from the failure threshold.
- Exclusion of events occurring after qualification.
- Correlation of a successful login from a participating source IP.
- Exclusion of successful logins from unrelated source IP addresses.
- Inclusion of a successful login exactly ten minutes after qualification.
- Exclusion of successful logins beyond the ten-minute boundary.
- Exclusion of successful logins targeting a different username.

These tests include integration scenarios that exercise successful-login correlation through the complete log-analysis function.

Additional manual scenarios tested:
- Five failures originating from only two source IP addresses.
- Failed attempts distributed across different usernames.

The complete repository regression suite passed 78 tests, including the 17 tests introduced for this analyser.

## 7. Investigation Recommendations

When this detection pattern appears in an operational environment, a security analyst should:

1. Review the complete SSH authentication timeline for the affected account.
2. Establish whether the successful login was expected and authorised.
3. Examine the source IP addresses using approved threat-intelligence and network investigation resources.
4. Review session activity and commands executed after successful authentication.
5. Check for privilege escalation, account modification and other suspicious post-authentication activity.
6. Preserve relevant authentication logs and supporting evidence.
7. Escalate confirmed or strongly suspected unauthorised access according to the organisation's incident-response procedures.

Blocking source IP addresses or disabling accounts should be based on investigation findings and the organisation's response procedures, rather than this detection result alone.

## 8. Limitations

The analyser has the following limitations:

- It recognises the SSH authentication message formats defined in its parsing expressions; unsupported formats may not be parsed.
- It requires timezone-aware timestamps.
- It detects the first qualifying correlation window for each username rather than reporting every repeated qualifying window.
- Successful-login correlation is limited to participating source IP addresses and the configured ten-minute period.
- The analyser does not establish the identity or intent of an external source.
- A correlated successful login is an investigation lead, not proof of compromise.
- The synthetic dataset does not represent confirmed malicious activity.
- Detection thresholds are configurable in the source code and may require tuning for a production environment.

## 9. Conclusion

The distributed SSH brute-force correlation analyser successfully identifies a defined pattern of repeated SSH authentication failures targeting one username from multiple source IP addresses.

Testing demonstrated that the implementation can distinguish qualifying distributed activity from scenarios involving insufficient source IP addresses, insufficient failure counts, different target usernames and events outside the configured time window.

The successful-login correlation capability adds investigative value by highlighting potentially relevant authentication events after a qualifying pattern is detected.

The tool provides a foundation for further development of Python-based security monitoring and SOC investigation capabilities.

## 10. Technical Reference

**Implementation:** `tools/ssh_ip_correlation_analyser.py`

**Automated tests:** `tests/test_ssh_ip_correlation_analyser.py`

**Sample dataset:** `sample-data/sample_ssh_correlation.log`



**Execution using the included sample dataset:**

```bash
python3 tools/ssh_ip_correlation_analyser.py
```

**Execution using another SSH authentication log:**

```bash
python3 tools/ssh_ip_correlation_analyser.py /path/to/auth.log
```

Replace `/path/to/auth.log` with the actual path to the log file.
