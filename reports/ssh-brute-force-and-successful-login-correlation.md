
# SSH Brute-Force and Successful-Login Correlation Analysis

## 1. Objective

Develop and validate a Python-based SSH authentication analysis tool that identifies repeated authentication failures followed by successful authentication from the same source IP address and against the same username.

## 2. Detection Scope

The analyser examines SSH authentication records for:

- Failed password authentication.
- Successful password authentication.
- Successful public-key authentication.
- Repeated failures associated with the same username and source IP.
- Successful authentication following a qualifying failure pattern.
- Invalid timestamps, invalid IP addresses and unparsed authentication records.

## 3. Detection Configuration

| Detection parameter | Value |
|---|---|
| Failed authentication threshold | 5 |
| Failure correlation window | 5 minutes |
| Successful-login correlation window | 10 minutes after the fifth qualifying failure |
| Correlation fields | Username and source IP |
| Supported IP versions | IPv4 and IPv6 |

## 4. Investigation Findings

The controlled sample dataset contains:

- Five failed password attempts against the `admin` account from `203.0.113.25`.
- A subsequent successful password authentication for the same account and source IP.
- Five failed password attempts against `testuser` from `198.51.100.40`, without a matching subsequent successful login in the configured correlation window.
- An unrelated successful public-key authentication for `operator`.

The first pattern generates a correlated-success alert. The second generates a failure-threshold finding. The unrelated successful login does not independently generate an alert.

## 5. Security Interpretation

Repeated authentication failures followed by successful authentication from the same source IP and against the same username may indicate successful password guessing or another suspicious authentication sequence.

However, correlation does not independently establish malicious activity or account compromise.

Possible legitimate explanations include repeated password entry errors, authorised testing, or activity by a legitimate user.

Additional investigation should examine:

- Whether the source IP belongs to an authorised user or device.
- Whether the login time is consistent with expected activity.
- Whether the account owner confirms the login.
- SSH session activity after authentication.
- Sudo commands and other privileged operations.
- Account changes and other persistence indicators.

## 6. Implementation

The Python analyser provides:

- Timestamp parsing and timezone normalisation.
- IPv4 and IPv6 validation.
- Username and source-IP event grouping.
- Five-failure rolling-window detection.
- Successful-login correlation.
- Malformed-record and data-quality reporting.
- Command-line execution with an optional log-file argument.
- Automated regression testing.

## 7. Limitations

The implementation analyses SSH authentication records in the supported syslog-style format.

It correlates events using username, source IP and timestamps. It does not establish that two events originated from the same human operator or device.

The successful-login correlation period is limited to ten minutes after the fifth qualifying failure. Events outside this period are not reported as correlated successes.

The analyser does not block IP addresses, disable accounts, change SSH configuration or automatically respond to alerts.

The sample data is controlled test data and is not evidence of a real-world compromise.

## 8. Conclusion

The analyser demonstrates how repeated authentication failures can be correlated with subsequent successful authentication to produce more meaningful security findings.

It extends basic authentication-failure detection by introducing event correlation and provides a foundation for more advanced SOC investigation workflows.
