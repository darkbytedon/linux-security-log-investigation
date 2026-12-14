# Linux Security Investigation and Assessment

A collection of documented Linux security investigations and Python-based tools covering authentication activity, security logs, system event analysis, vulnerability assessment, and security configuration review.

## Project Overview

This repository contains technical security investigation reports and supporting tools developed through assessments of an Ubuntu Linux environment running under Windows Subsystem for Linux (WSL2).

The work focuses on examining system activity, reviewing authentication records, identifying security configuration weaknesses, analysing security events, and documenting findings with appropriate scope and limitations.

## Security Investigations

### 1. Linux Authentication and System Log Review

**Report:** [Linux Authentication and System Log Review](linux-authentication-and-system-log-review.md)

Areas examined:
- Linux authentication and system logs
- Sudo activity and privileged operations
- System journal entries
- Service warnings and operational events
- Interpretation of log evidence and investigation limitations

### 2. Linux System Event and Authentication Investigation

**Report:** [Linux System Event and Authentication Investigation](linux-system-event-and-authentication-investigation.md)

Areas examined:
- Authentication failure analysis
- Successful privileged activity
- SSH-related log review and telemetry limitations
- Login accounting and session investigation
- Process and terminal correlation
- System journal errors
- Evidence preservation and application cleanup verification

**Supporting evidence:**
- [Authentication findings](evidence/authentication-findings.txt)
- [System journal findings](evidence/system-journal-findings.txt)
- [Session investigation findings](evidence/session-investigation-findings.txt)
- [Application cleanup verification](evidence/application-cleanup-verification.txt)

### 3. Linux Vulnerability and Security Configuration Assessment

**Report:** [Linux Vulnerability and Security Configuration Assessment](linux-vulnerability-and-security-configuration-assessment.md)

Areas examined:
- Installed package versions and available security updates
- Linux firewall configuration
- Authentication and password policy
- SUID and SGID permissions
- Linux file capabilities
- Account and shadow-file permissions
- Running services and network listeners
- Security configuration observations and remediation recommendations

### 4. Linux Authentication Security Investigation

**Report:** [Linux Authentication Security Investigation](reports/linux-authentication-security-investigation.md)

A focused investigation of Linux authentication security, including authentication records, privileged activity, relevant system evidence, findings, and recommendations.

### 5. SSH Authentication Log Analysis

**Report:** [SSH Authentication Log Analysis](reports/ssh-authentication-log-analysis.md)

A Python-based security log analysis tool for identifying repeated SSH authentication failures and potential account-targeting activity.

Areas examined:
- Username-based authentication failure analysis
- Source IP correlation
- Single-account and multi-account targeting detection
- Five-failure threshold within a five-minute window
- Timestamp and source IP validation
- Malformed log record reporting
- Automated regression testing with Python unittest

**Supporting implementation:**
- `tools/ssh_authentication_analyser.py`
- `tests/test_analyser.py`
- `sample-data/sample_auth.log`

**Validation:** Seven automated tests passed.

### 6. SSH Session and Post-Authentication Investigation

**Report:** [SSH Session and Post-Authentication Investigation](DAY27-SSH-SESSION-AND-POST-AUTHENTICATION-INVESTIGATION.md)

A Python-based investigation tool for analysing SSH authentication, session activity, sudo command execution, and account-creation events from Linux system journal records.

Areas examined:
- Successful and failed SSH authentication
- SSH session opening and closure
- Chronological security-event timeline construction
- Sudo command attribution and target-user extraction
- Account creation event identification
- IPv4 and IPv6 source address extraction
- Timestamp parsing and chronological sorting
- Automated testing with Python unittest

**Supporting implementation:**
- `tools/ssh_post_authentication_analyser.py`
- `tests/test_ssh_post_authentication_analyser.py`

**Validation:** Sixteen dedicated automated tests passed. The complete project test suite passed all 78 tests.

### 7. SSH Brute-Force and Successful-Login Correlation Analysis

**Report:** [SSH Brute-Force and Successful-Login Correlation Analysis](reports/ssh-brute-force-and-successful-login-correlation.md)

A Python-based security analysis tool that correlates repeated SSH authentication failures with subsequent successful authentication.

Areas examined:
- Failed SSH password authentication
- Successful password and public-key authentication
- Username and source IP correlation
- Five-failure threshold within a five-minute window
- Successful-login correlation within ten minutes after the threshold is reached
- IPv4 and IPv6 validation
- Timestamp parsing and timezone normalisation
- Malformed authentication record reporting
- Automated regression testing

**Supporting implementation:**
- `tools/ssh_brute_force_correlation_analyser.py`
- `tests/test_ssh_brute_force_correlation_analyser.py`
- `sample-data/sample_ssh_correlation.log`

**Validation:** Eighteen dedicated automated tests passed.

### 8. SSH Password-Spraying Detection and Investigation

**Report:** [SSH Password-Spraying Detection and Investigation](reports/ssh-password-spraying-investigation.md)

A Python-based security analysis tool that identifies SSH password-spraying patterns by analysing failed authentication attempts across multiple usernames from the same source IP.

Areas examined:
- Source IP-based authentication event grouping
- Distinct username counting
- Five-failure threshold within a rolling five-minute window
- Suspicious and high-suspicion severity classification
- Successful-login correlation within ten minutes after the threshold is reached
- IPv4 and IPv6 validation
- Timestamp parsing and UTC normalisation
- Malformed authentication record reporting
- Automated regression testing

Supporting implementation:
- `tools/ssh_password_spraying_analyser.py`
- `tests/test_ssh_password_spraying_analyser.py`
- `sample-data/sample_ssh_password_spraying.log`

**Validation:** Twenty dedicated automated tests passed. The complete project test suite passed all 78 tests.

**Limitation:** SSH authentication logs do not normally reveal the passwords submitted. The analyser identifies password-spraying-like patterns but cannot prove that the same password was used across accounts.


### 9. Distributed SSH Brute-Force Investigation

**Report:** [Distributed SSH Brute-Force Investigation](reports/distributed-ssh-brute-force-investigation.md)

A Python-based security analysis tool that identifies distributed SSH brute-force activity by correlating failed authentication attempts against the same username across multiple source IP addresses.

Areas examined:
- Failed SSH authentication across multiple source IP addresses
- Username-based event correlation
- Minimum of five failures from at least three distinct source IPs
- Rolling five-minute detection window
- Successful-login correlation after detection qualification
- Ten-minute successful-login correlation window
- IPv4 and IPv6 address validation
- Timestamp parsing and UTC normalisation
- Malformed authentication record reporting
- Automated regression testing

**Supporting implementation:**
- `tools/ssh_ip_correlation_analyser.py`
- `tests/test_ssh_ip_correlation_analyser.py`
- `sample-data/sample_ssh_correlation.log`

**Validation:** Seventeen dedicated automated tests passed. The complete project test suite passed all 78 tests.

**Limitation:** Correlated successful authentication is an investigation lead, not proof of account compromise. The analyser currently reports only the first qualifying detection window per username.

## Tools and Technologies

- Python 3
- Ubuntu Linux on WSL2
- Bash and Linux command-line utilities
- `journalctl`
- `grep`
- `systemctl`
- `ss`
- `ps`
- `lslogins`
- `find`
- `getcap`
- `dpkg` and APT
- Python `unittest`
- Git and GitHub

## Technical Skills Demonstrated

- Linux security log analysis
- SSH authentication investigation
- Session and privileged activity investigation
- Python security automation
- Event parsing and classification
- Source IP validation and correlation
- Chronological event timeline construction
- Process and session investigation
- Vulnerability and patch assessment
- Linux permissions and access-control review
- Firewall and service configuration assessment
- Evidence collection and preservation
- Technical security reporting
- Risk identification and remediation recommendations
- Automated testing and validation

## Environment and Scope

Assessments were conducted in a local Ubuntu Linux environment running under WSL2.

Findings are limited to the system configuration, logs, package information, and evidence available within that environment. The Windows host, Windows Firewall, external network infrastructure, and production systems were not included unless explicitly stated in an individual report.

The reports distinguish confirmed observations from potential weaknesses and operational limitations. Absence of evidence in the reviewed sources is not treated as proof that an event did not occur.

All security testing was conducted in an authorised local environment.

## Repository Owner

**Cybersecurity Portfolio**

GitHub: [@darkbytedon](https://github.com/darkbytedon)
