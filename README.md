# Linux Security Investigation and Assessment

A collection of documented Linux security investigations covering authentication activity, system event analysis, security logs, vulnerability assessment, and system configuration review.

## Project Overview

This repository contains technical security investigation reports and supporting evidence produced through assessments of an Ubuntu Linux environment running under Windows Subsystem for Linux (WSL2).

The work focuses on examining system activity, reviewing authentication records, identifying security configuration weaknesses, assessing available security updates, and documenting findings with appropriate scope and limitations.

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

## Tools and Technologies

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
- Git and GitHub

## Technical Skills Demonstrated

- Linux security log analysis
- Authentication and privileged activity investigation
- System event correlation
- Process and session investigation
- Vulnerability and patch assessment
- Linux permissions and access-control review
- Firewall and service configuration assessment
- Evidence collection and preservation
- Technical security reporting
- Risk identification and remediation recommendations

## Environment and Scope

Assessments were conducted in a local Ubuntu Linux environment running under WSL2.

Findings are limited to the system configuration, logs, package information, and evidence available within that environment. The Windows host, Windows Firewall, external network infrastructure, and production systems were not included unless explicitly stated in an individual report.

The reports distinguish confirmed observations from potential weaknesses and operational limitations. Absence of evidence in the reviewed sources is not treated as proof that an event did not occur.

All security testing was conducted in an authorised local environment.

## Repository Owner

**Cybersecurity Portfolio**

GitHub: [@darkbytedon](https://github.com/darkbytedon)
