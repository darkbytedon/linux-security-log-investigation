
# SSH Authentication Log Analysis

## 1. Executive Summary

This project implements a Python-based SSH authentication log analyser designed to identify repeated failed login attempts and suspicious authentication patterns.

The analyser correlates failed authentication events by username and source IP address, applies a fixed detection threshold, and reports potential single-account and multi-account targeting activity.

Testing was conducted using synthetic SSH authentication logs in an authorised local development environment.

## 2. Objectives

- Identify repeated SSH authentication failures by username.
- Correlate failed authentication attempts by source IP address.
- Detect potential single-account and multi-account targeting patterns.
- Apply a five-failure threshold within a five-minute window.
- Validate timestamps and source IP addresses.
- Report malformed and unparsed authentication records.
- Verify detection behaviour through automated tests.

## 3. Tools and Technologies

- Python 3
- Regular expressions
- `datetime`
- `ipaddress`
- `collections.Counter`
- `collections.defaultdict`
- `argparse`
- `unittest`
- Linux command line

## 4. Detection Methodology

The analyser processes SSH failed-password records and extracts:

- Event timestamp
- Target username
- Source IP address

Timestamps are validated and normalised to UTC. Source IP addresses are validated using Python's `ipaddress` module.

Events are grouped independently by username and source IP address.

A sliding-window detection method checks whether at least five failed attempts occur within a five-minute period.

The time-window comparison includes events occurring exactly at the five-minute boundary.

### Detection classifications

**Single-account targeting**

Repeated failed authentication attempts from one source IP against one username within the five-minute detection window.

**Multi-account targeting**

Repeated failed authentication attempts from one source IP against multiple usernames within the five-minute detection window.

These classifications describe observed patterns. They do not independently establish malicious intent.

## 5. Validation and Data Quality

The analyser includes validation for:

- Invalid source IP addresses
- Invalid timestamps
- Missing timezone information
- Failed-password records that do not match the expected log format

Invalid records are excluded from detection calculations and reported in the data-quality summary.

## 6. Test Results

Seven automated regression tests were executed successfully.

| Test scenario | Expected result | Outcome |
|---|---|---|
| Multi-account targeting | Alert | PASS |
| Multiple source IP addresses | Separate IP analysis | PASS |
| Invalid source IP | Count invalid entry | PASS |
| Single-account targeting | Alert | PASS |
| Default sample log | Load and analyse successfully | PASS |
| Five failures outside the window | No alert | PASS |
| Exact five-minute boundary | Alert | PASS |

Additional manual validation confirmed the expected behaviour of the individual test scenarios.

**Automated test result: 7 passed, 0 failed.**

## 7. Running the Analyser

Run from the project root:

```bash
python3 tools/ssh_authentication_analyser.py
```

To analyse a specific log file:

```bash
python3 tools/ssh_authentication_analyser.py tests/test_threshold.log
```

Run the automated test suite:

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

## 8. Project Structure

```text
sample-data/
    sample_auth.log

tests/
    test_analyser.py
    test_boundary_window.log
    test_invalid_ip.log
    test_multiple_ips.log
    test_outside_window.log
    test_single_account.log
    test_threshold.log

tools/
    ssh_authentication_analyser.py
```

## 9. Security Relevance

The project demonstrates practical security monitoring concepts relevant to Security Operations Centre (SOC) investigations, including:

- Authentication event analysis
- Source IP correlation
- Account targeting detection
- Time-based event correlation
- Input validation
- Automated regression testing
- Security investigation documentation

## 10. Limitations

- The supplied logs are synthetic and do not represent confirmed real-world attacks.
- The detection threshold is fixed at five failures within five minutes.
- The analyser uses the expected SSH failed-password log format; other formats may require additional parsing logic.
- A source IP address may represent multiple users behind a shared network.
- The tool does not establish attacker identity or intent.
- The analyser identifies the first qualifying window for each username or source IP rather than reporting every qualifying window.
- The tool does not block IP addresses or modify SSH configuration.
- Its findings are limited to the records supplied to it.

## 11. Conclusion

The project successfully demonstrates a Python-based approach to analysing SSH authentication failures using username and source IP correlation.

All seven automated regression tests passed, including tests for time-window boundaries and attempts distributed beyond the detection window.

The analyser provides a foundation for further development of Linux authentication monitoring and SOC investigation automation.
