# Week 9 – Testing Plan

## 1. Purpose

The purpose of Week 9 is to verify the correctness, reliability, and consistency of the Security Log Analyzer and Automated Alert System.

Testing will cover individual modules, complete system integration, malformed input, edge cases, performance, and repeatability.

## 2. Testing Scope

The following components will be tested:

- CSV Parser
- Event Normalization
- Detection Engine (R1, R2, R3, R4)
- Alert Manager
- Storage Manager
- Integrated analysis workflow

## 3. Testing Categories

| Test Category | Purpose |
|---|---|
| Unit Testing | Verify individual functions and modules |
| Positive Testing | Confirm suspicious activity generates the expected alert |
| Negative Testing | Confirm normal activity does not generate an incorrect alert |
| Boundary Testing | Verify behavior just below, at, and above configured thresholds |
| Malformed Input Testing | Check missing fields, invalid timestamps, and malformed rows |
| Integration Testing | Verify parser, detection, alert generation, and storage work together |
| Performance Testing | Measure processing time for a documented dataset |
| Repeatability Testing | Confirm repeated runs produce consistent results |

## 4. Detection Rule Thresholds

| Rule | Condition | Threshold |
|---|---|---|
| R1 | Repeated failed logins | 5 events within 5 minutes |
| R2 | Successful login after failures | At least 2 failures followed by success within 10 minutes |
| R3 | Privileged account change | User added to local Administrators group |
| R4 | Unusual successful login volume | 6 events within 60 seconds |

## 5. Test Environment

- Operating System: Windows
- Programming Language: Python
- Python Environment: Virtual Environment (venv)
- Testing Framework: Python unittest
- Storage: SQLite, CSV, JSON
- IDE: Visual Studio Code

Exact Python version and machine specifications will be recorded in the final test report.

## 6. Expected Outcomes

- Valid records should be parsed and normalized correctly.
- Invalid records should be rejected safely and reported.
- Detection rules should generate alerts only when their documented conditions are met.
- Alerts should contain the correct rule, severity, timestamp, and supporting evidence.
- Storage outputs should contain consistent alert information.
- Repeated execution should produce consistent results for the same dataset and configuration.
- Performance results should include dataset size and processing time.

## 7. Defect Management

Every identified defect will be recorded with:

- Defect ID
- Description
- Steps to reproduce
- Expected result
- Actual result
- Root cause
- Fix applied
- Retest result

## 8. Testing Tools

Python unittest will be used for automated tests. SQLite queries and generated CSV/JSON files will be used to verify persistent storage. PowerShell commands may be used to execute tests and inspect outputs.

## 9. Limitations

The project currently uses a small prepared dataset containing synthetic security events. Test results demonstrate behavior against the documented cases and do not establish real-world detection accuracy.