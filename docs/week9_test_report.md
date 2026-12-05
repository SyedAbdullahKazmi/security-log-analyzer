
# Week 9 – Testing Report

## 1. Objective
The objective of Week 9 was to test the Security Log Analyzer and Automated Alert System through unit testing, integration testing, malformed-input testing, edge-case testing, performance testing, and repeatability testing.

## 2. Test Environment
- Operating System: Windows 10
- Programming Language: Python
- Python Version: 3.14.6
- IDE: Visual Studio Code
- Testing Framework: Python unittest
- Test Dataset: data/test/dataset_v1.csv

## 3. Unit Testing
The parser, detection rules, metadata loader, storage manager, alert manager, and Week 7 detection rules were tested.

Final complete test suite result: 41 tests passed.

## 4. Detection Rule Testing
All four detection rules were tested with positive, negative, and applicable boundary scenarios.

- R1: Repeated Failed Logins
- R2: Successful Login After Failed Attempts
- R3: Privileged Account Change
- R4: Unusual Activity Volume

## 5. Malformed Input Testing
Parser tests covered invalid timestamps, missing required fields, extra CSV values, missing required columns, and blank rows.

The parser's accepted and rejected record handling was verified through unit tests.

## 6. Integration Testing
The complete workflow was tested:

CSV Input → Parser → Detection Engine → Alert Manager → CSV/JSON/SQLite Storage.

Results:
- Accepted events: 17
- Rejected events: 0
- Total alerts: 4
- Medium alerts: 2
- High alerts: 2
- R1 findings: 1
- R2 findings: 1
- R3 findings: 1
- R4 findings: 1

All four alerts were verified in CSV, JSON, and SQLite outputs. The integration test used temporary storage.

## 7. Performance Testing
The parser, detection engine, and alert manager were measured together.

- Accepted events: 17
- Rejected events: 0
- Findings: 4
- Alerts: 4
- Processing time: 0.002624 seconds

Note: Storage writing was not included in this measurement. The result applies only to the tested dataset and environment.

## 8. Repeatability Testing
The same dataset and configuration were processed twice.

Both runs produced:
- 17 accepted events
- 0 rejected events
- 4 alerts
- Rules: R1, R2, R3, R4
- Severity: 2 High and 2 Medium

Result: PASS. Both runs produced consistent results.

## 9. Overall Result
The complete automated test suite passed 41 tests. Integration, performance, and repeatability checks completed successfully.

## 10. Limitations
- Performance was measured on a small 17-event dataset.
- Large-scale and multi-computer performance has not yet been evaluated.
- Test data is synthetic and does not establish real-world detection accuracy.
- Evaluation metrics such as precision, recall, F1-score, and false-positive rate are planned for Week 10.
