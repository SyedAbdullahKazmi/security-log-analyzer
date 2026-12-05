# Week 8 – Storage and Persistent Output Implementation

## 1. Introduction

In Week 8, persistent storage and summary generation were implemented in the Security Log Analyzer and Automated Alert System.

The purpose of this phase was to ensure that generated security alerts could be saved in different formats and reviewed after the detection process.

## 2. Storage Implementation

A storage manager module was created at:

`src/storage/storage_manager.py`

The storage manager provides the following functions:

- Save generated alerts into an SQLite database.
- Export alerts into JSON format.
- Export alerts into CSV format.
- Generate a summary report containing processed event counts and alert statistics.

## 3. SQLite Database

SQLite was used for persistent storage.

The database file is:

`data/processed/security_alerts.db`

The alerts table stores the following information:

- Alert ID
- Timestamp
- Event category
- Rule ID and rule name
- Severity
- Affected entity
- Reason
- Source IP
- Computer
- Supporting evidence

The database currently stores the latest analysis batch. Previous batch records are cleared before new results are inserted.

## 4. JSON and CSV Exports

The system generates two additional output files:

**JSON Output**

File: `data/processed/alerts.json`

This file stores alerts in structured JSON format, including supporting evidence.

**CSV Output**

File: `data/processed/alerts.csv`

This file stores alert information in tabular format for easy review and analysis.

## 5. Summary Generation

The storage manager generates:

`data/processed/summary.json`

The summary contains:

- Number of events processed
- Total generated alerts
- Alert counts by severity
- Alert counts by detection rule

## 6. Integration with Detection Engine

The storage manager was integrated with:

`src/detection/run_detection.py`

After the detection engine generates findings, the alert manager converts them into structured alerts. The storage manager then saves the alerts and generates the summary.

## 7. Testing and Results

Four storage tests were created in:

`tests/test_storage_manager.py`

The tests verify:

1. JSON export functionality.
2. CSV export functionality.
3. SQLite database storage.
4. Summary generation.

All four storage tests passed successfully.

The complete project test suite was also executed.

**Overall test result:**
- Total tests: 24
- Passed: 24
- Failed: 0

## 8. Integrated Prototype Results

The integrated prototype was executed using the prepared test dataset.

The following results were obtained:

| Metric | Result |
|---|---:|
| Events processed | 17 |
| Rejected events | 0 |
| Total alerts | 4 |
| Medium severity alerts | 2 |
| High severity alerts | 2 |

**Detection rule results:**

| Rule ID | Generated Alerts |
|---|---:|
| R1 | 1 |
| R2 | 1 |
| R3 | 1 |
| R4 | 1 |

The SQLite database was also verified and contained four alert records after the integrated execution.

## 9. Output Files

The following files are generated inside `data/processed/`:

- `alerts.csv`
- `alerts.json`
- `security_alerts.db`
- `summary.json`

## 10. Limitations and Future Extensions

The current implementation processes the prepared security log dataset and stores the resulting alerts.

The supervisor-approved extensions remain part of the overall project scope:

**Authorized Multi-Computer Monitoring:** Transparent agents will be installed and registered on authorized computers with owner or administrator permission. Permitted security events will be securely forwarded to the central analyzer.

**File Integrity Monitoring (FIM):** Selected authorized files and folders will be monitored for creation, modification, and deletion using file metadata and SHA-256 hashes. File contents will not be uploaded by default.

These extensions are planned for subsequent implementation and are not claimed as completed in this phase.

## 11. Conclusion

Week 8 established persistent storage and summary reporting for the Security Log Analyzer and Automated Alert System. The integrated prototype successfully processed 17 events, generated four alerts, and saved the results in SQLite, CSV, and JSON formats. All 24 project tests passed successfully.