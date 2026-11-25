# Security Log Analyzer and Automated Alert System

## Overview
The Security Log Analyzer and Automated Alert System is a Python-based cybersecurity project designed to analyze Windows Security Log events, identify suspicious activities through rule-based detection, generate security alerts, and store analysis results.

The system processes authorized or prepared security log datasets and provides alert evidence, severity levels, and summary reports.

## Objectives
- Analyze Windows Security Log events.
- Parse and normalize log records.
- Detect suspicious activities using rule-based detection.
- Generate alerts with severity levels and supporting evidence.
- Store alerts in SQLite, CSV, and JSON formats.
- Generate summary reports for security analysis.
- Support future authorized multi-computer monitoring and File Integrity Monitoring (FIM).

## Technologies
- Python
- SQLite
- CSV and JSON
- Git and GitHub
- Visual Studio Code

## Implemented Features
- CSV log parsing and event normalization.
- Invalid record handling and rejected-record reporting.
- Rule-based detection engine.
- Automated security alert generation.
- Alert severity classification.
- Supporting evidence for generated alerts.
- Persistent storage using SQLite.
- CSV and JSON alert exports.
- Summary generation by severity and detection rule.
- Unit testing for parser, detection rules, metadata, and storage modules.

## Detection Rules

| Rule ID | Detection Description | Severity |
|---|---|---|
| R1 | Repeated failed login attempts | Medium |
| R2 | Successful login after multiple failed attempts | High |
| R3 | User added to local Administrators group | High |
| R4 | Unusual volume of successful logins | Medium |

## Project Structure

```text
security-log-analyzer/
│
├── data/
│   ├── raw/
│   ├── processed/
│   └── test/
│
├── docs/
├── src/
│   ├── parser/
│   ├── detection/
│   ├── storage/
│   └── evaluation/
│
├── tests/
├── README.md
└── requirements.txt
```

## How to Run

1. Activate the Python virtual environment.
2. Open the project terminal in the root directory.
3. Run the analyzer:

```bash
python -m src.detection.run_detection
```

The system processes the prepared dataset, detects suspicious activities, generates alerts, and saves the results.

## Output Files

The system generates the following files in `data/processed/`:

- `alerts.csv` — Security alerts in CSV format.
- `alerts.json` — Security alerts in JSON format.
- `security_alerts.db` — SQLite database containing alert records.
- `summary.json` — Summary of processed events, alerts, severity counts, and rule counts.
- `rejected_records.json` — Records rejected during CSV parsing.

## Running Tests

Run the complete test suite:

```bash
python -m unittest discover -s tests -v
```

## Current Project Status

- Week 1–7: Initial setup, dataset preparation, system design, parsing, detection rules, and alert generation completed.
- Week 8: Persistent storage, CSV/JSON exports, summary generation, and storage testing in progress.
- Latest test result: 24 tests passed.
- Latest prototype result: 17 events processed and 4 alerts generated.
- Week 8: Persistent storage, CSV/JSON exports, summary generation, and storage testing completed.
- Integrated prototype v1 completed.
- Latest test result: 24 tests passed.

## Planned Extensions

### 1. Authorized Multi-Computer Monitoring
Transparent monitoring agents will be installed and registered on authorized computers with owner or administrator permission. Permitted security events will be securely forwarded to the central analyzer.

### 2. File Integrity Monitoring (FIM)
The system will monitor selected authorized files and folders to detect file creation, modification, and deletion. SHA-256 hashes and file metadata will be used to identify changes. File contents will not be uploaded by default.

## Security and Privacy
The system is intended for authorized security monitoring and analysis. Monitoring agents will operate transparently with appropriate permission. Sensitive information and unnecessary personal data should be minimized in stored outputs.

