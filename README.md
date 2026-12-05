# Security Log Analyzer and Automated Alert System

## 1. Project Overview

The **Security Log Analyzer and Automated Alert System** is a Python-based cybersecurity project designed to analyze Windows Security Log events, identify suspicious activities through rule-based detection, generate security alerts, and store analysis results.

The current prototype processes an authorized or prepared CSV log dataset. It validates and normalizes records, applies detection rules, generates alerts with severity levels and supporting evidence, and stores results in SQLite, CSV, and JSON formats.

## 2. Aim and Objectives

The main aim is to develop a system that helps identify potentially suspicious activities from Windows Security Log events.

Objectives:

- Analyze authorized Windows Security Log data.
- Parse and normalize log records.
- Identify malformed or incomplete records.
- Detect suspicious activities using transparent rule-based detection.
- Generate alerts with severity levels and supporting evidence.
- Store alerts in SQLite, CSV, and JSON formats.
- Generate summary reports for security analysis.
- Evaluate the system through repeatable testing.

## 3. Project Scope

The current implemented scope includes:

- CSV-based log input.
- Record validation and normalization.
- Rejected-record reporting.
- Four rule-based detection mechanisms.
- Automated alert generation.
- Persistent alert storage and summary generation.
- Unit and integration testing.

The project also includes supervisor-approved planned extensions for authorized multi-computer monitoring and File Integrity Monitoring (FIM). These extensions are not yet part of the current implemented prototype.

## 4. Implemented Features

- CSV log parsing and event normalization.
- Invalid record handling and rejected-record reporting.
- Rule-based detection engine.
- Four detection rules (R1–R4).
- Automated security alert generation.
- Alert severity classification.
- Supporting evidence for generated alerts.
- SQLite database storage.
- CSV and JSON alert exports.
- Summary generation by severity and detection rule.
- Unit and integration testing.
- Performance and repeatability testing.

## 5. Detection Rules

| Rule ID | Detection Description | Detection Condition | Severity |
|---|---|---|---|
| R1 | Repeated Failed Logins | At least 5 failed logins for the same username and source IP within 5 minutes | Medium |
| R2 | Successful Login After Failures | At least 2 failed logins followed by a successful login for the same username and source IP within 10 minutes | High |
| R3 | User Added to Local Administrators Group | Event ID 4732 associated with the local Administrators group | High |
| R4 | Unusual Activity Volume | At least 6 successful logins for the same username and computer within 60 seconds | Medium |

The rules use defined conditions and thresholds. A generated alert indicates a rule match and does not, by itself, prove malicious intent.

## 6. System Architecture

The system follows this processing flow:

1. **Input:** Load the prepared CSV log dataset.
2. **Parser:** Validate records and identify malformed data.
3. **Normalization:** Convert accepted records into a consistent event format.
4. **Detection Engine:** Apply the four detection rules.
5. **Alert Manager:** Generate alerts with IDs, severity, reasons, and supporting evidence.
6. **Storage:** Save alerts in SQLite, CSV, and JSON.
7. **Reporting:** Generate a summary of processed events and alerts.

## 7. Technologies and Requirements

- Python 3
- SQLite
- CSV and JSON
- Python standard-library modules
- Visual Studio Code
- Git and GitHub
- Windows environment for the current development setup

The current implementation uses Python standard-library modules and does not require additional third-party Python packages.

## 8. Project Structure

```text
security-log-analyzer/
│
├── data/
│   ├── raw/
│   ├── processed/
│   └── test/
│
├── docs/
│   └── evidence/
│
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

## 9. Installation and Setup

Follow these steps to set up the project on Windows.

### Step 1: Clone the Repository

```powershell
git clone <https://github.com/SyedAbdullahKazmi/security-log-analyzer.git>
```

### Step 2: Open the Project Folder

```powershell
cd security-log-analyzer
```

### Step 3: Create a Virtual Environment

```powershell
python -m venv venv
```

### Step 4: Activate the Virtual Environment

```powershell
.\venv\Scripts\Activate.ps1
```

### Step 5: Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

The current project uses Python standard-library modules only, so no external packages are required at this stage.

## 10. Configuration

The detection rules and their thresholds are defined in:

```text
src/detection/rules.py
```

The current detection thresholds are:

- R1: 5 failed logins within 5 minutes.
- R2: 2 failed logins followed by a successful login within 10 minutes.
- R3: Event ID 4732 associated with the local Administrators group.
- R4: 6 successful logins within 60 seconds.

Thresholds can be adjusted in the detection code when testing different scenarios.

## 11. Usage

Make sure the virtual environment is activated and the terminal is open in the project root directory.

Run the integrated analyzer:

```powershell
python -m src.detection.run_detection
```

The system loads the prepared dataset, processes accepted records, applies the detection rules, generates alerts, and saves the results.

The current test dataset is:

```text
data/test/dataset_v1.csv
```

## 12. Output Files

The system generates the following files in `data/processed/`:

| File | Description |
|---|---|
| `alerts.csv` | Security alerts in CSV format |
| `alerts.json` | Security alerts in JSON format |
| `security_alerts.db` | SQLite database containing alert records |
| `summary.json` | Summary of processed events, alerts, severity counts, and rule counts |
| `rejected_records.json` | Records rejected during CSV parsing |

## 13. Testing

Run the complete test suite using:

```powershell
python -m unittest discover -s tests -v
```

The testing process covers:

- CSV parser validation.
- Detection rule testing.
- Positive and negative detection scenarios.
- Time-window boundary conditions.
- Alert generation and evidence.
- Storage functionality.
- Integration testing.
- Performance testing.
- Repeatability testing.
- Malformed and invalid input handling.

**Latest recorded test result:** 42 tests passed.

## 14. Performance and Evaluation

The current prototype was tested using the prepared dataset.

| Measurement | Recorded Result |
|---|---:|
| Accepted events | 17 |
| Rejected events | 0 |
| Generated alerts | 4 |
| Medium severity alerts | 2 |
| High severity alerts | 2 |
| Processing time | 0.002624 seconds |

The recorded processing time covers CSV loading, detection, and alert generation. It does not include storage writing.

Repeatability testing was also performed. Two consecutive runs produced consistent event counts, alert counts, rule IDs, and severity results.

These results represent testing on the current small prepared dataset and should not be treated as proof of real-world detection accuracy or large-scale performance.

## 15. Limitations

- The current prototype processes prepared CSV log data.
- Direct live monitoring of multiple computers has not yet been implemented.
- File Integrity Monitoring has not yet been implemented.
- Testing has been performed on a small prepared dataset.
- Large-scale performance and real-world detection accuracy have not been established.
- Detection rules identify matching activity patterns; they do not confirm malicious intent.

## 16. Planned Extensions

### 1. Authorized Multi-Computer Monitoring

Transparent monitoring agents will be installed and registered on selected computers with owner or administrator permission. Permitted security events will be securely forwarded to the central analyzer.

### 2. File Integrity Monitoring (FIM)

The system will monitor selected authorized files and folders to detect file creation, modification, and deletion. SHA-256 hashes and file metadata will be used to identify changes. File contents will not be uploaded by default.

### 3. GUI Dashboard

A graphical dashboard is planned to display security alerts, severity counts, detection rules, and analysis summaries using the system's saved results.

## 17. Security and Privacy

The project is intended for authorized security monitoring and analysis.

- Monitoring must be performed only with appropriate owner or administrator permission.
- Any future monitoring agents will operate transparently.
- Only permitted security events and selected monitoring information should be collected.
- Sensitive information and unnecessary personal data should be minimized in stored outputs.
- File contents will not be uploaded by default for the planned FIM extension.

## 18. Documentation and Evidence

Project documentation, design details, testing reports, and supporting evidence are maintained in the `docs/` directory.

The testing evidence is maintained in:

```text
docs/evidence/
```

These materials support project reproducibility and demonstrate the development and testing process.

## 19. Current Project Status

- Weeks 1–4: Initial setup, dataset preparation, requirements, architecture, and system design completed.
- Week 5: CSV parser, normalization, and parser testing completed.
- Week 6: Initial detection rules R1 and R4 completed.
- Week 7: Detection rules R2 and R3, alert generation, and alert design completed.
- Week 8: Persistent storage, CSV/JSON exports, summary generation, and storage testing completed.
- Week 9: Unit testing, integration testing, performance testing, repeatability testing, test documentation, and evidence collection completed.

**Current prototype result:** 17 events processed, 4 alerts generated, and 42 tests passed.