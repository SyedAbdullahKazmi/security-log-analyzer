# Security Log Analyzer and Automated Alert System

## 1. Project Overview

The **Security Log Analyzer and Automated Alert System** is a Python-based cybersecurity project designed to monitor and analyze Windows Security Log events, identify potentially suspicious activities through rule-based detection, generate security alerts, and store analysis results.

The system supports two monitoring workflows:

1. Dataset-based security log analysis using CSV files.
2. Authorized multi-computer endpoint monitoring through a centralized HTTPS server.

The project also includes File Integrity Monitoring (FIM), which detects file creation, modification, and deletion in selected authorized folders.

The system uses Python, SQLite, CSV, JSON, HTTPS, TLS, and SHA-256 hashing.

## 2. Aim and Objectives

The main aim is to develop a centralized security monitoring system that helps identify suspicious activities and file changes on authorized Windows computers.

Objectives:

- Analyze authorized Windows Security Log data.
- Parse and normalize log records.
- Identify malformed or incomplete records.
- Detect suspicious activities using rule-based detection.
- Generate security alerts with severity levels and supporting evidence.
- Store analysis results in SQLite, CSV, and JSON.
- Support authorized endpoint monitoring across multiple computers.
- Securely forward endpoint events to a central server.
- Monitor selected files and folders for integrity changes.
- Generate alerts for file creation, modification, and deletion.
- Evaluate the system through repeatable testing.

## 3. Project Scope

The implemented project scope includes:

- CSV-based security log analysis.
- Record validation and normalization.
- Rejected-record reporting.
- Four Windows security detection rules (R1–R4).
- Automated security alert generation.
- SQLite database storage.
- CSV and JSON alert exports.
- Summary report generation.
- Unit and integration testing.
- Performance and repeatability testing.
- Case-level system evaluation.
- Central HTTPS server for endpoint event ingestion.
- Authorized multi-computer monitoring.
- Bearer-token authentication.
- TLS-secured endpoint communication.
- Centralized endpoint event storage and processing.
- File Integrity Monitoring using SHA-256 hashes and file metadata.
- Three FIM detection rules (FIM-01, FIM-02, FIM-03).

A GUI dashboard is planned as the next development extension.

## 4. Implemented Features

### Security Log Analysis

- CSV log parsing and event normalization.
- Invalid record handling and rejected-record reporting.
- Four rule-based detection mechanisms.
- Automated alert generation.
- Alert severity classification.
- Supporting evidence for generated alerts.
- SQLite database storage.
- CSV and JSON exports.
- Summary generation by severity and detection rule.

### Multi-Computer Monitoring

- Central HTTPS server.
- Authorized endpoint event ingestion.
- Endpoint-to-server communication over HTTPS.
- TLS certificate verification.
- Bearer-token authentication.
- Centralized endpoint event storage.
- Duplicate event detection.
- Pending event processing.
- Centralized endpoint alert generation.

### File Integrity Monitoring

- File baseline creation.
- Recursive monitoring of selected folders.
- File metadata collection.
- SHA-256 hash verification.
- File creation detection.
- File modification detection.
- File deletion detection.
- Centralized FIM alert generation.

### Testing and Evaluation

- Unit testing.
- Integration testing.
- Positive and negative detection scenarios.
- Time-window boundary testing.
- Performance testing.
- Repeatability testing.
- Case-level evaluation.
- Confusion matrix and evaluation metrics.

## 5. Detection Rules

### Windows Security Detection Rules

| Rule ID | Detection Description | Detection Condition | Severity |
|---|---|---|---|
| R1 | Repeated Failed Logins | At least 5 failed logins for the same username and source IP within 5 minutes | Medium |
| R2 | Successful Login After Failures | At least 2 failed logins followed by a successful login for the same username and source IP within 10 minutes | High |
| R3 | User Added to Local Administrators Group | Event ID 4732 associated with the local Administrators group | High |
| R4 | Unusual Activity Volume | At least 6 successful logins for the same username and computer within 60 seconds | Medium |

### File Integrity Monitoring Rules

| Rule ID | Detection Description | Detection Condition | Severity |
|---|---|---|---|
| FIM-01 | File Created | A new file is detected in a monitored folder | Medium |
| FIM-02 | File Modified | A monitored file's metadata or SHA-256 hash changes | Medium |
| FIM-03 | File Deleted | A previously monitored file is no longer present | Medium |

The rules use defined conditions and thresholds. A generated alert indicates a rule match and does not, by itself, prove malicious intent.

## 6. System Architecture

The project supports two event processing workflows.

### A. Dataset-Based Analysis

1. Load the prepared CSV log dataset.
2. Validate incoming records.
3. Normalize accepted records.
4. Identify rejected records.
5. Apply detection rules R1–R4.
6. Generate alerts with severity and supporting evidence.
7. Store results in SQLite, CSV, and JSON.
8. Generate analysis summaries.

### B. Multi-Computer Endpoint Monitoring

1. An authorized endpoint agent collects permitted monitoring events.
2. The agent forwards events to the central HTTPS server.
3. The server validates authentication and incoming event data.
4. Received events are stored in the central SQLite database.
5. The endpoint detection engine processes pending events.
6. Windows security events are evaluated using R1–R4.
7. FIM events are evaluated using FIM-01, FIM-02, and FIM-03.
8. Generated alerts are stored centrally.

### Architecture Components

- Endpoint Agent
- Central HTTPS Server
- TLS Certificate Verification
- Bearer-Token Authentication
- Endpoint Event Storage
- Security Detection Engine
- File Integrity Monitoring Engine
- Alert Manager
- SQLite Database

## 7. Technologies and Requirements

- Python 3
- SQLite
- CSV and JSON
- SHA-256 hashing
- HTTPS and TLS
- Python standard-library modules
- Visual Studio Code
- Git and GitHub
- Windows environment

The current project uses Python standard-library modules and does not require additional third-party Python packages.

## 8. Project Structure

```text
security-log-analyzer/
│
├── certs/
│   └── ca_cert.pem
│
├── data/
│   ├── raw/
│   ├── processed/
│   └── test/
│
├── docs/
│   ├── evidence/
│   ├── week10_evaluation.md
│   └── week11_multicomputer_fim.md
│
├── src/
│   ├── parser/
│   │
│   ├── detection/
│   │   ├── endpoint_detection.py
│   │   ├── rules.py
│   │   ├── alert_manager.py
│   │   └── run_detection.py
│   │
│   ├── server/
│   │   ├── central_server.py
│   │   └── generate_certificates.py
│   │
│   ├── storage/
│   │   └── storage_manager.py
│   │
│   ├── fim/
│   │   └── file_integrity_monitor.py
│   │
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
git clone https://github.com/SyedAbdullahKazmi/security-log-analyzer.git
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

The current implementation uses Python standard-library modules.

## 10. Configuration

### Security Detection Rules

The Windows security detection rules and their thresholds are defined in:

```text
src/detection/rules.py
```

Current thresholds:

- R1: 5 failed logins within 5 minutes.
- R2: 2 failed logins followed by a successful login within 10 minutes.
- R3: Event ID 4732 associated with the local Administrators group.
- R4: 6 successful logins within 60 seconds.

### Central Server Configuration

The central server uses:

- HTTPS port: 8443.
- TLS certificate verification.
- Bearer-token authentication.
- Environment variable: SECURITY_LOG_TOKEN.

Authentication tokens and private keys must not be published or committed to GitHub.

### File Integrity Monitoring

FIM monitors selected authorized folders.

It uses:

- File paths.
- File sizes.
- Modification timestamps.
- SHA-256 hashes.

A baseline is created before monitoring begins.

## 11. Usage

Make sure the virtual environment is activated and the terminal is open in the project root directory.

### A. Run the Dataset Analyzer

```powershell
python -m src.detection.run_detection
```

This command processes the prepared CSV dataset, applies R1–R4, generates alerts, and saves analysis results.

The current test dataset is:

```text
data/test/dataset_v1.csv
```

### B. Start the Central HTTPS Server

Configure an authentication token in the Main Computer's PowerShell session:

```powershell
$env:SECURITY_LOG_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
```

Start the central server:

```powershell
python -m src.server.central_server
```

The server listens on HTTPS port 8443.

The same authentication token must be securely configured on each authorized endpoint.

The server terminal must remain running while endpoint agents are communicating with it.

### C. Run Endpoint Detection

After endpoint events have been received and stored, execute:

```powershell
python -m src.detection.endpoint_detection
```

This command processes pending endpoint events, applies the relevant detection rules, generates alerts, and updates processing status.

### D. Run Local File Integrity Monitoring

Create a baseline for a selected folder:

```powershell
python -m src.fim.file_integrity_monitor baseline data\fim_test
```

Scan for changes:

```powershell
python -m src.fim.file_integrity_monitor scan
```

Continuously monitor the selected folder:

```powershell
python -m src.fim.file_integrity_monitor watch --interval 10
```

### E. Run the Test Suite

```powershell
python -m unittest discover -s tests -v
```

## 12. Output Files and Storage

The system stores analysis and monitoring results in the project data directory.

### Dataset Analysis Outputs

| File | Description |
|---|---|
| `alerts.csv` | Security alerts in CSV format |
| `alerts.json` | Security alerts in JSON format |
| `security_alerts.db` | SQLite database containing alert records |
| `summary.json` | Summary of processed events and alerts |
| `rejected_records.json` | Records rejected during CSV parsing |

### Evaluation Outputs

| File | Description |
|---|---|
| `week10_case_results.csv` | Case-level expected versus detected results |
| `week10_metrics.json` | Confusion matrix and evaluation metrics |
| `week10_runtime.json` | Ten-run performance benchmark results |

### Endpoint Storage

The central SQLite database also maintains:

- Endpoint events.
- Event processing status.
- Duplicate event information.
- Endpoint security alerts.
- File Integrity Monitoring alerts.

## 13. Testing

The complete regression test suite was executed using:

```powershell
python -m unittest discover -s tests -v
```

**Latest test result: 44 tests passed.**

Additional end-to-end demonstrations successfully verified:

1. HTTPS communication between two authorized Windows computers.
2. Successful endpoint event delivery.
3. Centralized event storage.
4. Endpoint event processing.
5. File creation detection (FIM-01).
6. File modification detection (FIM-02).
7. File deletion detection (FIM-03).
8. Centralized FIM alert generation.

All three FIM detection scenarios were successfully demonstrated.

## 14. Performance and Evaluation

The system was evaluated using the labelled dataset `data/test/dataset_v1.csv`.

### Dataset Summary

| Measurement | Result |
|---|---:|
| Total events | 17 |
| Accepted events | 17 |
| Rejected events | 0 |
| Total test cases | 6 |
| Normal cases | 2 |
| Suspicious cases | 4 |
| Generated alerts | 4 |

### Case-Level Evaluation Metrics

The evaluation uses case-level analysis because multiple related events can form one suspicious activity scenario.

| Metric | Result |
|---|---:|
| True Positives (TP) | 4 |
| False Positives (FP) | 0 |
| True Negatives (TN) | 2 |
| False Negatives (FN) | 0 |
| Precision | 100% |
| Recall | 100% |
| F1-score | 100% |
| False Positive Rate | 0% |

All four suspicious test cases were detected using their expected detection rules. Both normal test cases correctly produced no alerts.

### Ten-Run Performance Benchmark

| Measurement | Recorded Result |
|---|---:|
| Number of runs | 10 |
| Accepted events | 17 |
| Rejected events | 0 |
| Findings | 4 |
| Generated alerts | 4 |
| Mean processing time | 0.000656 seconds |
| Median processing time | 0.000496 seconds |
| Minimum processing time | 0.000293 seconds |
| Maximum processing time | 0.002237 seconds |
| Throughput | 25,911.08 events/second |

The measured processing scope includes CSV loading, execution of all four detection rules, and alert generation. Storage and file export operations were excluded.

These results apply only to the small synthetic test dataset and the development environment. They do not establish real-world detection accuracy or enterprise-scale performance.

## 15. Limitations

- Detection is based on defined rules and configured thresholds.
- Testing has been performed on a limited synthetic dataset and authorized test computers.
- Enterprise-scale performance has not been established.
- Real-world detection accuracy has not been established.
- Endpoint monitoring requires correct network connectivity, certificates, and authentication configuration.
- File Integrity Monitoring currently monitors selected folders rather than every file on an endpoint.
- A graphical dashboard has not yet been implemented.
- Detection rules identify matching activity patterns and do not independently confirm malicious intent.

## 16. Future Extensions

### GUI Dashboard

A graphical dashboard is the next planned development phase.

It is intended to display:

- Total monitored computers.
- Endpoint event counts.
- Security alerts.
- Alert severity distribution.
- Detection rule results.
- File Integrity Monitoring activity.
- File creation, modification, and deletion alerts.
- Analysis and evaluation summaries.

The dashboard will use the project's existing database and saved analysis results.

## 17. Security and Privacy

The project is intended for authorized security monitoring and analysis.

- Monitoring must be performed only with appropriate owner or administrator permission.
- Endpoint agents operate for transparent monitoring of selected computers.
- HTTPS protects communication between endpoints and the central server.
- TLS certificate verification helps authenticate the central server.
- Bearer-token authentication protects the event ingestion endpoint.
- Private keys, passwords, and authentication tokens must never be committed to GitHub.
- Only necessary and permitted monitoring information should be collected.
- File contents are not uploaded by default for FIM monitoring.

## 18. Documentation and Evidence

Project documentation, design details, testing reports, and supporting evidence are maintained in the `docs/` directory.

Important documentation includes:

```text
docs/
├── evidence/
├── week10_evaluation.md
└── week11_multicomputer_fim.md
```

The evidence directory contains screenshots and supporting material from project testing and development.

These materials support project reproducibility and demonstrate the development and testing process.

## 19. Current Project Status

- Weeks 1–4: Initial setup, dataset preparation, requirements, architecture, and system design completed.
- Week 5: CSV parser, normalization, and parser testing completed.
- Week 6: Initial detection rules R1 and R4 completed.
- Week 7: Detection rules R2 and R3, alert generation, and alert design completed.
- Week 8: Persistent storage, CSV/JSON exports, summary generation, and storage testing completed.
- Week 9: Unit testing, integration testing, performance testing, repeatability testing, test documentation, and evidence collection completed.
- Week 10: Case-level evaluation, confusion matrix, evaluation metrics, and performance benchmarking completed.
- Week 11: Authorized multi-computer event ingestion, central HTTPS server, endpoint storage, and File Integrity Monitoring completed.

**Current project result:**

- Four Windows security detection rules implemented.
- Three FIM detection rules implemented.
- Multi-computer endpoint event ingestion demonstrated.
- Centralized endpoint event storage and processing demonstrated.
- All three FIM scenarios successfully demonstrated.
- 44 regression tests passed.

## 20. Future Development Plan

The next development phases will focus on:

1. Developing a GUI dashboard for centralized security monitoring.
2. Integrating endpoint event counts, security alerts, and FIM results into the dashboard.
3. Performing final end-to-end integration testing.
4. Preparing the final project demonstration and documentation.

The GUI dashboard will be marked as implemented only after development and successful testing.

---

**Project:** Security Log Analyzer and Automated Alert System

**Development:** Python-based cybersecurity monitoring and alerting system

**Status:** Multi-computer monitoring and File Integrity Monitoring implemented; GUI dashboard planned.