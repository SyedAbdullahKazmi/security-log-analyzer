# Security Log Analyzer and Automated Alert System

## 1. Project Overview

The **Security Log Analyzer and Automated Alert System** is a Python-based cybersecurity project designed to analyze security log data, identify potentially suspicious activities through rule-based detection, generate security alerts, and monitor file integrity on authorized Windows computers.

The system supports two main workflows:

1. Dataset-based security log analysis using CSV files.
2. Centralized monitoring of authorized Windows endpoints using a central HTTPS server and lightweight endpoint agents.

The project also includes File Integrity Monitoring (FIM), heartbeat-based endpoint status monitoring, centralized SQLite storage, and a graphical dashboard.

The system uses Python, SQLite, CSV, JSON, HTTPS, TLS, SHA-256 hashing, and Streamlit.

## 2. Aim and Objectives

The main aim is to develop a centralized security monitoring system that helps identify suspicious security activity and unauthorized file changes on authorized Windows computers.

Objectives:

- Analyze authorized security log datasets.
- Parse, validate, and normalize log records.
- Identify malformed or incomplete records.
- Detect suspicious activities using four detection rules.
- Generate security alerts with severity levels and supporting evidence.
- Store analysis results in SQLite, CSV, and JSON.
- Support authorized multi-computer endpoint monitoring.
- Securely forward endpoint events to a central server.
- Monitor selected files and folders for integrity changes.
- Detect file and folder creation, modification, and deletion.
- Track endpoint availability using heartbeat messages.
- Display monitoring information through a graphical dashboard.
- Evaluate the system through repeatable testing.

## 3. Project Scope

The implemented project includes:

- CSV-based security log analysis.
- Record validation and normalization.
- Rejected-record reporting.
- Four security detection rules (R1–R4).
- Automated security alert generation.
- Alert severity classification and supporting evidence.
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
- Five FIM detection rules (FIM-01 to FIM-05).
- Endpoint heartbeat and online/offline status.
- Streamlit-based graphical dashboard.
- Automatic dashboard refresh.

Automatic Windows Login/Logout event collection is not part of the current implementation.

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
- Endpoint heartbeat messages.
- Online/offline endpoint status.

### File Integrity Monitoring

- File and folder baseline creation.
- Recursive monitoring of selected folders.
- File metadata collection.
- SHA-256 hash verification.
- File creation detection.
- File modification detection.
- File deletion detection.
- Folder creation detection.
- Folder deletion detection.
- Centralized FIM alert generation.

### Graphical Dashboard

The Streamlit dashboard displays:

- Security alerts.
- Alert severity distribution.
- Detection rule information.
- Monitored endpoints.
- Endpoint online/offline status.
- File Integrity Monitoring activity.
- Recent alerts.
- Alert investigation details.

The dashboard uses a dark theme and automatically refreshes every 10 seconds.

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
| R1 | Repeated Failed Logins | At least 5 failed logins for the same username, source IP, and computer within 5 minutes | Medium |
| R2 | Successful Login After Failures | At least 2 failed logins followed by a successful login for the same username, source IP, and computer within 10 minutes | High |
| R3 | User Added to Local Administrators Group | Event ID 4732 associated with the local Administrators group | High |
| R4 | Unusual Activity Volume | At least 6 successful logins for the same username and computer within 60 seconds | Medium |

These rules analyze available security event records. The current endpoint agent does not automatically collect Windows Login/Logout events.

### File Integrity Monitoring Rules

| Rule ID | Detection Description | Detection Condition | Severity |
|---|---|---|---|
| FIM-01 | File Created | A new file is detected in a monitored folder | Medium |
| FIM-02 | File Modified | A monitored file's SHA-256 hash changes | Medium |
| FIM-03 | File Deleted | A previously monitored file is no longer present | Medium |
| FIM-04 | Folder Created | A new folder is detected in a monitored location | Medium |
| FIM-05 | Folder Deleted | A previously monitored folder is no longer present | Medium |

A generated alert indicates a rule match and does not, by itself, prove malicious intent.

## 6. System Architecture

The project supports two main event processing workflows.

### A. Dataset-Based Analysis

1. Load the prepared CSV security log dataset.
2. Validate incoming records.
3. Normalize accepted records.
4. Identify rejected records.
5. Apply detection rules R1–R4.
6. Generate alerts with severity and supporting evidence.
7. Store results in SQLite, CSV, and JSON.
8. Generate analysis summaries.

### B. Multi-Computer Endpoint Monitoring

1. An authorized endpoint agent scans configured folders.
2. The agent detects file and folder changes using its saved baseline.
3. The agent forwards FIM events to the central HTTPS server.
4. The agent periodically sends heartbeat messages.
5. The server validates authentication and incoming event data.
6. Received events are stored in the central SQLite database.
7. The endpoint detection engine processes pending events.
8. FIM events are evaluated using FIM-01 to FIM-05.
9. Generated alerts are stored centrally.
10. The dashboard displays alerts, endpoint status, and monitoring activity.

### Architecture Components

- Endpoint Agent
- Central HTTPS Server
- TLS Certificate Verification
- Bearer-Token Authentication
- Endpoint Heartbeat
- Endpoint Event Storage
- Security Detection Engine
- File Integrity Monitoring Engine
- Alert Manager
- SQLite Database
- Streamlit Dashboard

## 7. Technologies and Requirements

- Python 3
- SQLite
- CSV and JSON
- SHA-256 hashing
- HTTPS and TLS
- Python standard-library modules
- Cryptography library
- Streamlit
- Pandas
- Plotly
- Streamlit Autorefresh
- Visual Studio Code
- Git and GitHub
- Windows environment

Install the required Python packages using the project's `requirements.txt`.

## 8. Project Structure

```text
security-log-analyzer/
│
├── certs/
│   └── ca_cert.pem
│
├── dashboard/
│   └── app.py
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
│   │   ├── heartbeat.py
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
├── fim_agent.py
├── pytest.ini
├── requirements.txt
└── README.md
```

## 9. Installation and Setup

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
- Environment variable: `SECURITY_LOG_TOKEN`.

Authentication tokens and private keys must not be published or committed to GitHub.

### File Integrity Monitoring

The endpoint agent monitors selected folders, including available Desktop, Downloads, and Documents locations and configured OneDrive equivalents.

It uses:

- File paths.
- File sizes.
- Modification timestamps.
- SHA-256 hashes.
- A locally saved baseline.

The baseline is created before monitoring begins.

## 11. Usage

The project supports a Main Computer running the central server and a separate authorized Windows computer running the endpoint agent.

### A. Run the Dataset Analyzer

```powershell
python -m src.detection.run_detection
```

This command processes the prepared CSV dataset, applies R1–R4, generates alerts, and saves analysis results.

The test dataset is:

```text
data/test/dataset_v1.csv
```

### B. Start the Central HTTPS Server

On the Main Computer, configure the authentication token:

```powershell
$env:SECURITY_LOG_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
```

Start the server:

```powershell
python -m src.server.central_server
```

The server listens on HTTPS port 8443.

The same token must be securely configured in the environment of each authorized endpoint.

The server terminal must remain running while endpoint agents are communicating with it.

### C. Run the Endpoint Agent

On the authorized endpoint computer, ensure that:

- The endpoint agent file is available.
- The CA certificate is installed at the configured location.
- The `SECURITY_LOG_TOKEN` environment variable is configured.

Start continuous FIM monitoring and heartbeat:

```powershell
python fim_agent.py --watch --interval 10
```

The agent scans for file and folder changes and sends heartbeat messages every monitoring cycle.

To create a baseline for the default monitored folders:

```powershell
python fim_agent.py --baseline-all
```

To create a baseline for one selected folder:

```powershell
python fim_agent.py --baseline "C:\Path\To\Folder"
```

### D. Run Endpoint Detection

After endpoint events have been received and stored, execute on the Main Computer:

```powershell
python -m src.detection.endpoint_detection
```

This command processes pending endpoint events, applies the relevant detection rules, generates alerts, and updates processing status.

### E. Run the Dashboard

On the Main Computer:

```powershell
streamlit run dashboard/app.py
```

Open the local dashboard URL displayed in the terminal, normally:

```text
http://localhost:8501
```

The dashboard automatically refreshes every 10 seconds.

### F. Run the Test Suite

```powershell
python -m pytest -q
```

The latest recorded regression test result is 47 passed tests.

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
| `week10_runtime.json` | Performance benchmark results |

### Endpoint Storage

The central SQLite database maintains:

- Endpoint events.
- Event processing status.
- Duplicate event information.
- Endpoint security alerts.
- File Integrity Monitoring alerts.
- Endpoint heartbeat information.

## 13. Testing

The project regression test suite was executed using:

```powershell
python -m pytest -q
```

**Latest test result: 47 tests passed.**

Additional end-to-end demonstrations have verified:

1. HTTPS communication between two authorized Windows computers.
2. Successful endpoint heartbeat delivery.
3. Endpoint online status in the dashboard.
4. Centralized event storage.
5. Endpoint event processing.
6. File creation detection (FIM-01).
7. File modification detection (FIM-02).
8. File deletion detection (FIM-03).
9. Folder creation detection (FIM-04).
10. Folder deletion detection (FIM-05).
11. Centralized FIM alert generation.
12. Dashboard display of endpoint and FIM information.

The five FIM event types are implemented. Individual demonstration evidence should be maintained for the scenarios actually tested.

## 14. Performance and Evaluation

The system was evaluated using the labelled dataset:

```text
data/test/dataset_v1.csv
```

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

These results apply to the small synthetic test dataset. They do not establish real-world detection accuracy.

### Historical Ten-Run Performance Benchmark

The previously recorded benchmark was:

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

These results are historical measurements from the development environment and small synthetic dataset. They do not establish enterprise-scale performance.

## 15. Limitations

- Detection is based on defined rules and configured thresholds.
- Testing has been performed on a limited synthetic dataset and authorized test computers.
- Enterprise-scale performance has not been established.
- Real-world detection accuracy has not been established.
- Endpoint monitoring requires correct network connectivity, certificates, and authentication configuration.
- File Integrity Monitoring currently monitors selected folders rather than every file on an endpoint.
- The endpoint agent currently focuses on file and folder integrity monitoring and heartbeat reporting; automatic Windows Login/Logout collection is not enabled.
- Detection rules identify matching activity patterns and do not independently confirm malicious intent.

## 16. Security and Privacy

The project is intended for authorized security monitoring and analysis.

- Monitoring must be performed only with appropriate owner or administrator permission.
- Endpoint agents operate on explicitly authorized computers.
- HTTPS protects communication between endpoints and the central server.
- TLS certificate verification helps authenticate the central server.
- Bearer-token authentication protects the event ingestion endpoint.
- Private keys, passwords, and authentication tokens must never be committed to GitHub.
- Only necessary and permitted monitoring information should be collected.
- File contents are not uploaded by default for FIM monitoring.

## 17. Documentation and Evidence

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

## 18. Current Project Status

- Weeks 1–4: Initial setup, dataset preparation, requirements, architecture, and system design completed.
- Week 5: CSV parser, normalization, and parser testing completed.
- Week 6: Initial detection rules R1 and R4 completed.
- Week 7: Detection rules R2 and R3, alert generation, and alert design completed.
- Week 8: Persistent storage, CSV/JSON exports, summary generation, and storage testing completed.
- Week 9: Unit testing, integration testing, performance testing, repeatability testing, test documentation, and evidence collection completed.
- Week 10: Case-level evaluation, confusion matrix, evaluation metrics, and performance benchmarking completed.
- Week 11: Authorized multi-computer event ingestion, central HTTPS server, endpoint storage, and File Integrity Monitoring completed.
- Dashboard phase: Dark-themed Streamlit dashboard, endpoint status, FIM activity, security alerts, and automatic refresh implemented.

### Current Project Result

- Four Windows security detection rules implemented.
- Five FIM detection rules implemented.
- Multi-computer endpoint event ingestion demonstrated.
- Centralized endpoint event storage and processing implemented.
- Endpoint heartbeat and online/offline status implemented.
- Dark-themed graphical dashboard implemented.
- Automatic dashboard refresh implemented.
- 47 regression tests passed.

---

**Project:** Security Log Analyzer and Automated Alert System

**Development:** Python-based cybersecurity monitoring and alerting system

**Status:** Dataset-based analysis, authorized multi-computer monitoring, File Integrity Monitoring, endpoint heartbeat, and graphical dashboard implemented.