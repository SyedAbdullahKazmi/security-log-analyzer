# Week 11: Multi-Computer Monitoring and File Integrity Monitoring

## 1. Overview

This week extended the Security Log Analyzer and Automated Alert System to support endpoint event collection from another authorized Windows computer and File Integrity Monitoring (FIM).

The system now supports centralized event ingestion, endpoint event storage, processing, and FIM alert generation.

## 2. Multi-Computer Monitoring

A central HTTPS server runs on the Main Computer and accepts events from authorized endpoint computers.

### Main Computer
- Hosts the central HTTPS server.
- Receives endpoint events over HTTPS.
- Validates incoming requests using bearer-token authentication.
- Stores received events in the SQLite database.
- Processes pending endpoint events through the detection engine.

### Endpoint Computer
- Runs the endpoint monitoring agent.
- Connects to the central server over the local network.
- Sends authorized monitoring events.
- Uses the CA certificate to verify the server's TLS certificate.

### Network Configuration

- Central server address: `192.168.18.150`
- HTTPS port: `8443`
- Endpoint computer: `192.168.18.213`
- Communication protocol: HTTPS
- TLS minimum version: 1.2

## 3. Centralized Event Storage

Endpoint events are stored in the SQLite database.

The endpoint storage system supports:
- Event storage.
- Duplicate event detection.
- Pending event tracking.
- Processing status updates.
- Endpoint alert storage.

Events are marked as processed after successful detection processing.

## 4. File Integrity Monitoring (FIM)

FIM monitors selected authorized files and folders to identify unexpected changes.

The monitoring process uses:
- File paths.
- File sizes.
- Modification timestamps.
- SHA-256 file hashes.

A baseline is created to record the initial state of monitored files. Later scans compare the current state against the baseline.

## 5. FIM Detection Rules

| Rule ID | Detection | Severity |
|---|---|---|
| FIM-01 | File Created | Medium |
| FIM-02 | File Modified | Medium |
| FIM-03 | File Deleted | Medium |

When a change is detected, the endpoint agent sends an event to the central server. The central detection engine converts the event into a standardized alert.

## 6. Testing and Results

The following tests were performed:

1. HTTPS connectivity between the two computers.
2. Successful endpoint event delivery.
3. Successful centralized event storage.
4. File creation detection.
5. File modification detection.
6. File deletion detection.
7. Centralized FIM alert generation.
8. Existing project regression tests.

### FIM Test Results

| Test | Expected Result | Actual Result |
|---|---|---|
| Create file | FIM-01 alert | Passed |
| Modify file | FIM-02 alert | Passed |
| Delete file | FIM-03 alert | Passed |

All three FIM detection scenarios were successfully demonstrated.

### Regression Testing

Command:

`python -m unittest discover -s tests -v`

Result: 44 tests passed.

## 7. Security Considerations

- Monitoring is performed only on authorized computers and selected folders.
- HTTPS protects communication between endpoint and central server.
- Bearer-token authentication protects the event ingestion endpoint.
- The endpoint verifies the central server using the CA certificate.
- Private keys and authentication tokens must not be committed to GitHub.
- The monitoring agent should run with appropriate permissions.

## 8. Conclusion

Multi-computer endpoint event ingestion and File Integrity Monitoring were successfully integrated into the project.

The system can receive endpoint events, store them centrally, detect file creation, modification, and deletion, and generate corresponding security alerts.

The next planned development task is a GUI dashboard for displaying monitoring results and alerts.