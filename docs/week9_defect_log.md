
# Week 9 – Defect and Fix Log

| ID | Issue | Cause | Resolution | Status |
|---|---|---|---|---|
| D-01 | Alert Manager test discovery initially returned 0 tests | Test filename used a different name than the discovery pattern | Corrected the test discovery pattern to match test_alerts_manager.py | Resolved |
| D-02 | Integration test could overwrite existing project outputs | Storage functions use fixed output paths | Used temporary paths with unittest.mock.patch during integration testing | Resolved |

## Additional Observations

- SQLite storage currently replaces the previous batch of alerts. This is intentional for the current prototype.
- Alert IDs restart from ALT-000001 on each execution. Persistent globally unique IDs may be required for future continuous monitoring.
- No additional application defects were confirmed during the final 41-test run.
