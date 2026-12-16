# Week 10 - System Evaluation Report

## 1. Introduction

This report evaluates the Security Log Analyzer and Automated Alert System using a labelled test dataset. The evaluation measures detection performance, rule correctness, and processing time.

## 2. Test Environment

| Component | Configuration |
|---|---|
| Operating System | Windows 10 Enterprise, 64-bit |
| Python | 3.14.6 |
| System RAM | Approximately 7.73 GiB |
| Programming Language | Python |
| External Dependencies | Python standard library |

## 3. Dataset Description

The evaluation uses `data/test/dataset_v1.csv`.

| Dataset Property | Value |
|---|---:|
| Total events | 17 |
| Accepted events | 17 |
| Rejected events | 0 |
| Total test cases | 6 |
| Normal cases | 2 |
| Suspicious cases | 4 |

The dataset contains normal login activity and four suspicious scenarios covering the four detection rules.

## 4. Evaluation Methodology

The evaluation uses case-level analysis rather than event-level analysis.

A test case can contain multiple related events. For example, repeated failed login attempts are treated as one suspicious case even though they contain multiple event records.

Generated alert evidence is matched against the original dataset using event attributes, including event ID, timestamp, computer, username, source IP, event type, status, logon type, and message.

The evaluation checks whether each suspicious case was detected and whether its expected detection rule was correctly identified.

## 5. Confusion Matrix

| Classification | Count |
|---|---:|
| True Positive (TP) | 4 |
| False Positive (FP) | 0 |
| True Negative (TN) | 2 |
| False Negative (FN) | 0 |

## 6. Evaluation Metrics

The following formulas were used:

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1-score = 2 x Precision x Recall / (Precision + Recall)
- False Positive Rate = FP / (FP + TN)

| Metric | Result |
|---|---:|
| Precision | 100% |
| Recall | 100% |
| F1-score | 100% |
| False Positive Rate | 0% |

These results apply only to the six labelled test cases.

## 7. Detection Rule Evaluation

| Rule ID | Detection Rule | Test Result |
|---|---|---|
| R1 | Repeated Failed Logins | Correct |
| R2 | Successful Login After Failures | Correct |
| R3 | Privileged Account Change | Correct |
| R4 | Unusual Activity Volume | Correct |

All four suspicious test cases were detected with their expected rules.

## 8. Performance Evaluation

The performance test was executed ten times.

The measured processing scope includes:
- CSV loading
- Execution of all four detection rules
- Alert generation

Storage and file export operations were excluded from the measured processing time.

| Measurement | Result |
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
| Throughput | 25911.08 events/second |

The throughput is calculated using the 17 accepted events divided by the mean processing time.

## 9. Analysis and Discussion

The evaluation successfully detected all four suspicious test cases without generating alerts for the two normal test cases.

All four detection rules produced the expected results. The performance test also completed ten runs with consistent event, finding, and alert counts.

The measured processing time was low for this small dataset. However, the results should not be interpreted as proof of performance at enterprise scale.

## 10. Limitations

1. The evaluation dataset contains only six test cases and 17 events.
2. The dataset is synthetic and does not represent the full variety of real-world security activity.
3. The reported metrics do not establish real-world detection accuracy.
4. Performance results depend on the test machine, dataset size, and execution environment.
5. Larger datasets and authorized real-world endpoint testing are required for stronger validation.

## 11. Reproducibility

Run the following commands from the project root:

```powershell
python -m src.detection.run_detection
python -m src.evaluation.week10_evaluation
python -m src.evaluation.performance_test
```

## 12. Generated Evaluation Evidence

The evaluation scripts generate:

- `data/processed/week10_case_results.csv`
- `data/processed/week10_metrics.json`
- `data/processed/week10_runtime.json`

These files preserve the case-level evaluation results, calculated metrics, and ten-run performance measurements.

