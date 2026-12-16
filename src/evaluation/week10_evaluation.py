
import csv
import json
from pathlib import Path
from collections import defaultdict


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATASET_PATH = PROJECT_ROOT / "data" / "test" / "dataset_v1.csv"
ALERTS_PATH = PROJECT_ROOT / "data" / "processed" / "alerts.json"

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"

CASE_RESULTS_PATH = OUTPUT_DIR / "week10_case_results.csv"
METRICS_PATH = OUTPUT_DIR / "week10_metrics.json"


# Fields used to match original events with alert evidence
FINGERPRINT_FIELDS = (
    "event_id",
    "timestamp",
    "computer",
    "username",
    "source_ip",
    "event_type",
    "status",
    "logon_type",
    "message",
)



def fingerprint(record):
    """Create a consistent identity for an event."""
    values = []

    for field in FINGERPRINT_FIELDS:
        value = str(record.get(field, "")).strip()

        # Normalize timestamp format
        if field == "timestamp":
            value = value.replace("T", " ")

        values.append(value)

    return tuple(values)



def load_dataset():
    """Load labelled events and group them by test case."""
    if not DATASET_PATH.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET_PATH}")

    cases = defaultdict(list)

    with open(DATASET_PATH, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        required_columns = {
            "case_id",
            "label",
            "expected_rule",
            *FINGERPRINT_FIELDS,
        }

        missing = required_columns - set(reader.fieldnames or [])

        if missing:
            raise ValueError(
                f"Dataset is missing columns: {sorted(missing)}"
            )

        for row in reader:
            cases[row["case_id"]].append(row)

    if not cases:
        raise ValueError("Dataset contains no test cases.")

    return cases


def load_alerts():
    """Load generated alerts."""
    if not ALERTS_PATH.exists():
        raise FileNotFoundError(
            "Alerts file not found. Run detection first:\n"
            "python -m src.detection.run_detection"
        )

    with open(ALERTS_PATH, "r", encoding="utf-8") as file:
        alerts = json.load(file)

    if not isinstance(alerts, list):
        raise ValueError("alerts.json must contain a JSON list.")

    return alerts


def evaluate():
    cases = load_dataset()
    alerts = load_alerts()

    # Map every original event to its case
    event_to_case = {}

    for case_id, events in cases.items():
        labels = {event["label"].strip().lower() for event in events}

        if len(labels) != 1:
            raise ValueError(f"Mixed labels found in case: {case_id}")

        for event in events:
            event_key = fingerprint(event)

            if event_key in event_to_case:
                raise ValueError(
                    f"Duplicate event fingerprint found in dataset: {case_id}"
                )

            event_to_case[event_key] = case_id

    # Match alert evidence to original dataset cases
    detected_cases = defaultdict(list)
    unmatched_evidence = []

    for alert in alerts:
        rule_id = str(alert.get("rule_id", "")).strip()

        evidence = alert.get("supporting_evidence", [])

        if not isinstance(evidence, list) or not evidence:
            raise ValueError(
                f"Alert has missing supporting evidence: {alert.get('alert_id')}"
            )

        matched_cases = set()

        for event in evidence:
            case_id = event_to_case.get(fingerprint(event))

            if case_id is None:
                unmatched_evidence.append(
                    alert.get("alert_id", "Unknown")
                )
                continue

            matched_cases.add(case_id)

        for case_id in matched_cases:
            detected_cases[case_id].append(rule_id)

    if unmatched_evidence:
        raise ValueError(
            "Some alert evidence could not be matched to the dataset. "
            f"Unmatched alert IDs: {unmatched_evidence}"
        )

    # Calculate case-level results
    results = []

    tp = fp = tn = fn = 0
    correct_rules = 0
    incorrect_rules = 0

    for case_id, events in cases.items():
        label = events[0]["label"].strip().lower()
        expected_rule = events[0]["expected_rule"].strip()

        is_suspicious = label == "suspicious"
        detected_rules = detected_cases.get(case_id, [])
        detected = bool(detected_rules)

        if is_suspicious and detected:
            tp += 1
        elif not is_suspicious and detected:
            fp += 1
        elif not is_suspicious and not detected:
            tn += 1
        else:
            fn += 1

        rule_correct = (
            is_suspicious
            and expected_rule in detected_rules
        )

        if is_suspicious:
            if rule_correct:
                correct_rules += 1
            else:
                incorrect_rules += 1

        results.append({
            "case_id": case_id,
            "actual_label": events[0]["label"],
            "expected_rule": expected_rule,
            "detected": detected,
            "detected_rules": ";".join(detected_rules),
            "rule_correct": rule_correct if is_suspicious else "N/A",
            "result": (
                "Correct"
                if is_suspicious == detected
                else "Incorrect"
            ),
        })

    def calculate(numerator, denominator):
        if denominator == 0:
            return None
        return round(numerator / denominator, 4)

    precision = calculate(tp, tp + fp)
    recall = calculate(tp, tp + fn)

    if precision is None or recall is None or precision + recall == 0:
        f1_score = None
    else:
        f1_score = round(
            2 * precision * recall / (precision + recall), 4
        )

    metrics = {
        "evaluation_unit": "case-level",
        "total_cases": len(cases),
        "total_alerts": len(alerts),
        "confusion_matrix": {
            "true_positive": tp,
            "false_positive": fp,
            "true_negative": tn,
            "false_negative": fn,
        },
        "metrics": {
            "precision": precision,
            "recall": recall,
            "f1_score": f1_score,
            "false_positive_rate": calculate(fp, fp + tn),
        },
        "rule_evaluation": {
            "suspicious_cases": sum(
                1 for events in cases.values()
                if events[0]["label"].strip().lower() == "suspicious"
            ),
            "correct_rule_cases": correct_rules,
            "incorrect_rule_cases": incorrect_rules,
        },
        "note": (
            "Results apply only to this labelled test dataset. "
            "They do not represent real-world detection accuracy."
        ),
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Save case-level results
    with open(
        CASE_RESULTS_PATH, "w", encoding="utf-8", newline=""
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=results[0].keys()
        )
        writer.writeheader()
        writer.writerows(results)

    # Save evaluation metrics
    with open(METRICS_PATH, "w", encoding="utf-8") as file:
        json.dump(metrics, file, indent=4)

    # Display results
    print("\n===== WEEK 10 EVALUATION =====")
    print("Evaluation unit: Case-level")
    print("Total cases:", len(cases))
    print("Total alerts:", len(alerts))

    print("\nConfusion Matrix")
    print("TP:", tp)
    print("FP:", fp)
    print("TN:", tn)
    print("FN:", fn)

    print("\nEvaluation Metrics")
    print("Precision:", precision)
    print("Recall:", recall)
    print("F1-score:", f1_score)
    print("False Positive Rate:", calculate(fp, fp + tn))

    print("\nRule Evaluation")
    print("Correct rule cases:", correct_rules)
    print("Incorrect rule cases:", incorrect_rules)

    print("\nSaved files:")
    print(CASE_RESULTS_PATH)
    print(METRICS_PATH)


if __name__ == "__main__":
    evaluate()
