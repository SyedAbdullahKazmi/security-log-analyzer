import json
import time
import statistics
from pathlib import Path

from src.parser.csv_parser import load_csv
from src.detection.rules import (
    detect_repeated_failed_logins,
    detect_success_after_failures,
    detect_privileged_account_change,
    detect_unusual_activity_volume,
)
from src.detection.alert_manager import generate_alerts

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASET_PATH = PROJECT_ROOT / "data" / "test" / "dataset_v1.csv"
OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"
RUNS = 10


def run_once():
    start = time.perf_counter()
    events, rejected = load_csv(DATASET_PATH)

    findings = (
        detect_repeated_failed_logins(events)
        + detect_success_after_failures(events)
        + detect_privileged_account_change(events)
        + detect_unusual_activity_volume(events)
    )

    alerts = generate_alerts(findings)

    return {
        "accepted": len(events),
        "rejected": len(rejected),
        "findings": len(findings),
        "alerts": len(alerts),
        "elapsed": time.perf_counter() - start,
    }


def main():
    results = []

    print("\n===== WEEK 10 PERFORMANCE EVALUATION =====")

    for number in range(1, RUNS + 1):
        result = run_once()
        results.append(result)
        print(f"Run {number}: {result['elapsed']:.6f} seconds")

    workloads = {
        (r["accepted"], r["rejected"], r["findings"], r["alerts"])
        for r in results
    }

    if len(workloads) != 1:
        raise ValueError("Workload changed between runs.")

    times = [r["elapsed"] for r in results]
    mean_time = statistics.mean(times)

    summary = {
        "measured_runs": RUNS,
        "accepted_events": results[0]["accepted"],
        "rejected_events": results[0]["rejected"],
        "findings": results[0]["findings"],
        "alerts": results[0]["alerts"],
        "mean_seconds": round(mean_time, 6),
        "median_seconds": round(statistics.median(times), 6),
        "minimum_seconds": round(min(times), 6),
        "maximum_seconds": round(max(times), 6),
        "throughput_events_per_second": (
            round(results[0]["accepted"] / mean_time, 2)
            if mean_time > 0 else None
        ),
        "individual_runs_seconds": [round(t, 6) for t in times],
        "timing_scope": "CSV loading, four detection rules and alert generation; storage excluded."
    }

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    output_path = OUTPUT_DIR / "week10_runtime.json"

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    print("\n===== PERFORMANCE SUMMARY =====")
    print(json.dumps(summary, indent=4))
    print("\nSaved:", output_path)


if __name__ == "__main__":
    main()
