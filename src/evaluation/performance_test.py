
import time
from pathlib import Path

from src.parser.csv_parser import load_csv
from src.detection.rules import (
    detect_repeated_failed_logins,
    detect_success_after_failures,
    detect_privileged_account_change,
    detect_unusual_activity_volume
)
from src.detection.alert_manager import generate_alerts


def main():

    project_root = Path(__file__).resolve().parents[2]
    dataset_path = project_root / "data" / "test" / "dataset_v1.csv"

    start_time = time.perf_counter()

    events, rejected = load_csv(dataset_path)

    r1 = detect_repeated_failed_logins(events)
    r2 = detect_success_after_failures(events)
    r3 = detect_privileged_account_change(events)
    r4 = detect_unusual_activity_volume(events)

    findings = r1 + r2 + r3 + r4
    alerts = generate_alerts(findings)

    end_time = time.perf_counter()

    processing_time = end_time - start_time

    print("\n===== PERFORMANCE TEST =====")
    print("Accepted events:", len(events))
    print("Rejected events:", len(rejected))
    print("Total findings:", len(findings))
    print("Total alerts:", len(alerts))
    print("Processing time:", round(processing_time, 6), "seconds")


if __name__ == "__main__":
    main()
