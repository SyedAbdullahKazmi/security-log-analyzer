
from pathlib import Path

from src.parser.csv_parser import load_csv
from src.detection.rules import (
    detect_repeated_failed_logins,
    detect_success_after_failures,
    detect_privileged_account_change,
    detect_unusual_activity_volume
)
from src.detection.alert_manager import generate_alerts


def run_analysis(dataset_path):

    events, rejected = load_csv(dataset_path)

    findings = (
        detect_repeated_failed_logins(events)
        + detect_success_after_failures(events)
        + detect_privileged_account_change(events)
        + detect_unusual_activity_volume(events)
    )

    alerts = generate_alerts(findings)

    result = {
        "events": len(events),
        "rejected": len(rejected),
        "alerts": len(alerts),
        "rules": sorted(alert["rule_id"] for alert in alerts),
        "severities": sorted(alert["severity"] for alert in alerts)
    }

    return result


def main():

    project_root = Path(__file__).resolve().parents[2]
    dataset_path = project_root / "data" / "test" / "dataset_v1.csv"

    first_run = run_analysis(dataset_path)
    second_run = run_analysis(dataset_path)

    print("\n===== REPEATABILITY TEST =====")
    print("First run:", first_run)
    print("Second run:", second_run)

    if first_run == second_run:
        print("\nPASS: Both runs produced consistent results.")
    else:
        print("\nFAIL: Results are different.")


if __name__ == "__main__":
    main()
