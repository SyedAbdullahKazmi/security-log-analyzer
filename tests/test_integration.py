
import csv
import json
import sqlite3
import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

from src.parser.csv_parser import load_csv
from src.detection.rules import (
    detect_repeated_failed_logins,
    detect_success_after_failures,
    detect_privileged_account_change,
    detect_unusual_activity_volume
)
from src.detection.alert_manager import generate_alerts
from src.storage import storage_manager


class TestProjectIntegration(unittest.TestCase):

    def test_complete_analysis_workflow(self):

        # Locate original test dataset
        project_root = Path(__file__).resolve().parents[1]
        dataset_path = (
            project_root / "data" / "test" / "dataset_v1.csv"
        )

        # Create temporary storage directory
        with tempfile.TemporaryDirectory() as temp_dir:

            temp_path = Path(temp_dir)

            # Redirect all storage outputs to temporary files
            with (
                patch.object(
                    storage_manager,
                    "DATABASE_PATH",
                    temp_path / "test_database.db"
                ),
                patch.object(
                    storage_manager,
                    "JSON_PATH",
                    temp_path / "test_alerts.json"
                ),
                patch.object(
                    storage_manager,
                    "CSV_PATH",
                    temp_path / "test_alerts.csv"
                ),
                patch.object(
                    storage_manager,
                    "SUMMARY_PATH",
                    temp_path / "test_summary.json"
                )
            ):

                # Step 1: Parse dataset
                events, rejected = load_csv(dataset_path)

                self.assertEqual(len(events), 17)
                self.assertEqual(len(rejected), 0)

                # Step 2: Run all four detection rules
                r1 = detect_repeated_failed_logins(events)
                r2 = detect_success_after_failures(events)
                r3 = detect_privileged_account_change(events)
                r4 = detect_unusual_activity_volume(events)

                self.assertEqual(len(r1), 1)
                self.assertEqual(len(r2), 1)
                self.assertEqual(len(r3), 1)
                self.assertEqual(len(r4), 1)

                all_findings = r1 + r2 + r3 + r4

                # Step 3: Generate alerts
                alerts = generate_alerts(all_findings)

                self.assertEqual(len(alerts), 4)

                # Step 4: Save all results
                summary = storage_manager.save_all_results(
                    alerts,
                    len(events)
                )

                # Step 5: Verify summary
                self.assertEqual(summary["events_processed"], 17)
                self.assertEqual(summary["total_alerts"], 4)

                self.assertEqual(
                    summary["severity_counts"],
                    {"Medium": 2, "High": 2}
                )

                self.assertEqual(
                    summary["rule_counts"],
                    {"R1": 1, "R2": 1, "R3": 1, "R4": 1}
                )

                # Step 6: Verify JSON output
                with open(
                    storage_manager.JSON_PATH,
                    encoding="utf-8"
                ) as file:
                    json_alerts = json.load(file)

                self.assertEqual(len(json_alerts), 4)

                # Step 7: Verify CSV output
                with open(
                    storage_manager.CSV_PATH,
                    newline="",
                    encoding="utf-8"
                ) as file:
                    csv_alerts = list(csv.DictReader(file))

                self.assertEqual(len(csv_alerts), 4)

                # Step 8: Verify SQLite output
                connection = sqlite3.connect(
                    storage_manager.DATABASE_PATH
                )

                try:
                    cursor = connection.cursor()

                    cursor.execute("SELECT COUNT(*) FROM alerts")
                    database_count = cursor.fetchone()[0]

                    self.assertEqual(database_count, 4)

                finally:
                    connection.close()


if __name__ == "__main__":
    unittest.main()
