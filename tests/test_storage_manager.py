import unittest
import json
import sqlite3

from src.storage.storage_manager import (
    save_all_results,
    DATABASE_PATH,
    JSON_PATH,
    CSV_PATH,
    SUMMARY_PATH
)


class TestStorageManager(unittest.TestCase):

    def setUp(self):
        self.alerts = [
            {
                "alert_id": "TEST-001",
                "timestamp": "2026-11-25T10:00:00",
                "event_category": "SecurityLog",
                "rule_id": "R1",
                "rule_name": "Repeated Failed Logins",
                "severity": "Medium",
                "affected_entity": "test_user",
                "reason": "Repeated failed logins",
                "source_ip": "192.0.2.10",
                "supporting_evidence": []
            }
        ]

    def test_json_export(self):
        save_all_results(self.alerts, 1)

        with open(JSON_PATH, encoding="utf-8") as file:
            data = json.load(file)

        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["rule_id"], "R1")

    def test_csv_export(self):
        save_all_results(self.alerts, 1)

        with open(CSV_PATH, encoding="utf-8") as file:
            content = file.read()

        self.assertIn("TEST-001", content)
        self.assertIn("SecurityLog", content)

    def test_sqlite_export(self):
        save_all_results(self.alerts, 1)

        connection = sqlite3.connect(DATABASE_PATH)
        result = connection.execute(
            "SELECT alert_id, rule_id FROM alerts"
        ).fetchall()
        connection.close()

        self.assertEqual(result, [("TEST-001", "R1")])

    def test_summary(self):
        summary = save_all_results(self.alerts, 1)

        self.assertEqual(summary["events_processed"], 1)
        self.assertEqual(summary["total_alerts"], 1)
        self.assertEqual(summary["severity_counts"]["Medium"], 1)


if __name__ == "__main__":
    unittest.main()