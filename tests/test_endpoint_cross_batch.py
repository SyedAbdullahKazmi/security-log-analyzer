
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import src.storage.storage_manager as storage_manager
from src.storage.storage_manager import save_endpoint_events
from src.detection.endpoint_detection import process_endpoint_events


class TestEndpointCrossBatch(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "test.db"

        self.database_patch = patch.object(
            storage_manager,
            "DATABASE_PATH",
            self.database_path
        )
        self.database_patch.start()

    def tearDown(self):
        self.database_patch.stop()
        self.temp_dir.cleanup()

    def make_event(self, event_id, timestamp, username="test_user"):
        return {
            "event_id": event_id,
            "timestamp": timestamp,
            "computer": "LAB-PC",
            "event_type": "security_event",
            "username": username,
            "source_ip": "192.168.18.213",
            "status": "success" if event_id == 4624 else "failure",
            "logon_type": "3",
            "message": "Cross-batch test event"
        }

    def get_rule_alerts(self, rule_id):
        connection = sqlite3.connect(self.database_path)
        try:
            return connection.execute(
                """
                SELECT rule_id, severity
                FROM endpoint_alerts
                WHERE rule_id = ?
                """,
                (rule_id,)
            ).fetchall()
        finally:
            connection.close()

    def test_r2_cross_batch_and_duplicate_protection(self):
        batch_one = [
            self.make_event(4625, "2026-01-01T00:00:00+00:00"),
            self.make_event(4625, "2026-01-01T00:01:00+00:00")
        ]

        save_endpoint_events(batch_one)
        first_result = process_endpoint_events()

        self.assertEqual(first_result["status"], "success")
        self.assertEqual(first_result["new_alerts"], 0)

        batch_two = [
            self.make_event(4624, "2026-01-01T00:02:00+00:00")
        ]

        save_endpoint_events(batch_two)
        second_result = process_endpoint_events()

        self.assertEqual(second_result["status"], "success")
        self.assertEqual(second_result["r2_findings"], 1)
        self.assertEqual(second_result["new_alerts"], 1)

        alerts = self.get_rule_alerts("R2")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0][1], "High")

        batch_three = [
            self.make_event(4688, "2026-01-01T00:03:00+00:00")
        ]

        save_endpoint_events(batch_three)
        third_result = process_endpoint_events()

        self.assertEqual(third_result["status"], "success")
        self.assertEqual(third_result["r2_findings"], 1)
        self.assertEqual(third_result["new_alerts"], 0)
        self.assertEqual(third_result["duplicate_alerts"], 1)
        self.assertEqual(len(self.get_rule_alerts("R2")), 1)

    def test_r1_cross_batch_and_duplicate_protection(self):
        batch_one = [
            self.make_event(4625, "2026-01-01T01:00:00+00:00"),
            self.make_event(4625, "2026-01-01T01:01:00+00:00"),
            self.make_event(4625, "2026-01-01T01:02:00+00:00"),
            self.make_event(4625, "2026-01-01T01:03:00+00:00")
        ]

        save_endpoint_events(batch_one)
        first_result = process_endpoint_events()

        self.assertEqual(first_result["status"], "success")
        self.assertEqual(first_result["r1_findings"], 0)

        batch_two = [
            self.make_event(4625, "2026-01-01T01:04:00+00:00")
        ]

        save_endpoint_events(batch_two)
        second_result = process_endpoint_events()

        self.assertEqual(second_result["status"], "success")
        self.assertEqual(second_result["r1_findings"], 1)
        self.assertEqual(second_result["new_alerts"], 1)

        alerts = self.get_rule_alerts("R1")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0][1], "Medium")

        batch_three = [
            self.make_event(
                4688,
                "2026-01-01T01:05:00+00:00",
                username="another_user"
            )
        ]

        save_endpoint_events(batch_three)
        third_result = process_endpoint_events()

        self.assertEqual(third_result["status"], "success")
        self.assertEqual(third_result["r1_findings"], 1)
        self.assertEqual(third_result["new_alerts"], 0)
        self.assertEqual(third_result["duplicate_alerts"], 1)
        self.assertEqual(len(self.get_rule_alerts("R1")), 1)

    def test_r4_cross_batch_and_duplicate_protection(self):
        batch_one = [
            self.make_event(4624, "2026-01-01T02:00:00+00:00"),
            self.make_event(4624, "2026-01-01T02:00:05+00:00"),
            self.make_event(4624, "2026-01-01T02:00:10+00:00"),
            self.make_event(4624, "2026-01-01T02:00:15+00:00"),
            self.make_event(4624, "2026-01-01T02:00:20+00:00")
        ]

        save_endpoint_events(batch_one)
        first_result = process_endpoint_events()

        self.assertEqual(first_result["status"], "success")
        self.assertEqual(first_result["r4_findings"], 0)

        batch_two = [
            self.make_event(4624, "2026-01-01T02:00:25+00:00")
        ]

        save_endpoint_events(batch_two)
        second_result = process_endpoint_events()

        self.assertEqual(second_result["status"], "success")
        self.assertEqual(second_result["r4_findings"], 1)
        self.assertEqual(second_result["new_alerts"], 1)

        alerts = self.get_rule_alerts("R4")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0][1], "Medium")

        batch_three = [
            self.make_event(
                4688,
                "2026-01-01T02:00:30+00:00",
                username="another_user"
            )
        ]

        save_endpoint_events(batch_three)
        third_result = process_endpoint_events()

        self.assertEqual(third_result["status"], "success")
        self.assertEqual(third_result["r4_findings"], 1)
        self.assertEqual(third_result["new_alerts"], 0)
        self.assertEqual(third_result["duplicate_alerts"], 1)
        self.assertEqual(len(self.get_rule_alerts("R4")), 1)


if __name__ == "__main__":
    unittest.main()
