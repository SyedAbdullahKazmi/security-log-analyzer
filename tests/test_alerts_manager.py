
import unittest

from src.detection.alert_manager import generate_alerts


class TestAlertManager(unittest.TestCase):

    def setUp(self):
        self.evidence = [
            {
                "event_id": "4625",
                "timestamp": "2026-11-20T10:00:00",
                "username": "test_user"
            },
            {
                "event_id": "4625",
                "timestamp": "2026-11-20T10:04:00",
                "username": "test_user"
            }
        ]

        self.finding = {
            "rule_id": "R1",
            "rule_name": "Repeated Failed Logins",
            "severity": "Medium",
            "affected_entity": "test_user",
            "source_ip": "192.0.2.10",
            "evidence": self.evidence
        }

    def test_alert_generated_successfully(self):
        alerts = generate_alerts([self.finding])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "R1")
        self.assertEqual(alerts[0]["severity"], "Medium")

    def test_alert_id_generation(self):
        alerts = generate_alerts([
            self.finding,
            self.finding
        ])

        self.assertEqual(alerts[0]["alert_id"], "ALT-000001")
        self.assertEqual(alerts[1]["alert_id"], "ALT-000002")

    def test_alert_category(self):
        alerts = generate_alerts([self.finding])

        self.assertEqual(
            alerts[0]["event_category"],
            "SecurityLog"
        )

    def test_supporting_evidence_attached(self):
        alerts = generate_alerts([self.finding])

        self.assertEqual(
            alerts[0]["supporting_evidence"],
            self.evidence
        )

    def test_latest_evidence_timestamp_used(self):
        alerts = generate_alerts([self.finding])

        self.assertEqual(
            alerts[0]["timestamp"],
            "2026-11-20T10:04:00"
        )

    def test_optional_fields_copied(self):
        alerts = generate_alerts([self.finding])

        self.assertEqual(
            alerts[0]["source_ip"],
            "192.0.2.10"
        )

    def test_empty_findings(self):
        alerts = generate_alerts([])

        self.assertEqual(alerts, [])

    def test_empty_evidence(self):
        finding = self.finding.copy()
        finding["evidence"] = []

        alerts = generate_alerts([finding])

        self.assertIsNone(alerts[0]["timestamp"])
        self.assertEqual(
            alerts[0]["supporting_evidence"],
            []
        )


if __name__ == "__main__":
    unittest.main()
