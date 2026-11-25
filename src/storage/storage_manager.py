
import csv
import json
import sqlite3
from pathlib import Path
from collections import Counter


# Project root directory
BASE_DIR = Path(__file__).resolve().parents[2]

# Output directory
OUTPUT_DIR = BASE_DIR / "data" / "processed"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Storage files
DATABASE_PATH = OUTPUT_DIR / "security_alerts.db"
JSON_PATH = OUTPUT_DIR / "alerts.json"
CSV_PATH = OUTPUT_DIR / "alerts.csv"
SUMMARY_PATH = OUTPUT_DIR / "summary.json"


def save_alerts_to_sqlite(alerts):
    """Permanently save alerts in SQLite database."""

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT,
                timestamp TEXT,
                event_category TEXT,
                rule_id TEXT,
                rule_name TEXT,
                severity TEXT,
                affected_entity TEXT,
                reason TEXT,
                source_ip TEXT,
                computer TEXT,
                supporting_evidence TEXT
            )
        """)
            # Replace previous batch with the latest results
        cursor.execute("DELETE FROM alerts")
        for alert in alerts:
            cursor.execute("""
                INSERT INTO alerts (
                    alert_id, timestamp, event_category,
                    rule_id, rule_name, severity,
                    affected_entity, reason, source_ip,
                    computer, supporting_evidence
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert.get("alert_id"),
                alert.get("timestamp"),
                alert.get("event_category", "SecurityLog"),
                alert.get("rule_id"),
                alert.get("rule_name"),
                alert.get("severity"),
                alert.get("affected_entity"),
                alert.get("reason"),
                alert.get("source_ip"),
                alert.get("computer"),
                json.dumps(alert.get("supporting_evidence", []))
            ))

        connection.commit()

    finally:
        connection.close()


def export_alerts_to_json(alerts):
    """Export alerts into JSON format."""

    with open(JSON_PATH, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4, ensure_ascii=False)


def export_alerts_to_csv(alerts):
    """Export alerts into CSV format."""

    fields = [
        "alert_id",
        "timestamp",
        "event_category",
        "rule_id",
        "rule_name",
        "severity",
        "affected_entity",
        "reason",
        "source_ip",
        "computer",
        "supporting_evidence"
    ]

    with open(CSV_PATH, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for alert in alerts:
            row = alert.copy()
            row["supporting_evidence"] = json.dumps(
                row.get("supporting_evidence", [])
            )
            writer.writerow(row)


def generate_summary(alerts, events_processed):
    """Generate analysis summary."""

    severity_counts = Counter(
        alert.get("severity", "Unknown") for alert in alerts
    )

    rule_counts = Counter(
        alert.get("rule_id", "Unknown") for alert in alerts
    )

    summary = {
        "events_processed": events_processed,
        "total_alerts": len(alerts),
        "severity_counts": dict(severity_counts),
        "rule_counts": dict(rule_counts)
    }

    with open(SUMMARY_PATH, "w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    return summary


def save_all_results(alerts, events_processed):
    """Save alerts in all formats and generate summary."""

    save_alerts_to_sqlite(alerts)
    export_alerts_to_json(alerts)
    export_alerts_to_csv(alerts)

    return generate_summary(alerts, events_processed)
