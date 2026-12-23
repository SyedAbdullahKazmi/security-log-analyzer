
import csv
import json
import sqlite3
import hashlib
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone


# Project root directory
BASE_DIR = Path(__file__).resolve().parents[2]

# Output directory
OUTPUT_DIR = BASE_DIR / "data" / "processed"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Existing storage files
DATABASE_PATH = OUTPUT_DIR / "security_alerts.db"
JSON_PATH = OUTPUT_DIR / "alerts.json"
CSV_PATH = OUTPUT_DIR / "alerts.csv"
SUMMARY_PATH = OUTPUT_DIR / "summary.json"


def get_connection():
    """Create a SQLite connection and initialize endpoint storage."""
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    connection.execute("""
        CREATE TABLE IF NOT EXISTS endpoint_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_key TEXT NOT NULL UNIQUE,
            received_at TEXT NOT NULL,
            computer TEXT NOT NULL,
            event_timestamp TEXT,
            windows_event_id TEXT,
            payload_json TEXT NOT NULL,
            processed INTEGER NOT NULL DEFAULT 0,
            processing_error TEXT
        )
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_endpoint_events_pending
        ON endpoint_events(processed, id)
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS endpoint_alerts (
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

    connection.commit()
    return connection


def save_endpoint_events(events):
    """
    Permanently store events received from authorized endpoint agents.
    Duplicate event payloads are ignored.
    """

    inserted = 0
    duplicates = 0

    connection = get_connection()

    try:
        for event in events:
            computer = str(event.get("computer", "")).strip()

            if not computer:
                raise ValueError("Event is missing computer name.")

            payload = json.dumps(
                event,
                sort_keys=True,
                ensure_ascii=False
            )

            event_key = hashlib.sha256(
                payload.encode("utf-8")
            ).hexdigest()

            received_at = datetime.now(timezone.utc).isoformat()

            cursor = connection.execute("""
                INSERT OR IGNORE INTO endpoint_events (
                    event_key,
                    received_at,
                    computer,
                    event_timestamp,
                    windows_event_id,
                    payload_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                event_key,
                received_at,
                computer,
                event.get("timestamp"),
                str(event.get("event_id", "")),
                payload
            ))

            if cursor.rowcount == 1:
                inserted += 1
            else:
                duplicates += 1

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

    return {
        "inserted": inserted,
        "duplicates": duplicates
    }


def get_pending_endpoint_events(limit=500):
    """Return endpoint events that have not been processed yet."""

    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT id, computer, payload_json
            FROM endpoint_events
            WHERE processed = 0
            ORDER BY id ASC
            LIMIT ?
        """, (limit,)).fetchall()

        results = []

        for row in rows:
            event = json.loads(row["payload_json"])
            results.append({
                "storage_id": row["id"],
                "computer": row["computer"],
                "event": event
            })

        return results

    finally:
        connection.close()


def mark_endpoint_events_processed(storage_ids):
    """Mark successfully analyzed endpoint events as processed."""

    if not storage_ids:
        return

    connection = get_connection()

    try:
        placeholders = ",".join("?" for _ in storage_ids)

        connection.execute(
            f"""
            UPDATE endpoint_events
            SET processed = 1, processing_error = NULL
            WHERE id IN ({placeholders})
            """,
            tuple(storage_ids)
        )

        connection.commit()

    finally:
        connection.close()


def mark_endpoint_events_failed(storage_ids, error_message):
    """Keep failed events pending and record the processing error."""

    if not storage_ids:
        return

    connection = get_connection()

    try:
        placeholders = ",".join("?" for _ in storage_ids)

        connection.execute(
            f"""
            UPDATE endpoint_events
            SET processing_error = ?
            WHERE id IN ({placeholders})
            """,
            (str(error_message)[:1000], *storage_ids)
        )

        connection.commit()

    finally:
        connection.close()


def save_endpoint_alerts(alerts):
    """Append alerts generated from endpoint events."""

    connection = get_connection()

    try:
        for alert in alerts:
            connection.execute("""
                INSERT INTO endpoint_alerts (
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
                json.dumps(
                    alert.get("supporting_evidence", []),
                    ensure_ascii=False
                )
            ))

        connection.commit()

    finally:
        connection.close()


def get_endpoint_storage_counts():
    """Return endpoint event and alert counts."""

    connection = get_connection()

    try:
        event_count = connection.execute(
            "SELECT COUNT(*) FROM endpoint_events"
        ).fetchone()[0]

        pending_count = connection.execute(
            "SELECT COUNT(*) FROM endpoint_events WHERE processed = 0"
        ).fetchone()[0]

        alert_count = connection.execute(
            "SELECT COUNT(*) FROM endpoint_alerts"
        ).fetchone()[0]

        return {
            "total_events": event_count,
            "pending_events": pending_count,
            "endpoint_alerts": alert_count
        }

    finally:
        connection.close()


# --------------------------------------------------
# EXISTING DATASET-BASED STORAGE
# Kept separate to preserve the existing project workflow.
# --------------------------------------------------

def save_alerts_to_sqlite(alerts):
    """Save the latest dataset-based alert batch."""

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
                json.dumps(
                    alert.get("supporting_evidence", []),
                    ensure_ascii=False
                )
            ))

        connection.commit()

    finally:
        connection.close()


def export_alerts_to_json(alerts):
    """Export dataset-based alerts into JSON."""

    with open(JSON_PATH, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4, ensure_ascii=False)


def export_alerts_to_csv(alerts):
    """Export dataset-based alerts into CSV."""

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
                row.get("supporting_evidence", []),
                ensure_ascii=False
            )
            writer.writerow(row)


def generate_summary(alerts, events_processed):
    """Generate dataset-based analysis summary."""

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
    """Save existing dataset-based results."""

    save_alerts_to_sqlite(alerts)
    export_alerts_to_json(alerts)
    export_alerts_to_csv(alerts)

    return generate_summary(alerts, events_processed)
