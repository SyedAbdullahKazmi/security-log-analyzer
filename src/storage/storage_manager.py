
import csv
import json
import sqlite3
import hashlib
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone


BASE_DIR = Path(__file__).resolve().parents[2]
OUTPUT_DIR = BASE_DIR / "data" / "processed"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_PATH = OUTPUT_DIR / "security_alerts.db"
JSON_PATH = OUTPUT_DIR / "alerts.json"
CSV_PATH = OUTPUT_DIR / "alerts.csv"
SUMMARY_PATH = OUTPUT_DIR / "summary.json"


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def _alert_fingerprint(alert):
    """Stable fingerprint based on rule, computer and supporting evidence."""
    evidence = alert.get("supporting_evidence", [])
    identity = {
        "rule_id": alert.get("rule_id"),
        "computer": alert.get("computer"),
        "event_category": alert.get("event_category", "SecurityLog"),
        "evidence": evidence,
    }
    return hashlib.sha256(_json(identity).encode("utf-8")).hexdigest()


def get_connection():
    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=30
    )
    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA busy_timeout = 30000")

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

    # Safe migration for databases created by earlier project versions.
    columns = {
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(endpoint_alerts)"
        ).fetchall()
    }

    if "alert_fingerprint" not in columns:
        connection.execute("""
            ALTER TABLE endpoint_alerts
            ADD COLUMN alert_fingerprint TEXT
        """)

    # Backfill fingerprints for alerts already in the database.
    old_alerts = connection.execute("""
        SELECT id, rule_id, computer, event_category,
               supporting_evidence
        FROM endpoint_alerts
        WHERE alert_fingerprint IS NULL
    """).fetchall()

    for row in old_alerts:
        try:
            evidence = json.loads(row["supporting_evidence"] or "[]")
        except (TypeError, json.JSONDecodeError):
            evidence = []

        fingerprint = _alert_fingerprint({
            "rule_id": row["rule_id"],
            "computer": row["computer"],
            "event_category": row["event_category"],
            "supporting_evidence": evidence,
        })

        connection.execute("""
            UPDATE endpoint_alerts
            SET alert_fingerprint = ?
            WHERE id = ?
        """, (fingerprint, row["id"]))

    # Remove old duplicate rows before adding the unique index.
    connection.execute("""
        DELETE FROM endpoint_alerts
        WHERE alert_fingerprint IS NOT NULL
        AND id NOT IN (
            SELECT MIN(id)
            FROM endpoint_alerts
            WHERE alert_fingerprint IS NOT NULL
            GROUP BY alert_fingerprint
        )
    """)

    connection.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        idx_endpoint_alert_fingerprint
        ON endpoint_alerts(alert_fingerprint)
    """)

    connection.commit()
    return connection


def save_endpoint_events(events):
    inserted = 0
    duplicates = 0

    connection = get_connection()

    try:
        for event in events:
            computer = str(event.get("computer", "")).strip()

            if not computer:
                raise ValueError("Event is missing computer name.")

            payload = _json(event)
            event_key = hashlib.sha256(
                payload.encode("utf-8")
            ).hexdigest()

            cursor = connection.execute("""
                INSERT OR IGNORE INTO endpoint_events (
                    event_key, received_at, computer,
                    event_timestamp, windows_event_id, payload_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                event_key,
                datetime.now(timezone.utc).isoformat(),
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

    return {"inserted": inserted, "duplicates": duplicates}


def get_pending_endpoint_events(limit=500):
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT id, computer, payload_json
            FROM endpoint_events
            WHERE processed = 0
            ORDER BY id ASC
            LIMIT ?
        """, (limit,)).fetchall()

        return [{
            "storage_id": row["id"],
            "computer": row["computer"],
            "event": json.loads(row["payload_json"])
        } for row in rows]

    finally:
        connection.close()


def get_endpoint_detection_events():
    """
    Return stored event history for cross-batch correlation.
    Detection rules use timestamps to apply their own time windows.
    """
    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT id, computer, payload_json
            FROM endpoint_events
            ORDER BY id ASC
        """).fetchall()

        return [{
            "storage_id": row["id"],
            "computer": row["computer"],
            "event": json.loads(row["payload_json"])
        } for row in rows]

    finally:
        connection.close()


def mark_endpoint_events_processed(storage_ids):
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


def _insert_endpoint_alerts(connection, alerts):
    inserted = 0

    for alert in alerts:
        fingerprint = _alert_fingerprint(alert)

        cursor = connection.execute("""
            INSERT OR IGNORE INTO endpoint_alerts (
                alert_id, timestamp, event_category,
                rule_id, rule_name, severity,
                affected_entity, reason, source_ip,
                computer, supporting_evidence, alert_fingerprint
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            _json(alert.get("supporting_evidence", [])),
            fingerprint
        ))

        inserted += cursor.rowcount

    return inserted


def save_endpoint_alerts(alerts):
    connection = get_connection()

    try:
        inserted = _insert_endpoint_alerts(connection, alerts)
        connection.commit()
        return {"inserted": inserted, "duplicates": len(alerts) - inserted}

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def complete_endpoint_processing(storage_ids, alerts):
    """
    Save alerts and mark their pending events processed atomically.
    Either both operations succeed, or neither operation is committed.
    """
    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        inserted = _insert_endpoint_alerts(connection, alerts)

        if storage_ids:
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

        return {
            "inserted_alerts": inserted,
            "duplicate_alerts": len(alerts) - inserted
        }

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_endpoint_storage_counts():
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


# Existing dataset-based storage remains separate.

def save_alerts_to_sqlite(alerts):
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
                _json(alert.get("supporting_evidence", []))
            ))

        connection.commit()

    finally:
        connection.close()


def export_alerts_to_json(alerts):
    with open(JSON_PATH, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4, ensure_ascii=False)


def export_alerts_to_csv(alerts):
    fields = [
        "alert_id", "timestamp", "event_category",
        "rule_id", "rule_name", "severity",
        "affected_entity", "reason", "source_ip",
        "computer", "supporting_evidence"
    ]

    with open(CSV_PATH, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for alert in alerts:
            row = alert.copy()
            row["supporting_evidence"] = _json(
                row.get("supporting_evidence", [])
            )
            writer.writerow(row)


def generate_summary(alerts, events_processed):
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
    save_alerts_to_sqlite(alerts)
    export_alerts_to_json(alerts)
    export_alerts_to_csv(alerts)
    return generate_summary(alerts, events_processed)
