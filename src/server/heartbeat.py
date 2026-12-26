
import sqlite3
from datetime import datetime, timezone

from src.storage.storage_manager import get_connection


def register_heartbeat(computer):
    if not computer or not isinstance(computer, str):
        raise ValueError("Invalid computer name")

    now = datetime.now(timezone.utc).isoformat()

    connection = get_connection()

    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS endpoint_heartbeats (
                computer TEXT PRIMARY KEY,
                last_seen TEXT NOT NULL
            )
            """
        )

        connection.execute(
            """
            INSERT INTO endpoint_heartbeats (computer, last_seen)
            VALUES (?, ?)
            ON CONFLICT(computer)
            DO UPDATE SET last_seen = excluded.last_seen
            """,
            (computer.strip(), now)
        )

        connection.commit()

    finally:
        connection.close()


def get_endpoint_status(timeout_seconds=30):
    connection = get_connection()

    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS endpoint_heartbeats (
                computer TEXT PRIMARY KEY,
                last_seen TEXT NOT NULL
            )
            """
        )

        rows = connection.execute(
            """
            SELECT computer, last_seen
            FROM endpoint_heartbeats
            """
        ).fetchall()

        now = datetime.now(timezone.utc)

        results = []

        for computer, last_seen in rows:
            last_time = datetime.fromisoformat(last_seen)
            elapsed = (now - last_time).total_seconds()

            results.append({
                "computer": computer,
                "last_seen": last_seen,
                "status": "Online" if elapsed <= timeout_seconds else "Offline"
            })

        return results

    finally:
        connection.close()
