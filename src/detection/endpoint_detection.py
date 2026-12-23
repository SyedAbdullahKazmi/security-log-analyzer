import uuid

from src.detection.rules import (
    detect_repeated_failed_logins,
    detect_success_after_failures,
    detect_privileged_account_change,
    detect_unusual_activity_volume,
)
from src.detection.alert_manager import generate_alerts
from src.storage.storage_manager import (
    get_pending_endpoint_events,
    mark_endpoint_events_processed,
    mark_endpoint_events_failed,
    save_endpoint_alerts,
)


FIM_RULES = {
    "fim_file_created": ("FIM-01", "File Created"),
    "fim_file_modified": ("FIM-02", "File Modified"),
    "fim_file_deleted": ("FIM-03", "File Deleted"),
}


def build_fim_alert(event, computer):
    rule_id, rule_name = FIM_RULES[event["event_type"]]

    evidence = {
        "event_id": event.get("event_id"),
        "timestamp": event.get("timestamp"),
        "file_path": event.get("file_path"),
        "old_sha256": event.get("old_sha256"),
        "new_sha256": event.get("new_sha256"),
        "message": event.get("message"),
    }

    return {
        "alert_id": f"ALT-{rule_id}-{uuid.uuid4().hex[:12]}",
        "timestamp": event.get("timestamp"),
        "event_category": "File Integrity",
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": "Medium",
        "affected_entity": event.get("file_path", "Unknown file"),
        "reason": event.get("message", rule_name),
        "computer": computer,
        "supporting_evidence": [evidence],
    }


def process_endpoint_events(limit=500):
    records = get_pending_endpoint_events(limit=limit)

    if not records:
        print("No pending endpoint events.")
        return

    storage_ids = [record["storage_id"] for record in records]

    try:
        security_events = []
        fim_alerts = []

        for record in records:
            event = dict(record["event"])
            event_type = event.get("event_type", "")

            if event_type in FIM_RULES:
                fim_alerts.append(
                    build_fim_alert(event, record["computer"])
                )
            else:
                event["computer"] = record["computer"]
                security_events.append(event)

        r1 = detect_repeated_failed_logins(security_events)
        r2 = detect_success_after_failures(security_events)
        r3 = detect_privileged_account_change(security_events)
        r4 = detect_unusual_activity_volume(security_events)

        findings = r1 + r2 + r3 + r4
        security_alerts = generate_alerts(findings)

        all_alerts = security_alerts + fim_alerts

        if all_alerts:
            save_endpoint_alerts(all_alerts)

        mark_endpoint_events_processed(storage_ids)

        print("\n===== ENDPOINT DETECTION SUMMARY =====")
        print("Total endpoint events:", len(records))
        print("Security events:", len(security_events))
        print("FIM events:", len(fim_alerts))
        print("R1 findings:", len(r1))
        print("R2 findings:", len(r2))
        print("R3 findings:", len(r3))
        print("R4 findings:", len(r4))
        print("Total alerts saved:", len(all_alerts))
        print("Endpoint events marked as processed.")

        for alert in all_alerts:
            print(
                alert["alert_id"],
                "|",
                alert["rule_id"],
                "|",
                alert["severity"],
                "|",
                alert["affected_entity"],
            )

    except Exception as error:
        mark_endpoint_events_failed(storage_ids, str(error))
        print("Endpoint processing failed:", error)
        raise


if __name__ == "__main__":
    process_endpoint_events()