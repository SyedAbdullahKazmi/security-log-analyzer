
import uuid
import threading

from src.detection.rules import (
    detect_repeated_failed_logins,
    detect_success_after_failures,
    detect_privileged_account_change,
    detect_unusual_activity_volume,
)

from src.detection.alert_manager import generate_alerts

from src.storage.storage_manager import (
    get_pending_endpoint_events,
    get_endpoint_detection_events,
    mark_endpoint_events_failed,
    complete_endpoint_processing,
)


# ==================================================
# FIM RULES
# ==================================================

FIM_RULES = {
    "fim_file_created": ("FIM-01", "File Created"),
    "fim_file_modified": ("FIM-02", "File Modified"),
    "fim_file_deleted": ("FIM-03", "File Deleted"),
    "fim_folder_created": ("FIM-04", "Folder Created"),
    "fim_folder_deleted": ("FIM-05", "Folder Deleted"),
}


_PROCESSING_LOCK = threading.Lock()


# ==================================================
# BUILD FIM ALERT
# ==================================================

def build_fim_alert(event, computer):

    event_type = event.get("event_type")

    if event_type not in FIM_RULES:
        raise ValueError(
            f"Unsupported FIM event type: {event_type}"
        )

    rule_id, rule_name = FIM_RULES[event_type]

    event["event_id"] = rule_id

    affected_path = event.get(
        "file_path",
        "Unknown"
    )

    evidence = {
        "event_id": rule_id,
        "timestamp": event.get("timestamp"),
        "event_type": event_type,
        "file_path": affected_path,
        "old_sha256": event.get("old_sha256"),
        "new_sha256": event.get("new_sha256"),
        "message": event.get("message"),
    }

    return {
        "alert_id": (
            f"ALT-{rule_id}-{uuid.uuid4().hex[:12]}"
        ),
        "timestamp": event.get("timestamp"),
        "event_category": "File Integrity",
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": "Medium",
        "affected_entity": affected_path,
        "reason": event.get("message", rule_name),
        "computer": computer,
        "supporting_evidence": [evidence],
    }


# ==================================================
# PROCESS ENDPOINT EVENTS
# ==================================================

def process_endpoint_events(limit=500):

    with _PROCESSING_LOCK:

        storage_ids = []

        try:

            records = get_pending_endpoint_events(
                limit=limit
            )

            if not records:

                print("No pending endpoint events.")

                return {
                    "status": "no_pending",
                    "processed_events": 0,
                    "new_alerts": 0,
                    "duplicate_alerts": 0,
                }

            storage_ids = [
                record["storage_id"]
                for record in records
            ]

            # Full event history for cross-batch correlation.
            history = get_endpoint_detection_events()

            security_events = []
            fim_alerts = []

            # ==================================================
            # SECURITY EVENT HISTORY
            # ==================================================

            for record in history:

                event = dict(record["event"])

                event["computer"] = record["computer"]

                if event.get("event_type") in FIM_RULES:
                    continue

                security_events.append(event)

            # ==================================================
            # GENERATE ALERTS FOR NEW FIM EVENTS
            # ==================================================

            for record in records:

                event = dict(record["event"])

                event_type = event.get("event_type")

                if event_type in FIM_RULES:

                    alert = build_fim_alert(
                        event,
                        record["computer"]
                    )

                    fim_alerts.append(alert)

            # ==================================================
            # EXISTING SECURITY DETECTION RULES R1-R4
            # ==================================================

            r1 = detect_repeated_failed_logins(
                security_events
            )

            r2 = detect_success_after_failures(
                security_events
            )

            r3 = detect_privileged_account_change(
                security_events
            )

            r4 = detect_unusual_activity_volume(
                security_events
            )

            findings = r1 + r2 + r3 + r4

            security_alerts = generate_alerts(
                findings
            )

            for alert in security_alerts:

                evidence = alert.get(
                    "supporting_evidence",
                    []
                )

                if evidence:
                    alert["computer"] = (
                        evidence[0].get("computer")
                    )

            # ==================================================
            # COMBINE ALL ALERTS
            # ==================================================

            all_alerts = security_alerts + fim_alerts

            result = complete_endpoint_processing(
                storage_ids,
                all_alerts
            )

            # ==================================================
            # SUMMARY
            # ==================================================

            print("\n===== ENDPOINT DETECTION SUMMARY =====")

            print("New endpoint events:", len(records))
            print("Security events in history:", len(security_events))
            print("New FIM alerts considered:", len(fim_alerts))

            print("R1 findings:", len(r1))
            print("R2 findings:", len(r2))
            print("R3 findings:", len(r3))
            print("R4 findings:", len(r4))

            print(
                "New alerts saved:",
                result["inserted_alerts"]
            )

            print(
                "Duplicate alerts ignored:",
                result["duplicate_alerts"]
            )

            print("Endpoint events marked processed.")

            return {
                "status": "success",
                "processed_events": len(records),
                "new_alerts": result["inserted_alerts"],
                "duplicate_alerts": result["duplicate_alerts"],
                "r1_findings": len(r1),
                "r2_findings": len(r2),
                "r3_findings": len(r3),
                "r4_findings": len(r4),
            }

        except Exception as error:

            if storage_ids:

                try:
                    mark_endpoint_events_failed(
                        storage_ids,
                        str(error)
                    )

                except Exception as storage_error:
                    print(
                        "Could not mark events as failed:",
                        storage_error
                    )

            print(
                "Endpoint processing failed:",
                error
            )

            raise


# ==================================================
# MAIN
# ==================================================

if __name__ == "__main__":

    process_endpoint_events()
