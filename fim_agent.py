import argparse
import hashlib
import json
import os
import platform
import ssl
import time
import urllib.request

from datetime import datetime, timezone
from pathlib import Path


SERVER_BASE_URL = "https://192.168.18.150:8443"
SERVER_URL = SERVER_BASE_URL + "/events"
HEARTBEAT_URL = SERVER_BASE_URL + "/heartbeat"

CA_FILE = Path.home() / "certs" / "ca_cert.pem"

LOCAL_APP_DATA = Path(
    os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local"))
)

BASELINE_FILE = (
    LOCAL_APP_DATA / "SecurityLogFIM" / "baseline.json"
)


# ==================================================
# BASIC FUNCTIONS
# ==================================================

def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def get_ssl_context():
    if not CA_FILE.is_file():
        raise FileNotFoundError(
            f"CA certificate not found: {CA_FILE}"
        )

    return ssl.create_default_context(cafile=str(CA_FILE))


def get_token():
    token = os.environ.get("SECURITY_LOG_TOKEN")

    if not token:
        raise RuntimeError(
            "SECURITY_LOG_TOKEN is not configured."
        )

    return token


# ==================================================
# MONITORED FOLDERS
# ==================================================

def get_default_folders():

    home = Path.home()

    folders = [
        home / "Desktop",
        home / "Downloads",
        home / "Documents",
    ]

    onedrive = os.environ.get("OneDrive")

    if onedrive:
        onedrive = Path(onedrive)

        for name in ["Desktop", "Downloads", "Documents"]:
            folders.append(onedrive / name)

    valid_folders = []

    for folder in folders:
        if folder.is_dir():
            resolved = str(folder.resolve())

            if resolved not in valid_folders:
                valid_folders.append(resolved)

    return valid_folders


# ==================================================
# FILE AND FOLDER SCANNING
# ==================================================

def scan_folder(folder, previous_items=None):

    folder = Path(folder).expanduser().resolve()

    if not folder.is_dir():
        raise ValueError(f"Folder does not exist: {folder}")

    if previous_items is None:
        previous_items = {}

    result = {}

    for current, directories, filenames in os.walk(folder):

        current_path = Path(current)

        directories[:] = [
            name for name in directories
            if not (current_path / name).is_symlink()
        ]

        for directory in directories:

            path = current_path / directory

            try:
                result[str(path)] = {
                    "kind": "directory"
                }

            except OSError as error:
                print("Skipped directory:", path, error)

        for filename in filenames:

            path = current_path / filename

            try:
                if path.is_symlink() or not path.is_file():
                    continue

                stat = path.stat()
                path_key = str(path)

                previous = previous_items.get(path_key, {})

                if (
                    previous.get("size") == stat.st_size
                    and previous.get("modified") == stat.st_mtime
                    and previous.get("sha256")
                ):
                    file_hash = previous["sha256"]

                else:
                    file_hash = sha256_file(path)

                result[path_key] = {
                    "kind": "file",
                    "size": stat.st_size,
                    "modified": stat.st_mtime,
                    "sha256": file_hash,
                }

            except (PermissionError, OSError) as error:
                print("Skipped file:", path, error)

    return result


# ==================================================
# CENTRAL SERVER COMMUNICATION
# ==================================================

def send_events(events):

    if not events:
        return

    token = get_token()
    context = get_ssl_context()

    payload = json.dumps({
        "events": events
    }).encode("utf-8")

    request = urllib.request.Request(
        SERVER_URL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )

    with urllib.request.urlopen(
        request,
        context=context,
        timeout=30
    ) as response:

        print(
            "Central server response:",
            response.read().decode()
        )


def send_heartbeat():

    token = get_token()
    context = get_ssl_context()

    payload = json.dumps({
        "computer": platform.node()
    }).encode("utf-8")

    request = urllib.request.Request(
        HEARTBEAT_URL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )

    with urllib.request.urlopen(
        request,
        context=context,
        timeout=10
    ) as response:

        result = json.loads(
            response.read().decode("utf-8")
        )

        if response.status == 200:
            print(
                "Heartbeat successful:",
                result.get("computer")
            )


# ==================================================
# BASELINE CREATION
# ==================================================

def create_baseline(folder=None):

    folders = []

    if folder is None:

        folders = get_default_folders()

        if BASELINE_FILE.is_file():

            try:
                old_data = json.loads(
                    BASELINE_FILE.read_text(encoding="utf-8")
                )

                old_folders = old_data.get("folders", [])

                if not old_folders and old_data.get("folder"):
                    old_folders = [old_data["folder"]]

                for old_folder in old_folders:

                    if Path(old_folder).is_dir():

                        resolved = str(
                            Path(old_folder).resolve()
                        )

                        if resolved not in folders:
                            folders.append(resolved)

            except (OSError, ValueError):
                pass

    else:

        selected = Path(folder).expanduser().resolve()

        if not selected.is_dir():
            raise ValueError(
                f"Folder does not exist: {selected}"
            )

        folders = [str(selected)]

    if not folders:
        raise RuntimeError(
            "No valid monitoring folders were found."
        )

    all_files = {}

    for monitored_folder in folders:

        print("Creating baseline for:", monitored_folder)

        scanned = scan_folder(monitored_folder)

        all_files.update(scanned)

        print("Items recorded:", len(scanned))

    BASELINE_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    data = {
        "computer": platform.node(),
        "folders": folders,
        "created_at": utc_now(),
        "files": all_files,
    }

    BASELINE_FILE.write_text(
        json.dumps(data, indent=4),
        encoding="utf-8"
    )

    print("\nFIM baseline created successfully.")
    print("Computer:", platform.node())
    print("Monitored folders:")

    for monitored_folder in folders:
        print(" -", monitored_folder)

    print("Total recorded items:", len(all_files))
    print("Baseline:", BASELINE_FILE)


# ==================================================
# FIM CHANGE DETECTION
# ==================================================

def check_changes():

    if not BASELINE_FILE.is_file():
        raise FileNotFoundError(
            "Baseline not found. Run --baseline-all first."
        )

    baseline = json.loads(
        BASELINE_FILE.read_text(encoding="utf-8")
    )

    old_items = baseline["files"]

    folders = baseline.get("folders")

    if not folders and baseline.get("folder"):
        folders = [baseline["folder"]]

    if not folders:
        raise ValueError(
            "No monitored folders found in baseline."
        )

    current_items = {}

    for folder in folders:

        scanned = scan_folder(folder, old_items)

        current_items.update(scanned)

    created = set(current_items) - set(old_items)
    deleted = set(old_items) - set(current_items)

    modified = {
        path
        for path in set(old_items) & set(current_items)
        if old_items[path].get("kind") == "file"
        and current_items[path].get("kind") == "file"
        and old_items[path].get("sha256")
        != current_items[path].get("sha256")
    }

    events = []

    def add_event(event_id, event_type, path, message):

        old = old_items.get(path)
        new = current_items.get(path)

        events.append({
            "event_id": event_id,
            "timestamp": utc_now(),
            "computer": platform.node(),
            "event_type": event_type,
            "file_path": path,
            "old_sha256": old.get("sha256") if old else None,
            "new_sha256": new.get("sha256") if new else None,
            "message": message,
        })

    for path in sorted(created):

        item = current_items[path]

        if item["kind"] == "directory":
            add_event(
                "FIM-04",
                "fim_folder_created",
                path,
                "New folder created in monitored location."
            )
        else:
            add_event(
                "FIM-01",
                "fim_file_created",
                path,
                "New file created in monitored location."
            )

    for path in sorted(modified):

        add_event(
            "FIM-02",
            "fim_file_modified",
            path,
            "File content changed: SHA-256 hash mismatch."
        )

    for path in sorted(deleted):

        item = old_items[path]

        if item.get("kind") == "directory":
            add_event(
                "FIM-05",
                "fim_folder_deleted",
                path,
                "Folder deleted from monitored location."
            )
        else:
            add_event(
                "FIM-03",
                "fim_file_deleted",
                path,
                "File deleted from monitored location."
            )

    # Send before updating baseline.
    send_events(events)

    baseline["files"] = current_items
    baseline["last_scan"] = utc_now()

    BASELINE_FILE.write_text(
        json.dumps(baseline, indent=4),
        encoding="utf-8"
    )

    created_files = sum(
        1 for path in created
        if current_items[path]["kind"] == "file"
    )

    created_folders = sum(
        1 for path in created
        if current_items[path]["kind"] == "directory"
    )

    deleted_files = sum(
        1 for path in deleted
        if old_items[path].get("kind") == "file"
    )

    deleted_folders = sum(
        1 for path in deleted
        if old_items[path].get("kind") == "directory"
    )

    print(
        f"FIM scan complete: "
        f"files_created={created_files}, "
        f"folders_created={created_folders}, "
        f"files_modified={len(modified)}, "
        f"files_deleted={deleted_files}, "
        f"folders_deleted={deleted_folders}"
    )


# ==================================================
# MAIN
# ==================================================

def main():

    parser = argparse.ArgumentParser(
        description="Authorized Windows File Integrity Monitoring Agent"
    )

    parser.add_argument(
        "--baseline",
        help="Create baseline for one specified folder"
    )

    parser.add_argument(
        "--baseline-all",
        action="store_true",
        help="Create baseline for monitored folders"
    )

    parser.add_argument(
        "--watch",
        action="store_true"
    )

    parser.add_argument(
        "--interval",
        type=int,
        default=10
    )

    args = parser.parse_args()

    if args.baseline_all:

        create_baseline()

    elif args.baseline:

        create_baseline(args.baseline)

    elif args.watch:

        if args.interval < 2:
            raise ValueError(
                "Interval must be at least 2 seconds."
            )

        print("File Integrity Monitoring started.")
        print("Computer:", platform.node())
        print("Heartbeat interval:", args.interval, "seconds")
        print("Press Ctrl+C to stop.")

        while True:

            try:
                check_changes()

            except Exception as error:
                print("FIM scan/delivery error:", error)

            try:
                send_heartbeat()

            except Exception as error:
                print("Heartbeat delivery error:", error)

            time.sleep(args.interval)

    else:

        parser.print_help()


if __name__ == "__main__":
    main()