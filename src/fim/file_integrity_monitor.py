import argparse
import hashlib
import json
import os
import platform
import time

from datetime import datetime, timezone
from pathlib import Path

from src.storage.storage_manager import save_endpoint_alerts


PROJECT_ROOT = Path(__file__).resolve().parents[2]
BASELINE_FILE = PROJECT_ROOT / "data" / "fim" / "baseline.json"


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def calculate_sha256(file_path):
    """Calculate SHA-256 without loading the entire file into memory."""
    digest = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def scan_folders(roots):
    """Collect file metadata and SHA-256 hashes from selected folders."""
    files = {}

    for root in roots:
        root_path = Path(root).expanduser().resolve()

        if not root_path.exists() or not root_path.is_dir():
            raise ValueError(f"Folder does not exist: {root_path}")

        for current_root, directories, filenames in os.walk(root_path):
            # Do not follow directory symlinks.
            directories[:] = [
                name for name in directories
                if not (Path(current_root) / name).is_symlink()
            ]

            for filename in filenames:
                file_path = Path(current_root) / filename

                try:
                    if file_path.is_symlink() or not file_path.is_file():
                        continue

                    stat = file_path.stat()

                    files[str(file_path)] = {
                        "size": stat.st_size,
                        "modified": stat.st_mtime,
                        "sha256": calculate_sha256(file_path),
                    }

                except (PermissionError, OSError) as error:
                    print(f"Skipped inaccessible file: {file_path} ({error})")

    return files


def load_baseline():
    if not BASELINE_FILE.exists():
        raise FileNotFoundError(
            "FIM baseline not found. Create it first using the baseline command."
        )

    with open(BASELINE_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def save_baseline(roots, files):
    BASELINE_FILE.parent.mkdir(parents=True, exist_ok=True)

    data = {
        "computer": platform.node(),
        "created_at": utc_now(),
        "roots": [str(Path(root).resolve()) for root in roots],
        "files": files,
    }

    temporary_file = BASELINE_FILE.with_suffix(".tmp")

    with open(temporary_file, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

    temporary_file.replace(BASELINE_FILE)


def create_baseline(roots):
    files = scan_folders(roots)
    save_baseline(roots, files)

    print("\n===== FIM BASELINE CREATED =====")
    print("Computer:", platform.node())
    print("Selected folders:", len(roots))
    print("Files recorded:", len(files))
    print("Baseline:", BASELINE_FILE)


def build_alert(change_type, file_path, old_data, new_data):
    rule_names = {
        "created": ("FIM-01", "File Created"),
        "modified": ("FIM-02", "File Modified"),
        "deleted": ("FIM-03", "File Deleted"),
    }

    rule_id, rule_name = rule_names[change_type]

    evidence = {
        "file_path": file_path,
        "change_type": change_type,
        "old_sha256": old_data.get("sha256") if old_data else None,
        "new_sha256": new_data.get("sha256") if new_data else None,
        "old_size": old_data.get("size") if old_data else None,
        "new_size": new_data.get("size") if new_data else None,
    }

    return {
        "alert_id": f"ALT-FIM-{int(time.time() * 1000)}-{rule_id}",
        "timestamp": utc_now(),
        "event_category": "File Integrity",
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": "Medium",
        "affected_entity": file_path,
        "reason": f"File integrity monitoring detected a {change_type} file.",
        "computer": platform.node(),
        "supporting_evidence": [evidence],
    }


def scan_for_changes():
    baseline = load_baseline()

    old_files = baseline["files"]
    roots = baseline["roots"]

    current_files = scan_folders(roots)

    created = set(current_files) - set(old_files)
    deleted = set(old_files) - set(current_files)
    common = set(old_files) & set(current_files)

    modified = {
        path for path in common
        if old_files[path]["sha256"] != current_files[path]["sha256"]
    }

    alerts = []

    for path in sorted(created):
        alerts.append(build_alert("created", path, None, current_files[path]))

    for path in sorted(modified):
        alerts.append(
            build_alert("modified", path, old_files[path], current_files[path])
        )

    for path in sorted(deleted):
        alerts.append(build_alert("deleted", path, old_files[path], None))

    if alerts:
        save_endpoint_alerts(alerts)

    # Update baseline so the same changes are not repeatedly reported.
    save_baseline(roots, current_files)

    print("\n===== FIM SCAN RESULTS =====")
    print("Computer:", platform.node())
    print("Files scanned:", len(current_files))
    print("Created:", len(created))
    print("Modified:", len(modified))
    print("Deleted:", len(deleted))
    print("Alerts saved:", len(alerts))

    for alert in alerts:
        print(
            alert["rule_id"],
            "|",
            alert["rule_name"],
            "|",
            alert["affected_entity"],
        )

    return alerts


def watch_folders(interval):
    if interval < 2:
        raise ValueError("Monitoring interval must be at least 2 seconds.")

    print("FIM continuous monitoring started.")
    print("Press Ctrl+C to stop.")

    while True:
        scan_for_changes()
        time.sleep(interval)


def main():
    parser = argparse.ArgumentParser(
        description="File Integrity Monitoring (FIM)"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline_parser = subparsers.add_parser("baseline")
    baseline_parser.add_argument("folders", nargs="+")

    subparsers.add_parser("scan")

    watch_parser = subparsers.add_parser("watch")
    watch_parser.add_argument("--interval", type=int, default=10)

    args = parser.parse_args()

    if args.command == "baseline":
        create_baseline(args.folders)

    elif args.command == "scan":
        scan_for_changes()

    elif args.command == "watch":
        watch_folders(args.interval)


if __name__ == "__main__":
    main()