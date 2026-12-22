
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

CHUNK_SIZE = 1024 * 1024
ALGORITHM = "sha256"
BASELINE_VERSION = 1

def current_time():
    return datetime.now(timezone.utc).isoformat()

def calculate_hash(file_path):
    """Calculate SHA-256 hash without loading the whole file into memory."""

    before = file_path.stat()
    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:
        while True:
            chunk = file.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256.update(chunk)

    after = file_path.stat()

    if (before.st_size, before.st_mtime_ns) != (
        after.st_size, after.st_mtime_ns
    ):
        raise RuntimeError("File changed while being scanned")

    return sha256.hexdigest()

def validate_paths(directory, baseline):
    root = directory.resolve()
    baseline_path = baseline.resolve()

    if not root.is_dir():
        raise ValueError(f"Directory does not exist: {root}")

    if baseline_path == root or root in baseline_path.parents:
        raise ValueError(
            "Store the baseline outside the monitored directory."
        )

    return root, baseline_path

def scan_directory(root):
    """Return file hashes and any scanning errors."""

    hashes = {}
    errors = []

    def handle_walk_error(error):
        errors.append(str(error))

    for current_root, directories, filenames in os.walk(
        root, topdown=True, followlinks=False,
        onerror=handle_walk_error
    ):
        current_path = Path(current_root)

        # Do not follow symbolic-link directories.
        directories[:] = [
            name for name in directories
            if not (current_path / name).is_symlink()
        ]

        for filename in filenames:
            file_path = current_path / filename

            if file_path.is_symlink():
                continue

            relative_path = file_path.relative_to(root).as_posix()

            try:
                hashes[relative_path] = calculate_hash(file_path)
            except (OSError, RuntimeError) as error:
                errors.append(f"{relative_path}: {error}")

    return hashes, errors

def save_baseline(path, root, hashes):
    """Save baseline using an atomic file replacement."""

    data = {
        "version": BASELINE_VERSION,
        "algorithm": ALGORITHM,
        "root": str(root),
        "created_at": current_time(),
        "files": hashes
    }

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(path.name + ".tmp")

    try:
        with temporary_path.open("w", encoding="utf-8") as file:
            json.dump(data, file, indent=4)

        os.replace(temporary_path, path)

    finally:
        if temporary_path.exists():
            temporary_path.unlink()

def load_baseline(path):
    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if data.get("version") != BASELINE_VERSION:
        raise ValueError("Unsupported baseline version.")

    if data.get("algorithm") != ALGORITHM:
        raise ValueError("Unexpected hashing algorithm.")

    if not isinstance(data.get("files"), dict):
        raise ValueError("Invalid baseline file data.")

    return data

def initialize(directory, baseline):
    root, baseline_path = validate_paths(directory, baseline)

    hashes, errors = scan_directory(root)

    if errors:
        print("\nBaseline creation stopped due to scanning errors:")
        for error in errors:
            print(f"  ERROR: {error}")
        return

    save_baseline(baseline_path, root, hashes)

    print("\nBaseline created successfully!")
    print(f"Monitored directory: {root}")
    print(f"Files recorded: {len(hashes)}")
    print(f"Baseline location: {baseline_path}")


def log_events(events):
    """Append security events to a JSON Lines log."""

    if not events:
        return

    log_directory = Path("logs")
    log_directory.mkdir(parents=True, exist_ok=True)

    log_file = log_directory / "events.jsonl"

    with log_file.open("a", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")

def monitor(directory, baseline):
    root, baseline_path = validate_paths(directory, baseline)

    if not baseline_path.is_file():
        raise FileNotFoundError("Baseline not found. Initialize first.")

    original = load_baseline(baseline_path)

    if original.get("root") != str(root):
        raise ValueError("This baseline belongs to a different directory.")

    old_hashes = original["files"]
    new_hashes, errors = scan_directory(root)

    old_files = set(old_hashes)
    new_files = set(new_hashes)

    added = sorted(new_files - old_files)
    modified = sorted(
        path for path in old_files & new_files
        if old_hashes[path] != new_hashes[path]
    )

    # Avoid false deletion reports if any files could not be scanned.
    deleted = []
    if not errors:
        deleted = sorted(old_files - new_files)

    print("\n========== FILE INTEGRITY REPORT ==========")

    print(f"\nFiles currently scanned: {len(new_hashes)}")

    print(f"\n[+] Added: {len(added)}")
    for path in added:
        print(f"    {path}")

    print(f"\n[!] Modified: {len(modified)}")
    for path in modified:
        print(f"    {path}")

    print(f"\n[-] Deleted: {len(deleted)}")
    for path in deleted:
        print(f"    {path}")

    if errors:
        print("\n[!] SCAN INCOMPLETE")
        print("Deletion detection was suppressed.")
        for error in errors:
            print(f"    ERROR: {error}")


    # Create security event records
    events = []

    for path in added:
        events.append({
            "event": "FILE_ADDED",
            "file": path,
            "timestamp": current_time(),
            "previous_hash": None,
            "current_hash": new_hashes[path]
        })

    for path in modified:
        events.append({
            "event": "FILE_MODIFIED",
            "file": path,
            "timestamp": current_time(),
            "previous_hash": old_hashes[path],
            "current_hash": new_hashes[path]
        })

    for path in deleted:
        events.append({
            "event": "FILE_DELETED",
            "file": path,
            "timestamp": current_time(),
            "previous_hash": old_hashes[path],
            "current_hash": None
        })

    if not errors:
        try:
            log_events(events)
            if events:
                print(f"\n[LOG] Recorded {len(events)} security events.")
        except OSError as error:
            print(f"\n[!] Could not write event log: {error}")


    if not added and not modified and not deleted and not errors:
        print("\n[OK] No integrity changes detected.")

    print("\n===========================================")

def main():
    parser = argparse.ArgumentParser(
        description="SHA-256 File Integrity Monitoring System"
    )

    commands = parser.add_subparsers(dest="command", required=True)

    for command in ("init", "scan"):
        subparser = commands.add_parser(command)
        subparser.add_argument(
            "--directory", required=True,
            help="Directory to monitor"
        )
        subparser.add_argument(
            "--baseline", required=True,
            help="Path to the baseline JSON file"
        )

    args = parser.parse_args()

    try:
        if args.command == "init":
            initialize(
                Path(args.directory),
                Path(args.baseline)
            )
        else:
            monitor(
                Path(args.directory),
                Path(args.baseline)
            )

    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"\nERROR: {error}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()