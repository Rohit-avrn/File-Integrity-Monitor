
import sqlite3
import os
import json

DB_PATH = "data/fim.db"

os.makedirs("data", exist_ok=True)


def get_connection():
    return sqlite3.connect(DB_PATH)


def create_tables():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT UNIQUE NOT NULL,
            sha256 TEXT NOT NULL,
            last_checked TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT NOT NULL,
            event_type TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            details TEXT
        )
    """)

    conn.commit()
    conn.close()


def sync_file_records(hashes):
    """Synchronize the database with the current file snapshot."""

    conn = get_connection()

    try:
        cursor = conn.cursor()

        cursor.execute("DELETE FROM files")

        cursor.executemany("""
            INSERT INTO files (file_path, sha256, last_checked)
            VALUES (?, ?, datetime('now'))
        """, list(hashes.items()))

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


def log_security_event(event):
    """Store an actual FIM security event in SQLite."""

    file_path = (
        event.get("file")
        or event.get("new_file")
        or event.get("old_file")
    )

    conn = get_connection()

    try:
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO security_events
            (file_path, event_type, timestamp, details)
            VALUES (?, ?, ?, ?)
        """, (
            file_path,
            event["event"],
            event["timestamp"],
            json.dumps(event)
        ))

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


def get_all_files():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM files")
    records = cursor.fetchall()

    conn.close()
    return records


def get_all_events():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM security_events
        ORDER BY id DESC
    """)

    events = cursor.fetchall()

    conn.close()
    return events


if __name__ == "__main__":
    create_tables()

    print("\n========== STORED FILES ==========")

    files = get_all_files()

    for file in files:
        print(file)

    print("\n========== SECURITY EVENTS ==========")

    events = get_all_events()

    for event in events:
        print(event)

    print("\n===================================")
