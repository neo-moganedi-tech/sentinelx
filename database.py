import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "sentinelx.db"


def get_connection():
    DATA_DIR.mkdir(exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                username TEXT,
                ip_address TEXT,
                computer TEXT,
                event_time TEXT NOT NULL,
                source TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                ip_address TEXT,
                attempts INTEGER NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                alert_time TEXT NOT NULL
            )
        """)


def save_event(event):
    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO events
            (event_id, username, ip_address, computer,
             event_time, source)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            event["event_id"],
            event["username"],
            event["ip_address"],
            event["computer"],
            event["event_time"],
            event["source"]
        ))
        return cursor.lastrowid


def save_alert(alert):
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO alerts
            (username, ip_address, attempts, severity,
             description, alert_time)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            alert["username"],
            alert["ip_address"],
            alert["attempts"],
            alert["severity"],
            alert["description"],
            alert["alert_time"]
        ))


def get_events():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM events ORDER BY event_time DESC
        """).fetchall()
        return [dict(row) for row in rows]


def get_alerts():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM alerts ORDER BY alert_time DESC
        """).fetchall()
        return [dict(row) for row in rows]


def event_exists(event):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT id FROM events
            WHERE event_id = ?
            AND username = ?
            AND ip_address = ?
            AND event_time = ?
        """, (
            event["event_id"],
            event["username"],
            event["ip_address"],
            event["event_time"]
        )).fetchone()

        return row is not None