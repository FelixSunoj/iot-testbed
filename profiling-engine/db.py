import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS traffic_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    device_id TEXT,
    topic TEXT NOT NULL,
    direction TEXT NOT NULL,
    payload_bytes INTEGER,
    allowed INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    device_id TEXT,
    event_type TEXT NOT NULL,
    topic TEXT,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    device_type TEXT,
    status TEXT NOT NULL DEFAULT 'learning',
    first_seen TEXT,
    last_seen TEXT
);
"""


def connect(db_path):
    conn = sqlite3.connect(db_path, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def upsert_device(conn, device_id, device_type=None, status=None):
    ts = now_iso()
    row = conn.execute("SELECT device_id, status, device_type FROM devices WHERE device_id=?", (device_id,)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO devices (device_id, device_type, status, first_seen, last_seen) VALUES (?,?,?,?,?)",
            (device_id, device_type, status or "learning", ts, ts),
        )
    else:
        new_type = device_type or row[2]
        new_status = status or row[1]
        conn.execute(
            "UPDATE devices SET device_type=?, status=?, last_seen=? WHERE device_id=?",
            (new_type, new_status, ts, device_id),
        )
    conn.commit()


def log_traffic(conn, device_id, topic, direction, payload_bytes, allowed):
    conn.execute(
        "INSERT INTO traffic_log (ts, device_id, topic, direction, payload_bytes, allowed) VALUES (?,?,?,?,?,?)",
        (now_iso(), device_id, topic, direction, payload_bytes, 1 if allowed else 0),
    )
    conn.commit()


def log_event(conn, device_id, event_type, topic=None, detail=None):
    conn.execute(
        "INSERT INTO security_events (ts, device_id, event_type, topic, detail) VALUES (?,?,?,?,?)",
        (now_iso(), device_id, event_type, topic, detail),
    )
    conn.commit()


def get_device_statuses(conn):
    """{device_id: status} for every known device."""
    return {r[0]: r[1] for r in conn.execute("SELECT device_id, status FROM devices").fetchall()}


def get_quarantined_ids(conn):
    return {d for d, s in get_device_statuses(conn).items() if s == "quarantined"}
