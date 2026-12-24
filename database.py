"""Stores the devices in a small SQLite database file (devices.db)."""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = os.environ.get("TRACKER_DB", str(Path(__file__).with_name("devices.db")))

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id          INTEGER PRIMARY KEY,
    device_key  TEXT NOT NULL UNIQUE,  -- the MAC address, or "ip:<address>" if unknown
    ip          TEXT NOT NULL,
    mac         TEXT,
    name        TEXT NOT NULL,         -- name the scanner found
    custom_name TEXT,                  -- name you typed in, which wins
    type        TEXT NOT NULL,         -- type the scanner guessed
    custom_type TEXT,                  -- type you picked, which wins
    vendor      TEXT,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
)
"""


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row  # lets us write row["ip"] instead of row[1]
    return closing(conn)            # closes the connection at the end of a "with" block


def init_db():
    with connect() as conn, conn:
        conn.execute(SCHEMA)
        # Rows saved under macOS's placeholder MAC (before it was recognised) aren't
        # real devices: every hidden MAC looks the same, so they can't be matched up.
        conn.execute("DELETE FROM devices WHERE device_key = '02:00:00:00:00:00'")


def save_scan(devices, seen_at=None):
    """Insert new devices, and update the ones we have seen before."""
    seen_at = seen_at or datetime.now(timezone.utc)
    stamp = seen_at.isoformat(timespec="seconds")
    # The inner "conn" makes this one transaction: all rows are saved, or none.
    with connect() as conn, conn:
        for device in devices:
            # A device saved by IP alone (its MAC was hidden, or not known yet) and now
            # seen with a MAC is the same device: move its first sighting and any name
            # or type you gave it onto the MAC row, then drop the IP row.
            old = None
            if device["mac"]:
                old = conn.execute(
                    "SELECT custom_name, custom_type, first_seen FROM devices WHERE device_key = ?",
                    ("ip:" + device["ip"],)).fetchone()
                conn.execute("DELETE FROM devices WHERE device_key = ?", ("ip:" + device["ip"],))
            conn.execute(
                """
                INSERT INTO devices
                    (device_key, ip, mac, name, custom_name, type, custom_type, vendor,
                     first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_key) DO UPDATE SET
                    ip = excluded.ip,
                    name = excluded.name,
                    type = excluded.type,
                    vendor = excluded.vendor,
                    last_seen = excluded.last_seen
                """,
                (
                    device["mac"] or "ip:" + device["ip"],
                    device["ip"], device["mac"], device["name"],
                    old["custom_name"] if old else None,
                    device["type"],
                    old["custom_type"] if old else None,
                    device["vendor"],
                    old["first_seen"] if old else stamp, stamp,
                ),
            )


def list_devices():
    """Return every known device, sorted by IP address."""
    with connect() as conn:
        rows = [dict(row) for row in conn.execute("SELECT * FROM devices")]

    # A device is online if it was seen in the most recent scan.
    latest = max((row["last_seen"] for row in rows), default=None)
    for row in rows:
        row["online"] = row["last_seen"] == latest
        row["name"] = row["custom_name"] or row["name"]
        row["type"] = row["custom_type"] or row["type"]

    # Compare IPs as numbers, so that .9 sorts before .10.
    rows.sort(key=lambda row: tuple(int(part) for part in row["ip"].split(".")))
    return rows


def update_device(device_id, name, device_type):
    """Save your own name and type. A blank value goes back to the automatic one."""
    with connect() as conn, conn:
        cursor = conn.execute(
            "UPDATE devices SET custom_name = ?, custom_type = ? WHERE id = ?",
            (name or None, device_type or None, device_id),
        )
        return cursor.rowcount > 0


def delete_device(device_id):
    with connect() as conn, conn:
        conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
