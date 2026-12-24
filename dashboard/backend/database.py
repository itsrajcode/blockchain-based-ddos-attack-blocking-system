"""
dashboard/backend/database.py
SQLite persistence for attack events.
"""

import os
import sqlite3
import threading
from datetime import datetime, timezone
from typing import List, Dict

from detector.config_loader import cfg

ROOT    = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DB_PATH = os.path.join(ROOT, cfg["logging"]["db_path"])
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

_lock = threading.Lock()


def _conn():
    return sqlite3.connect(DB_PATH, check_same_thread=False)


def init_db():
    with _lock, _conn() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT,
                src_ip      TEXT,
                attack_type TEXT,
                severity    TEXT,
                confidence  REAL,
                pps         REAL,
                syn_ratio   REAL,
                action      TEXT,
                chain_index INTEGER,
                chain_hash  TEXT
            )
        """)
        con.commit()


def log_event(event: Dict):
    with _lock, _conn() as con:
        con.execute("""
            INSERT INTO events
              (timestamp, src_ip, attack_type, severity, confidence,
               pps, syn_ratio, action, chain_index, chain_hash)
            VALUES (?,?,?,?,?,?,?,?,?,?)
        """, (
            event.get("timestamp"),
            event.get("src_ip"),
            event.get("attack_type"),
            event.get("severity"),
            event.get("confidence"),
            event.get("pps"),
            event.get("syn_ratio"),
            event.get("action"),
            event.get("chain_index"),
            event.get("chain_hash"),
        ))
        con.commit()


def get_recent_events(limit: int = 50) -> List[Dict]:
    with _lock, _conn() as con:
        con.row_factory = sqlite3.Row
        rows = con.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def get_stats_row() -> Dict:
    with _lock, _conn() as con:
        row = con.execute("""
            SELECT COUNT(*) as total,
                   SUM(CASE WHEN action='BLOCKED' THEN 1 ELSE 0 END) as blocked
            FROM events
        """).fetchone()
        return {"total_events": row[0], "total_blocked": row[1] or 0}
