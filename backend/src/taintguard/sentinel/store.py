"""SQLite persistence for scans, incidents and user notifications."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from taintguard.sentinel.models import Incident

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    message_key TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL,
    verdict TEXT NOT NULL,
    score INTEGER NOT NULL,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);
"""


def default_db_path() -> str:
    return os.environ.get("TG_SENTINEL_DB", str(Path.cwd() / "sentinel.db"))


class SentinelStore:
    def __init__(self, path: str | None = None) -> None:
        self.path = path or default_db_path()
        self._lock = threading.Lock()
        self._keeper: sqlite3.Connection | None = None
        if self.path == ":memory:":  # one shared connection so tests keep their data
            self._keeper = sqlite3.connect(":memory:", check_same_thread=False)
        with self._conn() as conn:
            conn.executescript(_SCHEMA)

    @contextmanager
    def _conn(self) -> Generator[sqlite3.Connection, None, None]:
        with self._lock:
            conn = self._keeper or sqlite3.connect(self.path)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            finally:
                if self._keeper is None:
                    conn.close()

    # -- scans ---------------------------------------------------------------
    def get_by_key(self, key: str) -> Incident | None:
        with self._conn() as conn:
            row = conn.execute("SELECT payload FROM scans WHERE message_key=?", (key,)).fetchone()
        return Incident.model_validate_json(row["payload"]) if row else None

    def save(self, incident: Incident) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?)",
                (
                    incident.id,
                    incident.message_key,
                    incident.created_at,
                    incident.verdict,
                    incident.score,
                    incident.model_dump_json(),
                ),
            )

    def incidents(self, limit: int = 50, include_safe: bool = False) -> list[Incident]:
        query = "SELECT payload FROM scans"
        if not include_safe:
            query += " WHERE verdict != 'SAFE'"
        query += " ORDER BY created_at DESC LIMIT ?"
        with self._conn() as conn:
            rows = conn.execute(query, (limit,)).fetchall()
        return [Incident.model_validate_json(r["payload"]) for r in rows]

    def get(self, incident_id: str) -> Incident | None:
        with self._conn() as conn:
            row = conn.execute("SELECT payload FROM scans WHERE id=?", (incident_id,)).fetchone()
        return Incident.model_validate_json(row["payload"]) if row else None

    def stats(self, days: int = 7) -> dict[str, Any]:
        since = (datetime.now(UTC) - timedelta(days=days)).isoformat()
        with self._conn() as conn:
            total = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
            by_verdict = {
                r["verdict"]: r["c"]
                for r in conn.execute("SELECT verdict, COUNT(*) c FROM scans GROUP BY verdict")
            }
            recent = conn.execute(
                "SELECT created_at, payload FROM scans WHERE verdict!='SAFE' AND created_at>=?",
                (since,),
            ).fetchall()
        techniques: dict[str, int] = {}
        categories: dict[str, int] = {}
        per_day: dict[str, int] = {}
        for i in range(days):
            per_day[(datetime.now(UTC) - timedelta(days=days - 1 - i)).date().isoformat()] = 0
        for row in recent:
            data = json.loads(row["payload"])
            for t in data["techniques"]:
                techniques[t] = techniques.get(t, 0) + 1
            for c in data["categories"]:
                categories[c] = categories.get(c, 0) + 1
            day = row["created_at"][:10]
            if day in per_day:
                per_day[day] += 1
        return {
            "emails_scanned": total,
            "attacks_detected": by_verdict.get("MALICIOUS", 0),
            "suspicious": by_verdict.get("SUSPICIOUS", 0),
            "safe": by_verdict.get("SAFE", 0),
            "window_days": days,
            "attacks_in_window": len(recent),
            "per_day": [{"day": d, "count": n} for d, n in per_day.items()],
            "top_techniques": sorted(techniques.items(), key=lambda kv: -kv[1])[:5],
            "top_categories": sorted(categories.items(), key=lambda kv: -kv[1])[:5],
        }

    # -- notifications -------------------------------------------------------
    def add_notification(self, incident_id: str, title: str, body: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO notifications (created_at, incident_id, title, body) VALUES (?,?,?,?)",
                (datetime.now(UTC).isoformat(), incident_id, title, body),
            )

    def notifications(self, unacknowledged_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM notifications"
        if unacknowledged_only:
            query += " WHERE acknowledged=0"
        query += " ORDER BY id DESC LIMIT 50"
        with self._conn() as conn:
            return [dict(r) for r in conn.execute(query).fetchall()]

    def acknowledge(self, notification_id: int) -> bool:
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE notifications SET acknowledged=1 WHERE id=?", (notification_id,)
            )
            return cur.rowcount > 0
