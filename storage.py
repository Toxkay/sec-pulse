from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class SeenStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS seen_items (
                item_key TEXT PRIMARY KEY,
                title_hash TEXT NOT NULL,
                source_name TEXT NOT NULL,
                category TEXT NOT NULL,
                seen_at TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_seen_title_hash ON seen_items (title_hash)"
        )
        self._conn.commit()

    @staticmethod
    def _hash_title(title: str) -> str:
        normalized = " ".join(title.lower().split())
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    def is_seen(self, item_key: str, title: str) -> bool:
        title_hash = self._hash_title(title)
        cur = self._conn.execute(
            "SELECT 1 FROM seen_items WHERE item_key = ? OR title_hash = ? LIMIT 1",
            (item_key, title_hash),
        )
        return cur.fetchone() is not None

    def mark_seen(self, item_key: str, title: str, source_name: str, category: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        title_hash = self._hash_title(title)
        self._conn.execute(
            """
            INSERT OR IGNORE INTO seen_items (item_key, title_hash, source_name, category, seen_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (item_key, title_hash, source_name, category, now),
        )
        self._conn.commit()

    def count(self) -> int:
        cur = self._conn.execute("SELECT COUNT(*) FROM seen_items")
        row = cur.fetchone()
        return int(row[0]) if row else 0

    def close(self) -> None:
        self._conn.close()
