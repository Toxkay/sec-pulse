from __future__ import annotations

import hashlib
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
WORD_RE = re.compile(r"[a-z0-9]{3,}")
STOP_WORDS = {
    "the", "and", "for", "with", "from", "that", "this", "into", "over", "after",
    "new", "how", "why", "what", "when", "are", "was", "were", "has", "have",
    "using", "via", "about", "more", "than", "their", "your", "our", "out",
}


def extract_cves(text: str) -> list[str]:
    return sorted({m.upper() for m in CVE_RE.findall(text or "")})


def _title_tokens(title: str) -> set[str]:
    return {w for w in WORD_RE.findall(title.lower()) if w not in STOP_WORDS}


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
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS seen_cves (
                cve_id TEXT PRIMARY KEY,
                source_name TEXT NOT NULL,
                seen_at TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS notified_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                item_key TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                url TEXT NOT NULL,
                source_name TEXT NOT NULL,
                category TEXT NOT NULL,
                topic TEXT NOT NULL,
                score INTEGER NOT NULL,
                summary TEXT NOT NULL,
                sent_at TEXT NOT NULL
            )
            """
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

    def is_duplicate_story(self, title: str, content: str, category: str) -> str | None:
        """Returns reason string if this CVE or near-identical story was already notified recently."""
        if category in ("podcast", "video"):
            return None

        # 1. CVE-level deduplication (skip if same CVE was already sent within last 48h)
        cves = extract_cves(f"{title} {content[:500]}")
        if cves:
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
            placeholders = ",".join("?" for _ in cves)
            cur = self._conn.execute(
                f"SELECT cve_id FROM seen_cves WHERE cve_id IN ({placeholders}) AND seen_at >= ? LIMIT 1",
                (*cves, cutoff),
            )
            row = cur.fetchone()
            if row:
                return f"CVE already covered ({row[0]})"

        # 2. Fuzzy title similarity against items notified in the last 36h
        new_tokens = _title_tokens(title)
        if len(new_tokens) >= 4:
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=36)).isoformat()
            cur = self._conn.execute(
                "SELECT title FROM notified_items WHERE sent_at >= ?",
                (cutoff,),
            )
            for (old_title,) in cur.fetchall():
                old_tokens = _title_tokens(old_title)
                if not old_tokens:
                    continue
                overlap = len(new_tokens & old_tokens) / max(1, len(new_tokens | old_tokens))
                if overlap >= 0.65:
                    return f"Similar story already covered: {old_title[:60]}"

        return None

    def mark_seen(
        self,
        item_key: str,
        title: str,
        source_name: str,
        category: str,
        content: str = "",
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        title_hash = self._hash_title(title)
        self._conn.execute(
            """
            INSERT OR IGNORE INTO seen_items (item_key, title_hash, source_name, category, seen_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (item_key, title_hash, source_name, category, now),
        )
        for cve_id in extract_cves(f"{title} {content[:500]}"):
            self._conn.execute(
                """
                INSERT OR IGNORE INTO seen_cves (cve_id, source_name, seen_at)
                VALUES (?, ?, ?)
                """,
                (cve_id, source_name, now),
            )
        self._conn.commit()

    def record_notified(
        self,
        item_key: str,
        title: str,
        url: str,
        source_name: str,
        category: str,
        topic: str,
        score: int,
        summary: str,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            """
            INSERT OR IGNORE INTO notified_items
            (item_key, title, url, source_name, category, topic, score, summary, sent_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (item_key, title, url, source_name, category, topic, score, summary, now),
        )
        self._conn.commit()

    def recent_notified(self, days: int = 7, limit: int = 40) -> list[dict]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        cur = self._conn.execute(
            """
            SELECT title, url, source_name, category, topic, score, summary, sent_at
            FROM notified_items
            WHERE sent_at >= ?
            ORDER BY score DESC, sent_at DESC
            LIMIT ?
            """,
            (cutoff, limit),
        )
        cols = ["title", "url", "source_name", "category", "topic", "score", "summary", "sent_at"]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def count(self) -> int:
        cur = self._conn.execute("SELECT COUNT(*) FROM seen_items")
        row = cur.fetchone()
        return int(row[0]) if row else 0

    def close(self) -> None:
        self._conn.close()
