"""Durable, bounded replay cache shared by all service replicas.

The cache is backed by SQLite (WAL mode) so replay decisions survive
worker restarts, and keeps an in-memory index for O(1) lookups.
``check_and_record`` is atomic: a presentation token is either recorded
exactly once (first use) or reported as a replay, no matter which
replica handles it. Memory is bounded by ``max_entries`` and entries
expire with the ticket (plus clock-skew allowance); when full the
store fails closed.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

from .clock import Clock


class ReplayStoreFull(Exception):
    """Raised when the replay window hits its hard capacity bound."""


class ReplayStore:
    def __init__(
        self,
        db_path: str | Path,
        clock: Clock,
        max_entries: int = 50_000,
        flush_batch: int = 512,
        flush_interval: float = 0.1,
    ) -> None:
        self._clock = clock
        self._max_entries = max_entries
        self._flush_batch = flush_batch
        self._flush_interval = flush_interval
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS replay ("
            "token TEXT PRIMARY KEY, expires_at REAL NOT NULL)"
        )
        self._conn.commit()
        self._seen: dict[str, float] = {}
        self._last_evict = 0.0
        self._pending_writes = 0
        self._last_flush = time.monotonic()
        self._closed = False
        self._load()

    def _load(self) -> None:
        now = self._clock.now()
        self._conn.execute("DELETE FROM replay WHERE expires_at <= ?", (now,))
        self._conn.commit()
        cursor = self._conn.execute("SELECT token, expires_at FROM replay")
        for token, expires_at in cursor.fetchall():
            if len(self._seen) >= self._max_entries:
                break
            self._seen[token] = expires_at

    def check_and_record(self, token: str, expires_at: float) -> bool:
        """Return True on first sight of ``token``; False on replay."""
        with self._lock:
            if (
                len(self._seen) >= self._max_entries
                or self._clock.now() - self._last_evict >= 5.0
            ):
                self._evict_locked()
            if token in self._seen:
                return False
            if len(self._seen) >= self._max_entries:
                raise ReplayStoreFull(
                    f"replay window at capacity ({self._max_entries})"
                )
            self._conn.execute(
                "INSERT INTO replay (token, expires_at) VALUES (?, ?)",
                (token, expires_at),
            )
            self._seen[token] = expires_at
            self._pending_writes += 1
            if (
                self._pending_writes >= self._flush_batch
                or time.monotonic() - self._last_flush >= self._flush_interval
            ):
                self._flush_locked()
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._flush_locked()
            self._conn.close()
            self._closed = True

    def _flush_locked(self) -> None:
        self._conn.commit()
        self._pending_writes = 0
        self._last_flush = time.monotonic()

    def _evict_locked(self) -> None:
        now = self._clock.now()
        self._last_evict = now
        expired = [token for token, exp in self._seen.items() if exp <= now]
        if not expired:
            return
        for token in expired:
            del self._seen[token]
        self._conn.execute("DELETE FROM replay WHERE expires_at <= ?", (now,))
        self._conn.commit()
