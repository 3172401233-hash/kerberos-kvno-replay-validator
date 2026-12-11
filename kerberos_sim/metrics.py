"""Bounded, thread-safe latency/throughput metrics."""

from __future__ import annotations

import threading
from collections import deque


class Metrics:
    def __init__(self, max_samples: int = 200_000) -> None:
        self._max_samples = max_samples
        self._samples: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def record(self, op: str, latency_seconds: float) -> None:
        with self._lock:
            bucket = self._samples.setdefault(op, deque(maxlen=self._max_samples))
            bucket.append(latency_seconds)

    def count(self, op: str) -> int:
        with self._lock:
            return len(self._samples.get(op, ()))

    def percentile(self, op: str, pct: float) -> float:
        with self._lock:
            data = sorted(self._samples.get(op, ()))
        if not data:
            return 0.0
        rank = min(len(data) - 1, max(0, round((pct / 100.0) * (len(data) - 1))))
        return data[rank]
