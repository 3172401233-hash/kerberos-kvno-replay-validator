"""Service replicas: stateless authenticators with a coherent key cache.

Authentication decisions are a pure function of (authoritative key
schedule, shared replay cache, clock):

* Key records carry their own ``verify_until`` deadline, so a replica
  with a cached view makes the same accept/reject call as any other
  replica at the same instant — revocation is scheduled, not pushed.
* An unknown kvno or a stale cache forces a synchronous refresh, so a
  replica never rejects a ticket merely because it missed a rotation.
* Replay detection is delegated to the shared durable ReplayStore,
  making "same presentation" yield exactly one acceptance across all
  replicas and across worker restarts.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from .clock import Clock
from .crypto import verify
from .keys import KeyRecord, KeyStatus, KeyStore
from .metrics import Metrics
from .replay import ReplayStore, ReplayStoreFull
from .tickets import Ticket


@dataclass(frozen=True)
class AuthResult:
    accepted: bool
    reason: str
    replica: str


class ServiceReplica:
    def __init__(
        self,
        name: str,
        key_store: KeyStore,
        replay_store: ReplayStore,
        clock: Clock,
        metrics: Metrics | None = None,
        cache_ttl: float = 0.5,
        replay_skew: float = 30.0,
    ) -> None:
        self._name = name
        self._key_store = key_store
        self._replay = replay_store
        self._clock = clock
        self._metrics = metrics
        self._cache_ttl = cache_ttl
        self._replay_skew = replay_skew
        self._cache: dict[str, dict[int, KeyRecord]] = {}
        self._cache_version = -1
        self._cache_time = 0.0
        self._lock = threading.Lock()

    @property
    def name(self) -> str:
        return self._name

    @property
    def metrics(self) -> Metrics | None:
        return self._metrics

    @metrics.setter
    def metrics(self, value: Metrics | None) -> None:
        self._metrics = value

    @property
    def key_version(self) -> int:
        with self._lock:
            return self._cache_version

    def sync_keys(self) -> int:
        version, view = self._key_store.snapshot()
        with self._lock:
            self._cache = view
            self._cache_version = version
            self._cache_time = self._clock.now()
        return version

    def authenticate(self, ticket: Ticket, authenticator: str) -> AuthResult:
        start = time.perf_counter()
        try:
            return self._authenticate(ticket, authenticator)
        finally:
            if self._metrics is not None:
                self._metrics.record("auth", time.perf_counter() - start)

    def _authenticate(self, ticket: Ticket, authenticator: str) -> AuthResult:
        record = self._record_for(ticket.purpose, ticket.kvno)
        now = self._clock.now()
        if record is None or record.status is KeyStatus.REVOKED:
            return AuthResult(False, "revoked-or-unknown-kvno", self._name)
        if record.status is KeyStatus.RETIRING and now >= record.verify_until:
            return AuthResult(False, "kvno-retired", self._name)
        if not verify(record.secret, ticket.payload(), ticket.signature):
            return AuthResult(False, "bad-signature", self._name)
        if now >= ticket.expires_at:
            return AuthResult(False, "ticket-expired", self._name)
        token = f"{ticket.ticket_id}:{ticket.client}:{authenticator}"
        try:
            first_use = self._replay.check_and_record(
                token, ticket.expires_at + self._replay_skew
            )
        except ReplayStoreFull:
            return AuthResult(False, "replay-store-full", self._name)
        if not first_use:
            return AuthResult(False, "replay", self._name)
        return AuthResult(True, "ok", self._name)

    def _record_for(self, purpose: str, kvno: int) -> KeyRecord | None:
        with self._lock:
            stale = (self._clock.now() - self._cache_time) > self._cache_ttl
            record = self._cache.get(purpose, {}).get(kvno)
        if record is None or stale:
            self.sync_keys()
            with self._lock:
                record = self._cache.get(purpose, {}).get(kvno)
        return record
