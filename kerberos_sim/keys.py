"""Per-purpose service key generations (kvno) with a strict lifecycle.

Lifecycle: CURRENT -> RETIRING (verify-only, fixed deadline) -> REVOKED.

* Exactly one CURRENT generation exists per purpose at any moment.
* Only the CURRENT generation may sign new tickets or delegations.
* RETIRING generations verify pre-existing tickets until ``verify_until``
* REVOKED generations verify nothing and their key material is dropped.

Revocation is *scheduled* (verify_until is fixed when rotation begins),
so every replica that has seen the rotation makes identical, purely
clock-driven decisions; a revoked kvno can never come back.
"""

from __future__ import annotations

import math
import threading
from dataclasses import dataclass, replace
from enum import Enum

from .clock import Clock
from .crypto import new_secret


class KeyStatus(Enum):
    CURRENT = "current"
    RETIRING = "retiring"
    REVOKED = "revoked"


class RotationNotAllowed(Exception):
    """Raised when the per-purpose key cap is reached by live generations."""


@dataclass(frozen=True)
class KeyRecord:
    purpose: str
    kvno: int
    secret: bytes
    status: KeyStatus
    created_at: float
    verify_until: float = math.inf


class KeyStore:
    """Authoritative, linearizable store of key generations per purpose."""

    def __init__(
        self,
        clock: Clock,
        grace_period: float = 2.0,
        max_keys_per_purpose: int = 8,
    ) -> None:
        if max_keys_per_purpose < 2:
            raise ValueError("max_keys_per_purpose must allow current + retiring")
        self._clock = clock
        self._grace_period = grace_period
        self._max_keys = max_keys_per_purpose
        self._keys: dict[str, dict[int, KeyRecord]] = {}
        self._version = 0
        self._lock = threading.RLock()

    @property
    def version(self) -> int:
        with self._lock:
            return self._version

    @property
    def grace_period(self) -> float:
        return self._grace_period

    def create_purpose(self, purpose: str) -> KeyRecord:
        with self._lock:
            if purpose in self._keys:
                raise ValueError(f"purpose already exists: {purpose}")
            record = KeyRecord(
                purpose=purpose,
                kvno=1,
                secret=new_secret(),
                status=KeyStatus.CURRENT,
                created_at=self._clock.now(),
            )
            self._keys[purpose] = {1: record}
            self._version += 1
            return record

    def begin_rotation(self, purpose: str) -> KeyRecord:
        """Install a new CURRENT generation; the old one starts retiring."""
        with self._lock:
            keys = self._require(purpose)
            self._finalize_locked(purpose)
            self._purge_revoked_locked(purpose)
            if len(keys) >= self._max_keys:
                raise RotationNotAllowed(
                    f"purpose {purpose!r} has {len(keys)} live generations; "
                    "wait for retiring keys to expire"
                )
            now = self._clock.now()
            current = self._current_locked(purpose)
            keys[current.kvno] = replace(
                current,
                status=KeyStatus.RETIRING,
                verify_until=now + self._grace_period,
            )
            new_kvno = max(keys) + 1
            record = KeyRecord(
                purpose=purpose,
                kvno=new_kvno,
                secret=new_secret(),
                status=KeyStatus.CURRENT,
                created_at=now,
            )
            keys[new_kvno] = record
            self._version += 1
            return record

    def finalize_rotation(self, purpose: str) -> list[int]:
        """Revoke retiring generations whose verify window has closed."""
        with self._lock:
            return self._finalize_locked(purpose)

    def current_key(self, purpose: str) -> KeyRecord:
        with self._lock:
            self._finalize_locked(purpose)
            return self._current_locked(purpose)

    def verification_key(self, purpose: str, kvno: int) -> KeyRecord | None:
        """Return the record usable for verification, or None if unusable."""
        with self._lock:
            if purpose not in self._keys:
                return None
            self._finalize_locked(purpose)
            record = self._keys[purpose].get(kvno)
            if record is None or record.status is KeyStatus.REVOKED:
                return None
            return record

    def snapshot(self) -> tuple[int, dict[str, dict[int, KeyRecord]]]:
        """Consistent, immutable view for replica key caches."""
        with self._lock:
            for purpose in list(self._keys):
                self._finalize_locked(purpose)
            view = {p: dict(records) for p, records in self._keys.items()}
            return self._version, view

    def generation_count(self, purpose: str) -> int:
        with self._lock:
            return len(self._keys.get(purpose, {}))

    def _require(self, purpose: str) -> dict[int, KeyRecord]:
        try:
            return self._keys[purpose]
        except KeyError:
            raise KeyError(f"unknown purpose: {purpose}") from None

    def _current_locked(self, purpose: str) -> KeyRecord:
        for record in self._require(purpose).values():
            if record.status is KeyStatus.CURRENT:
                return record
        raise RuntimeError(f"purpose {purpose!r} has no current key")

    def _finalize_locked(self, purpose: str) -> list[int]:
        keys = self._require(purpose)
        now = self._clock.now()
        revoked: list[int] = []
        for kvno, record in list(keys.items()):
            if record.status is KeyStatus.RETIRING and now >= record.verify_until:
                keys[kvno] = replace(
                    record, status=KeyStatus.REVOKED, secret=b""
                )
                revoked.append(kvno)
        if revoked:
            self._version += 1
            self._enforce_bounds_locked(purpose)
        return revoked

    def _enforce_bounds_locked(self, purpose: str) -> None:
        keys = self._require(purpose)
        while len(keys) > self._max_keys:
            revoked = sorted(
                kvno
                for kvno, record in keys.items()
                if record.status is KeyStatus.REVOKED
            )
            if not revoked:
                break
            del keys[revoked[0]]
            self._version += 1

    def _purge_revoked_locked(self, purpose: str) -> None:
        """Drop revoked generations when the purpose is at capacity."""
        keys = self._require(purpose)
        if len(keys) < self._max_keys:
            return
        for kvno in sorted(keys):
            if len(keys) < self._max_keys:
                break
            if keys[kvno].status is KeyStatus.REVOKED:
                del keys[kvno]
                self._version += 1
