"""Rotation controller: rolls key generations and waits for convergence.

``rotate`` installs the next generation in the authoritative KeyStore,
pushes the new key view to every replica (concurrently, with optional
simulated propagation delay) and reports whether all replicas
converged within the configured deadline (default 3 seconds).
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from .keys import KeyStore
from .replica import ServiceReplica


@dataclass(frozen=True)
class RotationReport:
    purpose: str
    new_kvno: int
    target_version: int
    converged: bool
    elapsed_seconds: float


class RotationController:
    def __init__(
        self,
        key_store: KeyStore,
        replicas: list[ServiceReplica],
        convergence_timeout: float = 3.0,
    ) -> None:
        self._key_store = key_store
        self._replicas = list(replicas)
        self._convergence_timeout = convergence_timeout

    def rotate(self, purpose: str, sync_delay: float = 0.0) -> RotationReport:
        start = time.monotonic()
        new_key = self._key_store.begin_rotation(purpose)
        target_version = self._key_store.version

        def push(replica: ServiceReplica) -> None:
            if sync_delay > 0:
                time.sleep(sync_delay)
            replica.sync_keys()

        threads = [
            threading.Thread(target=push, args=(replica,), daemon=True)
            for replica in self._replicas
        ]
        for thread in threads:
            thread.start()
        deadline = start + self._convergence_timeout
        for thread in threads:
            remaining = deadline - time.monotonic()
            thread.join(timeout=max(remaining, 0.0))
        converged = all(
            replica.key_version >= target_version for replica in self._replicas
        )
        return RotationReport(
            purpose=purpose,
            new_kvno=new_key.kvno,
            target_version=target_version,
            converged=converged,
            elapsed_seconds=time.monotonic() - start,
        )

    def finalize(self, purpose: str) -> list[int]:
        return self._key_store.finalize_rotation(purpose)
