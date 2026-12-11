"""Performance guards: rotation must not degrade auth service.

* Key rotation converges within 3 seconds (see test_key_rotation).
* Throughput during continuous rotation stays >= 85% of baseline.
* P99 auth latency during rotation grows by <= 10% over baseline.

Baseline and rotation phases are interleaved within a single run so
machine-level noise affects both measurements equally.
"""

from __future__ import annotations

import threading
import time

import pytest

from kerberos_sim import (
    Clock,
    KDC,
    KeyStore,
    Metrics,
    ReplayStore,
    RotationNotAllowed,
    ServiceReplica,
    TicketStore,
)

WORKERS = 4
PHASE_SECONDS = 1.0
ROUNDS = 4


@pytest.mark.slow
def test_auth_performance_holds_during_rotation(tmp_path):
    clock = Clock()
    key_store = KeyStore(clock, grace_period=2.0, max_keys_per_purpose=8)
    key_store.create_purpose("http/api")
    ticket_store = TicketStore(clock, max_tickets=100_000)
    replay_store = ReplayStore(tmp_path / "perf.db", clock, max_entries=500_000)
    kdc = KDC(key_store, ticket_store, clock)
    replicas = [
        ServiceReplica(f"r{i}", key_store, replay_store, clock)
        for i in range(3)
    ]
    for replica in replicas:
        replica.sync_keys()

    stop = threading.Event()
    rotating = threading.Event()
    pool = {"tickets": [kdc.issue("http/api", "alice") for _ in range(256)]}

    def worker(worker_id: int) -> None:
        counter = 0
        replica = replicas[worker_id % len(replicas)]
        while not stop.is_set():
            tickets = pool["tickets"]
            ticket = tickets[counter % len(tickets)]
            replica.authenticate(ticket, f"w{worker_id}-{counter}")
            counter += 1

    def rotator() -> None:
        while not stop.is_set():
            if rotating.is_set():
                try:
                    key_store.begin_rotation("http/api")
                    key_store.finalize_rotation("http/api")
                except RotationNotAllowed:
                    pass
            time.sleep(0.05)

    threads = [
        threading.Thread(target=worker, args=(i,), daemon=True)
        for i in range(WORKERS)
    ]
    threads.append(threading.Thread(target=rotator, daemon=True))
    for thread in threads:
        thread.start()

    metrics = {"base": Metrics(), "rot": Metrics()}
    try:
        for _ in range(ROUNDS):
            for phase in ("base", "rot"):
                pool["tickets"] = [
                    kdc.issue("http/api", "alice") for _ in range(256)
                ]
                for replica in replicas:
                    replica.metrics = metrics[phase]
                if phase == "rot":
                    rotating.set()
                else:
                    rotating.clear()
                time.sleep(PHASE_SECONDS)
    finally:
        stop.set()
        for thread in threads:
            thread.join()
        replay_store.close()

    base_ops = metrics["base"].count("auth")
    rot_ops = metrics["rot"].count("auth")
    base_p99 = metrics["base"].percentile("auth", 99)
    rot_p99 = metrics["rot"].percentile("auth", 99)

    assert base_ops > 0 and rot_ops > 0
    throughput_ratio = rot_ops / base_ops
    assert throughput_ratio >= 0.85, (
        f"throughput dropped to {throughput_ratio:.2%} of baseline "
        f"({rot_ops} vs {base_ops} ops)"
    )
    assert rot_p99 <= base_p99 * 1.10, (
        f"p99 grew from {base_p99 * 1e3:.3f}ms to {rot_p99 * 1e3:.3f}ms"
    )
