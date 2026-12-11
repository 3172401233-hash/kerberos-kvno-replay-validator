"""Replay-cache coherence across replicas, threads and restarts."""

from __future__ import annotations

import threading

from kerberos_sim import ReplayStore, ServiceReplica


def test_same_presentation_single_acceptance_across_replicas(
    key_store, kdc, make_replica
):
    key_store.create_purpose("http/api")
    replicas = [make_replica() for _ in range(3)]
    ticket = kdc.issue("http/api", "alice")

    results = [r.authenticate(ticket, "auth-1") for r in replicas]
    assert sum(r.accepted for r in results) == 1
    replays = [r.authenticate(ticket, "auth-1") for r in replicas]
    assert all(not r.accepted and r.reason == "replay" for r in replays)


def test_concurrent_same_presentation_exactly_one_acceptance(
    key_store, kdc, make_replica
):
    key_store.create_purpose("http/api")
    replicas = [make_replica() for _ in range(4)]
    ticket = kdc.issue("http/api", "alice")
    outcomes: list[bool] = []
    lock = threading.Lock()

    def present(replica):
        result = replica.authenticate(ticket, "auth-1")
        with lock:
            outcomes.append(result.accepted)

    threads = [
        threading.Thread(target=present, args=(replicas[i % len(replicas)],))
        for i in range(32)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 31


def test_replay_state_survives_worker_restart(
    key_store, kdc, clock, replay_store, tmp_path
):
    key_store.create_purpose("http/api")
    ticket = kdc.issue("http/api", "alice")
    replica_a = ServiceReplica("a", key_store, replay_store, clock)
    assert replica_a.authenticate(ticket, "auth-1").accepted
    replay_store.close()

    # Worker restarts: brand-new ReplayStore and replica over the same DB.
    reopened = ReplayStore(tmp_path / "replay.db", clock, max_entries=5_000)
    try:
        replica_b = ServiceReplica("b", key_store, reopened, clock)
        result = replica_b.authenticate(ticket, "auth-1")
        assert not result.accepted
        assert result.reason == "replay"
    finally:
        reopened.close()


def test_revoked_kvno_stays_rejected_after_restart(
    key_store, kdc, clock, replay_store, tmp_path
):
    key_store.create_purpose("http/api")
    ticket = kdc.issue("http/api", "alice")
    key_store.begin_rotation("http/api")
    clock.advance(2.0)
    key_store.finalize_rotation("http/api")
    replay_store.close()

    reopened = ReplayStore(tmp_path / "replay.db", clock, max_entries=5_000)
    try:
        for name in ("a", "b"):
            replica = ServiceReplica(name, key_store, reopened, clock)
            result = replica.authenticate(ticket, f"auth-{name}")
            assert not result.accepted
            assert result.reason == "revoked-or-unknown-kvno"
    finally:
        reopened.close()


def test_replay_window_is_bounded_and_fails_closed(
    key_store, kdc, clock, tmp_path
):
    key_store.create_purpose("http/api")
    store = ReplayStore(tmp_path / "bounded.db", clock, max_entries=8)
    try:
        replica = ServiceReplica("a", key_store, store, clock)
        ticket = kdc.issue("http/api", "alice")
        accepted = 0
        for i in range(8):
            if replica.authenticate(ticket, f"auth-{i}").accepted:
                accepted += 1
        assert accepted == 8
        assert len(store) <= 8
        overflow = replica.authenticate(ticket, "auth-overflow")
        assert not overflow.accepted
        assert overflow.reason == "replay-store-full"
        assert len(store) <= 8
    finally:
        store.close()


def test_replay_entries_expire_with_ticket(key_store, kdc, clock, tmp_path):
    key_store.create_purpose("http/api")
    store = ReplayStore(tmp_path / "ttl.db", clock, max_entries=4)
    try:
        replica = ServiceReplica("a", key_store, store, clock, replay_skew=5.0)
        ticket = kdc.issue("http/api", "alice")
        assert replica.authenticate(ticket, "auth-1").accepted
        clock.advance(60.0 + 5.0 + 1.0)  # ticket ttl + skew
        assert store.check_and_record("fresh-token", clock.now() + 60.0)
        assert len(store) == 1
    finally:
        store.close()
