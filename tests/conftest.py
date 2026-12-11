from __future__ import annotations

import pytest

from kerberos_sim import (
    KDC,
    KeyStore,
    ManualClock,
    ReplayStore,
    ServiceReplica,
    TicketStore,
)


@pytest.fixture()
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture()
def key_store(clock: ManualClock) -> KeyStore:
    return KeyStore(clock, grace_period=2.0, max_keys_per_purpose=4)


@pytest.fixture()
def ticket_store(clock: ManualClock) -> TicketStore:
    return TicketStore(clock, max_tickets=1_000)


@pytest.fixture()
def replay_store(clock: ManualClock, tmp_path) -> ReplayStore:
    store = ReplayStore(tmp_path / "replay.db", clock, max_entries=5_000)
    yield store
    store.close()


@pytest.fixture()
def kdc(key_store: KeyStore, ticket_store: TicketStore, clock: ManualClock) -> KDC:
    return KDC(
        key_store,
        ticket_store,
        clock,
        ticket_ttl=60.0,
        renew_window=120.0,
        max_pending_renewals=256,
    )


@pytest.fixture()
def make_replica(key_store: KeyStore, replay_store: ReplayStore, clock: ManualClock):
    counter = {"n": 0}

    def factory() -> ServiceReplica:
        counter["n"] += 1
        replica = ServiceReplica(
            f"replica-{counter['n']}",
            key_store,
            replay_store,
            clock,
            cache_ttl=0.5,
        )
        replica.sync_keys()
        return replica

    return factory
