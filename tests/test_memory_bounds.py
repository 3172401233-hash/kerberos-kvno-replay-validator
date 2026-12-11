"""Hard memory bounds for tickets, keys, replay window and renewals."""

from __future__ import annotations

import pytest

from kerberos_sim import KDC, KeyStore, TicketStore, TicketStoreFull


def test_ticket_store_is_bounded(clock):
    store = TicketStore(clock, max_tickets=16)
    keys = KeyStore(clock)
    keys.create_purpose("http/api")
    kdc = KDC(keys, store, clock)
    for _ in range(16):
        kdc.issue("http/api", "alice")
    assert len(store) == 16
    with pytest.raises(TicketStoreFull):
        kdc.issue("http/api", "alice")
    assert len(store) <= 16


def test_ticket_store_evicts_expired(clock):
    store = TicketStore(clock, max_tickets=16)
    keys = KeyStore(clock)
    keys.create_purpose("http/api")
    kdc = KDC(keys, store, clock, ticket_ttl=10.0, renew_window=20.0)
    for _ in range(16):
        kdc.issue("http/api", "alice")
    clock.advance(20.0)
    kdc.issue("http/api", "alice")  # triggers eviction of expired tickets
    assert len(store) == 1


def test_key_generations_stay_bounded_under_churn(clock):
    store = KeyStore(clock, grace_period=1.0, max_keys_per_purpose=4)
    store.create_purpose("http/api")
    for _ in range(50):
        clock.advance(1.0)
        store.begin_rotation("http/api")
        store.finalize_rotation("http/api")
        assert store.generation_count("http/api") <= 4
