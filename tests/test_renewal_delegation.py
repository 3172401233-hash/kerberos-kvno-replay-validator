"""Renewal and delegation boundary invariants."""

from __future__ import annotations

import threading

import pytest

from kerberos_sim import (
    DelegationRejected,
    KDC,
    PendingRenewalsFull,
    RenewalRejected,
)


def test_renewal_resigns_under_current_generation(key_store, kdc, clock):
    key_store.create_purpose("http/api")
    ticket = kdc.issue("http/api", "alice")
    key_store.begin_rotation("http/api")
    clock.advance(1.0)  # old kvno retiring, still verifiable

    renewed = kdc.renew(ticket.ticket_id, request_id="r1")
    assert renewed.kvno == 2  # re-signed under the CURRENT generation
    assert renewed.purpose == ticket.purpose
    assert renewed.client == "alice"
    assert renewed.renewable_until == ticket.renewable_until


def test_late_renewal_after_revocation_is_rejected(key_store, kdc, clock):
    key_store.create_purpose("http/api")
    ticket = kdc.issue("http/api", "alice")
    key_store.begin_rotation("http/api")
    clock.advance(2.0)  # grace closes -> kvno 1 revoked
    key_store.finalize_rotation("http/api")

    with pytest.raises(RenewalRejected):
        kdc.renew(ticket.ticket_id, request_id="late-1")
    # The revoked kvno must not come back, not even via the renewal path.
    assert key_store.verification_key("http/api", 1) is None


def test_duplicate_renewal_request_is_idempotent(key_store, kdc, clock):
    key_store.create_purpose("http/api")
    ticket = kdc.issue("http/api", "alice")
    first = kdc.renew(ticket.ticket_id, request_id="r1")
    clock.advance(5.0)
    second = kdc.renew(ticket.ticket_id, request_id="r1")
    assert second.ticket_id == first.ticket_id
    assert second.expires_at == first.expires_at


def test_concurrent_renewals_yield_single_successor(key_store, kdc, clock):
    key_store.create_purpose("http/api")
    ticket = kdc.issue("http/api", "alice")
    successors: set[str] = set()
    lock = threading.Lock()

    def renew(i):
        renewed = kdc.renew(ticket.ticket_id, request_id=f"r-{i}")
        with lock:
            successors.add(renewed.ticket_id)

    threads = [threading.Thread(target=renew, args=(i,)) for i in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(successors) == 1


def test_renewal_cannot_change_purpose_or_escalate_chain(key_store, kdc, clock):
    key_store.create_purpose("http/api")
    key_store.create_purpose("ldap/directory")
    ticket = kdc.issue("http/api", "alice", delegation_chain=("svc-frontend",))
    renewed = kdc.renew(ticket.ticket_id, request_id="r1")
    assert renewed.purpose == "http/api"
    assert renewed.delegation_chain == ("svc-frontend",)


def test_delegation_requires_current_generation(key_store, kdc, clock):
    key_store.create_purpose("http/api")
    old_ticket = kdc.issue("http/api", "alice")
    key_store.begin_rotation("http/api")
    clock.advance(0.5)

    with pytest.raises(DelegationRejected):
        kdc.delegate(old_ticket.ticket_id, request_id="d1", target_client="svc-b")

    fresh = kdc.issue("http/api", "alice")
    delegated = kdc.delegate(
        fresh.ticket_id, request_id="d2", target_client="svc-b"
    )
    assert delegated.delegation_chain == ("svc-b",)
    assert delegated.kvno == fresh.kvno
    assert delegated.expires_at == fresh.expires_at


def test_delegation_request_is_idempotent(key_store, kdc, clock):
    key_store.create_purpose("http/api")
    ticket = kdc.issue("http/api", "alice")
    first = kdc.delegate(ticket.ticket_id, request_id="d1", target_client="svc-b")
    second = kdc.delegate(
        ticket.ticket_id, request_id="d1", target_client="svc-b"
    )
    assert second.ticket_id == first.ticket_id


def test_pending_renewal_state_is_bounded(key_store, ticket_store, clock):
    kdc = KDC(
        key_store,
        ticket_store,
        clock,
        ticket_ttl=60.0,
        renew_window=120.0,
        max_pending_renewals=4,
    )
    key_store.create_purpose("http/api")
    for i in range(4):
        ticket = kdc.issue("http/api", "alice")
        kdc.renew(ticket.ticket_id, request_id=f"r-{i}")
    assert kdc.pending_count() <= 4

    ticket = kdc.issue("http/api", "alice")
    with pytest.raises(PendingRenewalsFull):
        kdc.renew(ticket.ticket_id, request_id="r-overflow")

    clock.advance(120.0)  # pending entries expire with their tickets
    fresh = kdc.issue("http/api", "alice")
    kdc.renew(fresh.ticket_id, request_id="r-after-evict")
    assert kdc.pending_count() <= 4
