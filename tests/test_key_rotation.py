"""Key-generation lifecycle invariants."""

from __future__ import annotations

import pytest

from kerberos_sim import (
    KeyStatus,
    KeyStore,
    RotationController,
    RotationNotAllowed,
)


def test_single_current_generation_at_all_times(key_store, clock):
    key_store.create_purpose("http/api")
    for expected_kvno in range(2, 8):
        clock.advance(1.0)
        key_store.begin_rotation("http/api")
        key_store.finalize_rotation("http/api")
        currents = [
            record
            for record in key_store.snapshot()[1]["http/api"].values()
            if record.status is KeyStatus.CURRENT
        ]
        assert len(currents) == 1
        assert currents[0].kvno == expected_kvno


def test_revoked_kvno_never_verifies_again(
    key_store, kdc, clock, make_replica
):
    key_store.create_purpose("http/api")
    replicas = [make_replica() for _ in range(3)]
    ticket = kdc.issue("http/api", "alice")
    assert ticket.kvno == 1

    key_store.begin_rotation("http/api")
    clock.advance(2.0)  # grace window closes
    key_store.finalize_rotation("http/api")
    for replica in replicas:
        replica.sync_keys()

    results = [
        replica.authenticate(ticket, f"auth-{i}")
        for i, replica in enumerate(replicas)
    ]
    assert {r.accepted for r in results} == {False}
    assert {r.reason for r in results} == {"revoked-or-unknown-kvno"}


def test_retiring_key_verifies_until_deadline_only(
    key_store, kdc, clock, make_replica
):
    key_store.create_purpose("http/api")
    replica = make_replica()
    ticket = kdc.issue("http/api", "alice")

    key_store.begin_rotation("http/api")
    replica.sync_keys()
    clock.advance(1.0)  # still inside grace
    assert replica.authenticate(ticket, "a1").accepted

    clock.advance(1.5)  # past verify_until -> revoked
    replica.sync_keys()
    assert not replica.authenticate(ticket, "a2").accepted


def test_rotation_converges_within_three_seconds(key_store, make_replica):
    key_store.create_purpose("http/api")
    replicas = [make_replica() for _ in range(8)]
    controller = RotationController(key_store, replicas, convergence_timeout=3.0)
    report = controller.rotate("http/api", sync_delay=0.05)
    assert report.converged
    assert report.elapsed_seconds < 3.0
    assert all(r.key_version >= report.target_version for r in replicas)


def test_unaffected_purposes_keep_authenticating(
    key_store, kdc, clock, make_replica
):
    key_store.create_purpose("http/api")
    key_store.create_purpose("ldap/directory")
    replica = make_replica()
    ticket_b = kdc.issue("ldap/directory", "bob")

    for _ in range(3):
        key_store.begin_rotation("http/api")
        replica.sync_keys()
        clock.advance(0.2)
        result = replica.authenticate(ticket_b, f"auth-{clock.now()}")
        assert result.accepted


def test_key_memory_bound_and_rotation_backpressure(clock):
    store = KeyStore(clock, grace_period=10.0, max_keys_per_purpose=3)
    store.create_purpose("http/api")
    store.begin_rotation("http/api")
    store.begin_rotation("http/api")
    assert store.generation_count("http/api") <= 3
    with pytest.raises(RotationNotAllowed):
        store.begin_rotation("http/api")

    clock.advance(10.0)  # retiring keys expire and are revoked/purged
    store.begin_rotation("http/api")
    assert store.generation_count("http/api") <= 3


def test_revoked_key_material_is_dropped(key_store, clock):
    key_store.create_purpose("http/api")
    key_store.begin_rotation("http/api")
    clock.advance(2.0)
    revoked = key_store.finalize_rotation("http/api")
    assert revoked == [1]
    assert key_store.verification_key("http/api", 1) is None
