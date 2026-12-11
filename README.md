# kerberos-kvno-replay-validator

Simulates a Kerberos-style KDC plus service replicas and validates that
keytab rotation (kvno rollover) never produces inconsistent
authentication, replay, renewal, or delegation outcomes.

## Design

- `kerberos_sim/keys.py` — authoritative `KeyStore`. Each service
  purpose has exactly one `CURRENT` key generation (only generation
  allowed to sign). Rotation moves the old generation to `RETIRING`
  (verify-only) with a fixed `verify_until` deadline, then to `REVOKED`
  (verifies nothing, key material dropped). Because revocation is
  *scheduled* at rotation time, every replica makes identical,
  clock-driven decisions; a revoked kvno can never be reactivated by
  late tickets, renewals, or stale caches. Live generations per purpose
  are hard-capped (`RotationNotAllowed` backpressure).
- `kerberos_sim/replay.py` — durable replay cache shared by all
  replicas, backed by SQLite (WAL) with an in-memory index. Atomic
  `check_and_record` gives exactly one acceptance per ticket
  presentation across replicas, threads, and worker restarts. Bounded
  by `max_entries`, entries expire with the ticket, and the store
  fails closed when full.
- `kerberos_sim/kdc.py` — issuance always uses the current generation.
  Renewal rejects revoked kvno, re-signs under the current generation,
  preserves purpose and delegation chain, is idempotent per
  `request_id`, and yields at most one successor per ticket. Delegation
  requires the presenting ticket to be on the current generation, so
  retired keys cannot grant new delegation rights. Pending
  renewal/delegation dedup state is hard-bounded.
- `kerberos_sim/replica.py` — replicas authenticate from a coherent
  key-view cache; unknown kvno or staleness forces a synchronous
  refresh, so one ticket can never produce two different results.
- `kerberos_sim/rotation.py` — `RotationController` pushes new key
  views to all replicas and verifies convergence within 3 seconds.

## Guarantees verified by tests

- One valid key generation per purpose for signing; revoked kvno never
  verifies again (`tests/test_key_rotation.py`).
- Replay decisions are consistent across replicas, concurrent
  presenters, and worker restarts (`tests/test_replay_consistency.py`).
- Late renewals cannot resurrect revoked kvno; renewals/delegations are
  idempotent and cannot escalate (`tests/test_renewal_delegation.py`).
- Keys, tickets, replay window, and pending renewals all have real
  memory bounds (`tests/test_memory_bounds.py`).
- Rotation converges < 3 s, throughput stays >= 85% of baseline, and
  P99 latency grows <= 10% during continuous rotation
  (`tests/test_performance.py`).

## Running

```sh
python3 -m venv .venv && .venv/bin/pip install pytest
.venv/bin/python -m pytest
```
