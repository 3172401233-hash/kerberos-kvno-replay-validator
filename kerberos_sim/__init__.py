"""Kerberos kvno rotation and replay-consistency simulator.

Models a KDC, per-purpose service key generations (kvno), service
replicas, a durable shared replay cache, ticket renewal and delegation.
The package enforces these invariants:

* Each service purpose has exactly one CURRENT key generation that may
  sign new tickets; RETIRING generations only verify existing tickets
  until a fixed deadline; REVOKED kvno values can never be reactivated
  by late tickets, renewals, or stale replica caches.
* Replay decisions are identical across replicas and survive worker
  restarts; one ticket presentation yields exactly one auth result.
* Old key generations cannot grant new delegation rights.
* Keys, tickets, replay-window entries and pending renewals all have
  hard memory bounds.
"""

from .clock import Clock, ManualClock
from .keys import KeyRecord, KeyStatus, KeyStore, RotationNotAllowed
from .tickets import Ticket, TicketStore, TicketStoreFull
from .replay import ReplayStore, ReplayStoreFull
from .kdc import (
    KDC,
    DelegationRejected,
    PendingRenewalsFull,
    RenewalRejected,
    UnknownTicket,
)
from .replica import AuthResult, ServiceReplica
from .rotation import RotationController, RotationReport
from .metrics import Metrics

__all__ = [
    "AuthResult",
    "Clock",
    "DelegationRejected",
    "KDC",
    "KeyRecord",
    "KeyStatus",
    "KeyStore",
    "ManualClock",
    "Metrics",
    "PendingRenewalsFull",
    "RenewalRejected",
    "ReplayStore",
    "ReplayStoreFull",
    "RotationController",
    "RotationNotAllowed",
    "RotationReport",
    "ServiceReplica",
    "Ticket",
    "TicketStore",
    "TicketStoreFull",
    "UnknownTicket",
]
