"""KDC: issues, renews and delegates tickets.

Rules enforced here:

* Issuance always uses the CURRENT key generation of the purpose.
* Renewal never resurrects a revoked kvno: if the ticket's generation
  is no longer verifiable, renewal is rejected. A successful renewal
  is re-signed under the CURRENT generation, keeps the original
  purpose and delegation chain, and never extends ``renewable_until``.
* Renewal/delegation requests are idempotent per ``request_id`` and
  each ticket yields at most one renewal successor, so late or
  duplicated requests cannot mint extra lifetime or re-sign an old
  purpose under a new key.
* Delegation requires the presenting ticket to be on the CURRENT
  generation: retired keys cannot grant new delegation rights.
* Pending renewal/delegation dedup state is hard-bounded.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import replace

from .clock import Clock
from .crypto import sign
from .keys import KeyStore
from .tickets import Ticket, TicketStore


class RenewalRejected(Exception):
    pass


class DelegationRejected(Exception):
    pass


class UnknownTicket(Exception):
    pass


class PendingRenewalsFull(Exception):
    pass


class KDC:
    def __init__(
        self,
        key_store: KeyStore,
        ticket_store: TicketStore,
        clock: Clock,
        ticket_ttl: float = 300.0,
        renew_window: float = 600.0,
        max_pending_renewals: int = 1_024,
    ) -> None:
        self._keys = key_store
        self._tickets = ticket_store
        self._clock = clock
        self._ticket_ttl = ticket_ttl
        self._renew_window = renew_window
        self._max_pending = max_pending_renewals
        self._pending: dict[str, tuple[str, float]] = {}
        self._lock = threading.RLock()

    def issue(
        self,
        purpose: str,
        client: str,
        delegation_chain: tuple[str, ...] = (),
    ) -> Ticket:
        current = self._keys.current_key(purpose)
        now = self._clock.now()
        ticket = Ticket(
            ticket_id=uuid.uuid4().hex,
            purpose=purpose,
            kvno=current.kvno,
            client=client,
            delegation_chain=tuple(delegation_chain),
            issued_at=now,
            expires_at=now + self._ticket_ttl,
            renewable_until=now + self._renew_window,
            signature="",
        )
        ticket = replace(
            ticket, signature=sign(current.secret, ticket.payload())
        )
        self._tickets.add(ticket)
        return ticket

    def renew(self, ticket_id: str, request_id: str) -> Ticket:
        with self._lock:
            self._evict_pending_locked()
            pending_hit = self._pending.get(f"renew:{request_id}")
            if pending_hit is not None:
                successor = self._tickets.get(pending_hit[0])
                if successor is not None:
                    return successor
            self._require_pending_capacity_locked(f"renew:{request_id}")
            ticket = self._tickets.get(ticket_id)
            if ticket is None:
                raise UnknownTicket(ticket_id)
            if self._keys.verification_key(ticket.purpose, ticket.kvno) is None:
                raise RenewalRejected(
                    f"kvno {ticket.kvno} for {ticket.purpose!r} is revoked; "
                    "late renewals cannot reactivate it"
                )
            now = self._clock.now()
            if now >= ticket.renewable_until:
                raise RenewalRejected("renewal window closed")
            if now >= ticket.expires_at:
                raise RenewalRejected("ticket already expired")
            current = self._keys.current_key(ticket.purpose)
            successor = Ticket(
                ticket_id=uuid.uuid4().hex,
                purpose=ticket.purpose,
                kvno=current.kvno,
                client=ticket.client,
                delegation_chain=ticket.delegation_chain,
                issued_at=now,
                expires_at=min(now + self._ticket_ttl, ticket.renewable_until),
                renewable_until=ticket.renewable_until,
                signature="",
            )
            successor = replace(
                successor, signature=sign(current.secret, successor.payload())
            )
            if not self._tickets.mark_renewed(ticket_id, successor.ticket_id):
                existing = self._tickets.renewal_successor(ticket_id)
                renewed = self._tickets.get(existing) if existing else None
                if renewed is not None:
                    return renewed
                raise RenewalRejected("ticket was already renewed")
            self._tickets.add(successor)
            self._remember_pending_locked(
                f"renew:{request_id}", successor.ticket_id, ticket.renewable_until
            )
            return successor

    def delegate(
        self, ticket_id: str, request_id: str, target_client: str
    ) -> Ticket:
        with self._lock:
            self._evict_pending_locked()
            pending_hit = self._pending.get(f"delegate:{request_id}")
            if pending_hit is not None:
                delegated = self._tickets.get(pending_hit[0])
                if delegated is not None:
                    return delegated
            self._require_pending_capacity_locked(f"delegate:{request_id}")
            ticket = self._tickets.get(ticket_id)
            if ticket is None:
                raise UnknownTicket(ticket_id)
            current = self._keys.current_key(ticket.purpose)
            if ticket.kvno != current.kvno:
                raise DelegationRejected(
                    f"kvno {ticket.kvno} is not the current generation "
                    f"({current.kvno}); retired keys cannot grant new "
                    "delegation rights"
                )
            now = self._clock.now()
            if now >= ticket.expires_at:
                raise DelegationRejected("ticket already expired")
            delegated = Ticket(
                ticket_id=uuid.uuid4().hex,
                purpose=ticket.purpose,
                kvno=current.kvno,
                client=ticket.client,
                delegation_chain=ticket.delegation_chain + (target_client,),
                issued_at=now,
                expires_at=ticket.expires_at,
                renewable_until=ticket.renewable_until,
                signature="",
            )
            delegated = replace(
                delegated, signature=sign(current.secret, delegated.payload())
            )
            self._tickets.add(delegated)
            self._remember_pending_locked(
                f"delegate:{request_id}", delegated.ticket_id, ticket.expires_at
            )
            return delegated

    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    def _remember_pending_locked(
        self, key: str, ticket_id: str, expires_at: float
    ) -> None:
        self._pending[key] = (ticket_id, expires_at)

    def _require_pending_capacity_locked(self, key: str) -> None:
        if key not in self._pending and len(self._pending) >= self._max_pending:
            raise PendingRenewalsFull(
                f"pending renewal/delegation map at capacity "
                f"({self._max_pending})"
            )

    def _evict_pending_locked(self) -> None:
        now = self._clock.now()
        stale = [key for key, (_, exp) in self._pending.items() if exp <= now]
        for key in stale:
            del self._pending[key]
