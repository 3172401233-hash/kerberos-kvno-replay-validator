"""Ticket records and the bounded, thread-safe ticket store."""

from __future__ import annotations

import threading
from dataclasses import dataclass

from .clock import Clock


class TicketStoreFull(Exception):
    """Raised when the ticket store hits its hard capacity bound."""


@dataclass(frozen=True)
class Ticket:
    ticket_id: str
    purpose: str
    kvno: int
    client: str
    delegation_chain: tuple[str, ...]
    issued_at: float
    expires_at: float
    renewable_until: float
    signature: str

    def payload(self) -> str:
        return "|".join(
            [
                self.ticket_id,
                self.purpose,
                str(self.kvno),
                self.client,
                ">".join(self.delegation_chain),
                f"{self.issued_at:.6f}",
                f"{self.expires_at:.6f}",
                f"{self.renewable_until:.6f}",
            ]
        )


class TicketStore:
    """Bounded store of issued tickets plus renewal-successor links."""

    def __init__(self, clock: Clock, max_tickets: int = 10_000) -> None:
        self._clock = clock
        self._max_tickets = max_tickets
        self._tickets: dict[str, Ticket] = {}
        self._renewed_by: dict[str, str] = {}
        self._lock = threading.RLock()

    def add(self, ticket: Ticket) -> None:
        with self._lock:
            self._evict_locked()
            if (
                ticket.ticket_id not in self._tickets
                and len(self._tickets) >= self._max_tickets
            ):
                raise TicketStoreFull(
                    f"ticket store at capacity ({self._max_tickets})"
                )
            self._tickets[ticket.ticket_id] = ticket

    def get(self, ticket_id: str) -> Ticket | None:
        with self._lock:
            return self._tickets.get(ticket_id)

    def mark_renewed(self, ticket_id: str, successor_id: str) -> bool:
        """Atomically link a ticket to its renewal successor.

        Returns False when the ticket was already renewed, guaranteeing
        at most one successful renewal per ticket.
        """
        with self._lock:
            if ticket_id in self._renewed_by:
                return False
            self._renewed_by[ticket_id] = successor_id
            return True

    def renewal_successor(self, ticket_id: str) -> str | None:
        with self._lock:
            return self._renewed_by.get(ticket_id)

    def __len__(self) -> int:
        with self._lock:
            return len(self._tickets)

    def _evict_locked(self) -> None:
        now = self._clock.now()
        expired = [
            ticket_id
            for ticket_id, ticket in self._tickets.items()
            if ticket.renewable_until <= now
        ]
        for ticket_id in expired:
            del self._tickets[ticket_id]
        stale_links = [
            ticket_id
            for ticket_id in self._renewed_by
            if ticket_id not in self._tickets
        ]
        for ticket_id in stale_links:
            del self._renewed_by[ticket_id]
