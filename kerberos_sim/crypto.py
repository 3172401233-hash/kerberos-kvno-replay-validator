"""Symmetric signing helpers (HMAC-SHA256) for ticket integrity."""

from __future__ import annotations

import hashlib
import hmac
import secrets


def new_secret() -> bytes:
    return secrets.token_bytes(32)


def sign(secret: bytes, payload: str) -> str:
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def verify(secret: bytes, payload: str, signature: str) -> bool:
    expected = sign(secret, payload)
    return hmac.compare_digest(expected, signature)
