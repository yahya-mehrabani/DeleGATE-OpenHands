"""Opaque, sortable identifiers with a type prefix.

Ids are random (not sequential) so they do not leak ordering or counts to a worker,
and they are prefixed so logs stay readable without a schema lookup.
"""

from __future__ import annotations

import secrets
import time

_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"  # Crockford base32, no i/l/o/u


def _encode(value: int, length: int) -> str:
    out = []
    for _ in range(length):
        out.append(_ALPHABET[value & 31])
        value >>= 5
    return "".join(reversed(out))


def new_id(prefix: str) -> str:
    """Return e.g. ``wrk_01j9x2k8m4p0qs3v7t`` — time-sortable, unguessable suffix."""
    ms = int(time.time() * 1000)
    return f"{prefix}_{_encode(ms, 9)}{_encode(secrets.randbits(30), 6)}"


def new_token(nbytes: int = 24) -> str:
    """Random hex token used for synthetic secret canaries and nonces."""
    return secrets.token_hex(nbytes)
