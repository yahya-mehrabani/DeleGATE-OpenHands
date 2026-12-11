"""Strict JSON for untrusted input, and canonical serialization for digests.

``json.loads`` is permissive in ways that matter for a security boundary: it accepts
duplicate member names (last one wins, so a spec can say ``"network": "none"`` and then
silently say something else), it accepts ``NaN``/``Infinity``, it accepts trailing
garbage when using ``raw_decode``, and it will happily build deeply nested structures.
Any of those can turn a task file or a worker's structured output into a different
document than the one a human reviewed.

This module is a deliberately small, dependency-free parser wrapper. It is not a
general JSON-Schema validator; it enforces structural honesty and resource bounds, and
leaves semantic validation to the domain models.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import Any


class StrictJSONError(ValueError):
    """Raised for any input that is not an unambiguous, bounded JSON document."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Limits:
    max_bytes: int = 8 * 1024 * 1024
    max_depth: int = 32
    max_members: int = 20_000
    max_string: int = 2 * 1024 * 1024


DEFAULT_LIMITS = Limits()


def _depth(text: str, limit: int) -> None:
    """Reject documents whose bracket nesting exceeds ``limit`` before parsing them."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > limit:
                raise StrictJSONError("MAX_DEPTH_EXCEEDED", f"nesting deeper than {limit}")
        elif ch in "}]":
            depth -= 1
    if in_string:
        raise StrictJSONError("INVALID_JSON", "unterminated string")


def loads_strict(payload: bytes | str, *, limits: Limits = DEFAULT_LIMITS) -> Any:
    """Decode exactly one JSON document, or raise ``StrictJSONError``."""
    if isinstance(payload, str):
        raw = payload.encode("utf-8")
    elif isinstance(payload, bytes):
        raw = payload
    else:
        raise TypeError("payload must be bytes or str")

    if len(raw) > limits.max_bytes:
        raise StrictJSONError("MAX_BYTES_EXCEEDED", f"payload larger than {limits.max_bytes} bytes")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise StrictJSONError("INVALID_UTF8", "payload is not valid UTF-8") from None

    _depth(text, limits.max_depth)

    def no_constants(token: str) -> None:
        raise StrictJSONError("NON_FINITE_NUMBER", f"{token} is not a JSON number")

    def parse_int(token: str) -> int:
        if len(token) > 40:
            raise StrictJSONError("NUMBER_TOO_LONG", "integer literal exceeds 40 characters")
        return int(token)

    def parse_float(token: str) -> float:
        if len(token) > 400:
            raise StrictJSONError("NUMBER_TOO_LONG", "number literal exceeds 400 characters")
        value = float(token)
        if not math.isfinite(value):
            raise StrictJSONError("NON_FINITE_NUMBER", "number is outside the finite range")
        return value

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len(pairs) > limits.max_members:
            raise StrictJSONError("MAX_MEMBERS_EXCEEDED", f"object has more than {limits.max_members} members")
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise StrictJSONError("DUPLICATE_KEY", f"duplicate member name {key!r}")
            obj[key] = value
        return obj

    try:
        value = json.loads(
            text,
            object_pairs_hook=unique_object,
            parse_constant=no_constants,
            parse_int=parse_int,
            parse_float=parse_float,
        )
    except StrictJSONError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise StrictJSONError("INVALID_JSON", str(exc)) from None

    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, str):
            if len(current) > limits.max_string:
                raise StrictJSONError("MAX_STRING_EXCEEDED", f"string longer than {limits.max_string} chars")
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in current):
                raise StrictJSONError("INVALID_UNICODE", "string contains an unpaired surrogate")
        elif isinstance(current, dict):
            pending.extend(current.keys())
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)
    return value


def loads_strict_file(path: "Any", *, limits: Limits = DEFAULT_LIMITS) -> Any:
    """Read and strictly decode a JSON file, refusing non-regular files."""
    from pathlib import Path

    p = Path(path)
    if not p.is_file() or p.is_symlink():
        raise StrictJSONError("NOT_A_REGULAR_FILE", f"{p} is not a regular file")
    return loads_strict(p.read_bytes(), limits=limits)


def canonical_dumps(value: Any) -> str:
    """Deterministic serialization for digests.

    Sorted keys, no insignificant whitespace, ASCII-escaped so the bytes do not depend
    on locale. Rejects non-finite floats rather than emitting ``NaN``.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def canonical_digest(value: Any) -> str:
    return hashlib.sha256(canonical_dumps(value).encode("utf-8")).hexdigest()
