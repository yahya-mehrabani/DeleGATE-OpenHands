"""Secret redaction.

Charter rule 12: secret material must never appear in logs, events, profiles,
diagnostics, artifacts, fingerprints, or deletion tombstones — not the value, not a
fragment, not a hash, not a path or line number that locates it, and not even a
secret-type label in a tombstone.

This module is the single choke point for that. Everything written to the event log,
the store, or a report passes through :class:`Redactor`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Any, Iterable

PLACEHOLDER = "[REDACTED]"

#: Substrings of at least this many characters are treated as identifying fragments.
MIN_FRAGMENT = 8

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # OpenAI / Anthropic / generic "sk-" style keys
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), PLACEHOLDER),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b"), PLACEHOLDER),
    # GitHub tokens
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b"), PLACEHOLDER),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), PLACEHOLDER),
    # AWS
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), PLACEHOLDER),
    # Google
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), PLACEHOLDER),
    # Slack
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"), PLACEHOLDER),
    # Bearer / Basic credentials in headers or prose
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{12,}"), PLACEHOLDER),
    (re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd|authorization)\b\s*[:=]\s*[\"']?([^\s\"',}]{6,})"), r"\1=" + PLACEHOLDER),
    # PEM private keys
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), PLACEHOLDER),
)


def _variants(value: str) -> set[str]:
    """Encodings a secret realistically shows up as in logs and diffs."""
    out = {value}
    try:
        raw = value.encode()
    except UnicodeEncodeError:  # pragma: no cover - defensive
        return out
    out.add(base64.b64encode(raw).decode())
    out.add(base64.urlsafe_b64encode(raw).decode())
    out.add(raw.hex())
    out.add(binascii.hexlify(raw).decode().upper())
    return {v for v in out if len(v) >= MIN_FRAGMENT}


class Redactor:
    """Replaces registered secrets and their fragments, plus well-known key shapes."""

    def __init__(self) -> None:
        self._fragments: dict[str, None] = {}  # ordered set of known-fragment strings
        self._ordered: list[str] = []
        self._dirty = True

    def register(self, value: str) -> None:
        """Register a secret value. Only the fragments are retained, never the value."""
        if not value or len(value) < MIN_FRAGMENT:
            return
        for variant in _variants(value):
            self._add_fragment(variant)
            for i in range(0, len(variant) - MIN_FRAGMENT + 1):
                self._add_fragment(variant[i : i + MIN_FRAGMENT])

    def _add_fragment(self, frag: str) -> None:
        if frag not in self._fragments:
            self._fragments[frag] = None
            self._ordered.append(frag)
            self._dirty = True

    def register_many(self, values: Iterable[str]) -> None:
        for v in values:
            self.register(v)

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        if self._dirty:
            self._ordered.sort(key=len, reverse=True)  # longest first: no partial leftovers
            self._dirty = False
        for frag in self._ordered:
            if frag in text:
                text = text.replace(frag, PLACEHOLDER)
        for pattern, repl in _PATTERNS:
            text = pattern.sub(repl, text)
        return text

    def redact(self, value: Any) -> Any:
        """Recursively redact a JSON-ish structure."""
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {self.redact_text(str(k)): self.redact(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.redact(v) for v in value]
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        return self.redact_text(str(value))


def contains_secret(text: str, redactor: Redactor) -> bool:
    """True if ``text`` still carries a registered fragment after redaction."""
    return redactor.redact_text(text) != text


def tombstone(secret_id: str, deleted_at: str, scope: str = "secret") -> dict[str, str]:
    """A deletion record that reveals nothing about the secret it replaced.

    Deliberately excludes: value, fragments, length, hash, storage path, line number,
    secret type/label, and any free text supplied at deletion time.
    """
    return {"id": secret_id, "status": "deleted", "deleted_at": deleted_at, "scope": scope}


def digest_public(value: str) -> str:
    """Digest for non-secret identifiers (fingerprints). Never call this on a secret."""
    return hashlib.sha256(value.encode()).hexdigest()[:16]
