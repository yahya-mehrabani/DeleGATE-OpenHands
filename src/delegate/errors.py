"""Exception hierarchy.

Every failure that crosses a module boundary is a typed exception so callers can
classify it (see :mod:`delegate.outcomes`) instead of inspecting strings.
"""

from __future__ import annotations


class DelegateError(Exception):
    """Base class for all DeleGATE errors."""


class ConfigError(DelegateError):
    """Configuration is invalid, unknown, or unsafe."""


class PolicyDenied(DelegateError):
    """Deterministic policy refused the action. Never recoverable by retry."""

    def __init__(self, reason: str, rule: str, details: dict | None = None) -> None:
        super().__init__(f"{rule}: {reason}")
        self.reason = reason
        self.rule = rule
        self.details = details or {}


class IsolationUnavailable(DelegateError):
    """The required isolation envelope is missing, unverifiable, or failed a canary."""


class CapabilityMissing(DelegateError):
    """An agent lacks a capability the task requires."""


class EvidenceStale(DelegateError):
    """Capability/security evidence does not match the current configuration fingerprint."""


class WorkspaceError(DelegateError):
    """Workspace provisioning, isolation, or cleanup failed."""


class ArtifactError(DelegateError):
    """An artifact is malformed, tampered with, or outside the permitted tree."""


class StoreError(DelegateError):
    """Persistence failed or the stored state is inconsistent."""


class DuplicateDispatch(DelegateError):
    """An idempotency key or stage claim says this work is already in flight."""

    def __init__(self, what: str, owner: str) -> None:
        super().__init__(f"{what} already claimed by {owner}")
        self.what = what
        self.owner = owner


class AdapterError(DelegateError):
    """An agent adapter could not build or parse an invocation."""
