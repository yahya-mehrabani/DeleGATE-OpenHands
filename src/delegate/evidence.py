"""Capability evidence and configuration fingerprints.

Charter rules 7 and 8: missing evidence is *Unknown* — not support, not non-support —
and evidence is graded: declared, observed, corroborated, operationally verified.

Every record is bound to the exact configuration dimensions it was produced under.
When a dimension a check depends on changes, that record becomes stale instead of
being silently reused (fresh task-quality evidence never refreshes stale security
evidence). Records are never deleted or overwritten, so provenance survives drift.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

from .ids import new_id
from .redact import Redactor
from .store import Store

#: Dimensions that define "the same configuration" for evidence purposes.
DIMENSIONS: tuple[str, ...] = (
    "agent_id",
    "adapter",
    "executable",
    "executable_digest",
    "agent_version",
    "model",
    "permission_mode",
    "network",
    "isolation_backend",
    "isolation_abi",
    "isolation_profile",
    "allowed_ports",
    "runtime_version",
    "os",
    "kernel",
    "extensions",
    "auth_class",
)

#: Evidence grades. Only the first two may gate unattended dispatch.
LEVELS = ("verified", "observed", "declared", "inferred", "unknown", "contradicted")
GATING_LEVELS = ("verified", "observed")

#: Which dimensions each check's conclusion depends on.
CHECK_DEPENDENCIES: dict[str, tuple[str, ...]] = {
    "isolation.canary": (
        "isolation_backend",
        "isolation_abi",
        "isolation_profile",
        "allowed_ports",
        "network",
        "kernel",
    ),
    "agent.headless": (
        "adapter",
        "executable",
        "executable_digest",
        "agent_version",
        "model",
        "permission_mode",
    ),
    "agent.structured_output": ("adapter", "executable", "agent_version"),
    "agent.permission_enforcement": ("adapter", "agent_version", "permission_mode", "model"),
    "agent.model_identity": ("adapter", "model", "agent_version"),
    "agent.network_policy": ("network", "allowed_ports", "isolation_abi"),
    "agent.plugin_containment": ("adapter", "agent_version", "extensions"),
    "agent.cancellation": ("adapter", "agent_version"),
}

DEFAULT_TTL_HOURS = 168.0


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def compute_fingerprint(dims: dict[str, Any]) -> str:
    """Stable 16-hex fingerprint over the canonicalised dimension subset."""
    payload = {k: dims.get(k, "") for k in DIMENSIONS}
    return hashlib.sha256(canonical_json(payload).encode()).hexdigest()[:16]


def fingerprint_subset(dims: dict[str, Any], keys: Iterable[str]) -> str:
    payload = {k: dims.get(k, "") for k in keys}
    return hashlib.sha256(canonical_json(payload).encode()).hexdigest()[:16]


@dataclass
class EvidenceRecord:
    id: str
    agent_id: str
    fingerprint: str
    kind: str
    check: str
    level: str
    payload: dict[str, Any]
    dimensions: dict[str, Any]
    depends_on: tuple[str, ...]
    created_at: float
    ttl_hours: float
    invalidated_at: float | None = None
    invalidated_reason: str = ""

    def age_hours(self, now: float | None = None) -> float:
        return ((now or time.time()) - self.created_at) / 3600.0

    def is_expired(self, now: float | None = None) -> bool:
        return self.age_hours(now) > self.ttl_hours

    def drift(self, current: dict[str, Any]) -> list[str]:
        """Dimensions this record depends on whose current value differs."""
        return [
            k
            for k in self.depends_on
            if str(current.get(k, "")) != str(self.dimensions.get(k, ""))
        ]


@dataclass
class EvidenceStatus:
    ok: bool
    missing: list[str] = field(default_factory=list)
    stale: list[str] = field(default_factory=list)
    contradicted: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def describe(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "missing": self.missing,
            "stale": self.stale,
            "contradicted": self.contradicted,
            "reasons": self.reasons,
        }


class EvidenceRegistry:
    def __init__(self, store: Store, redactor: Redactor | None = None) -> None:
        self.store = store
        # Diagnostic payloads carry agent output, so they are redacted like every other
        # sink. The store's redactor is the orchestrator's when the orchestrator built it.
        self.redactor = redactor or getattr(store, "redactor", None) or Redactor()

    # -- writing ---------------------------------------------------------
    def record(
        self,
        *,
        agent_id: str,
        dimensions: dict[str, Any],
        check: str,
        level: str,
        payload: dict[str, Any],
        procedure: str,
        scope: str = "operational",
        ttl_hours: float = DEFAULT_TTL_HOURS,
        limitations: str = "",
    ) -> EvidenceRecord:
        if level not in LEVELS:
            raise ValueError(f"unknown evidence level {level!r}")
        depends_on = CHECK_DEPENDENCIES.get(check, tuple(dimensions))
        rec = EvidenceRecord(
            id=new_id("evd"),
            agent_id=agent_id,
            fingerprint=fingerprint_subset(dimensions, depends_on),
            kind=scope,
            check=check,
            level=level,
            payload=self.redactor.redact(
                {**payload, "procedure": procedure, "limitations": limitations}
            ),
            dimensions={k: str(dimensions.get(k, "")) for k in depends_on},
            depends_on=depends_on,
            created_at=time.time(),
            ttl_hours=ttl_hours,
        )
        self.store._exec(
            """INSERT INTO evidence(id, agent_id, fingerprint, kind, check_name, level, payload,
                                    dimensions, depends_on, created_at, ttl_hours)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                rec.id,
                rec.agent_id,
                rec.fingerprint,
                rec.kind,
                rec.check,
                rec.level,
                json.dumps(rec.payload, default=str),
                canonical_json(rec.dimensions),
                canonical_json(list(rec.depends_on)),
                rec.created_at,
                rec.ttl_hours,
            ),
        )
        return rec

    def invalidate(self, record_id: str, reason: str) -> None:
        self.store._exec(
            "UPDATE evidence SET invalidated_at=?, invalidated_reason=? WHERE id=?",
            (time.time(), reason, record_id),
        )

    def invalidate_check(self, agent_id: str, check: str, reason: str) -> int:
        cur = self.store._exec(
            "UPDATE evidence SET invalidated_at=?, invalidated_reason=?"
            " WHERE agent_id=? AND check_name=? AND invalidated_at IS NULL",
            (time.time(), reason, agent_id, check),
        )
        return cur.rowcount

    def sweep_drift(self, agent_id: str, current: dict[str, Any], reason: str = "configuration drift") -> list[str]:
        """Mark records whose dependency dimensions no longer match ``current``."""
        stale: list[str] = []
        for rec in self.records(agent_id):
            if rec.invalidated_at is not None:
                continue
            if rec.drift(current):
                self.invalidate(rec.id, f"{reason}: {', '.join(rec.drift(current))}")
                stale.append(rec.id)
        return stale

    # -- reading ---------------------------------------------------------
    def _row_to_record(self, row) -> EvidenceRecord:
        return EvidenceRecord(
            id=row["id"],
            agent_id=row["agent_id"],
            fingerprint=row["fingerprint"],
            kind=row["kind"],
            check=row["check_name"],
            level=row["level"],
            payload=json.loads(row["payload"]),
            dimensions=json.loads(row["dimensions"]),
            depends_on=tuple(json.loads(row["depends_on"])),
            created_at=row["created_at"],
            ttl_hours=row["ttl_hours"],
            invalidated_at=row["invalidated_at"],
            invalidated_reason=row["invalidated_reason"] or "",
        )

    def records(self, agent_id: str | None = None, check: str | None = None) -> list[EvidenceRecord]:
        sql = "SELECT * FROM evidence WHERE 1=1"
        params: list[Any] = []
        if agent_id:
            sql += " AND agent_id=?"
            params.append(agent_id)
        if check:
            sql += " AND check_name=?"
            params.append(check)
        sql += " ORDER BY created_at DESC"
        return [self._row_to_record(r) for r in self.store._all(sql, params)]

    def latest(self, agent_id: str, check: str) -> EvidenceRecord | None:
        rows = self.store._all(
            "SELECT * FROM evidence WHERE agent_id=? AND check_name=? ORDER BY created_at DESC LIMIT 1",
            (agent_id, check),
        )
        return self._row_to_record(rows[0]) if rows else None

    # -- evaluation ------------------------------------------------------
    def evaluate(
        self,
        agent_id: str,
        current: dict[str, Any],
        required: Iterable[str],
        *,
        now: float | None = None,
    ) -> EvidenceStatus:
        status = EvidenceStatus(ok=True)
        for check in required:
            rec = self.latest(agent_id, check)
            if rec is None:
                status.ok = False
                status.missing.append(check)
                status.reasons.append(f"{check}: not tested")
                continue
            if rec.level == "contradicted":
                status.ok = False
                status.contradicted.append(check)
                status.reasons.append(f"{check}: contradicted by a later observation")
                continue
            if rec.level not in GATING_LEVELS:
                status.ok = False
                status.missing.append(check)
                status.reasons.append(f"{check}: only {rec.level}, not operationally verified")
                continue
            if rec.invalidated_at is not None:
                status.ok = False
                status.stale.append(check)
                status.reasons.append(f"{check}: invalidated ({rec.invalidated_reason})")
                continue
            drift = rec.drift(current)
            if drift:
                status.ok = False
                status.stale.append(check)
                status.reasons.append(f"{check}: configuration drifted ({', '.join(drift)})")
                continue
            if rec.is_expired(now):
                status.ok = False
                status.stale.append(check)
                status.reasons.append(f"{check}: expired ({rec.age_hours(now):.1f}h > {rec.ttl_hours}h)")
                continue
            if not rec.payload.get("ok", True):
                status.ok = False
                status.stale.append(check)
                status.reasons.append(f"{check}: recorded failure")
        return status

    def summary(self, agent_id: str, current: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for check in CHECK_DEPENDENCIES:
            rec = self.latest(agent_id, check)
            if rec is None:
                out[check] = {"level": "unknown", "status": "not tested"}
                continue
            if rec.invalidated_at is not None:
                state = "invalidated"
            elif rec.drift(current):
                state = "stale"
            elif rec.is_expired():
                state = "expired"
            else:
                state = "current"
            out[check] = {
                "level": rec.level,
                "status": state,
                "age_hours": round(rec.age_hours(), 1),
                "record_id": rec.id,
                "ok": rec.payload.get("ok"),
                "limitations": rec.payload.get("limitations", ""),
            }
        return out
