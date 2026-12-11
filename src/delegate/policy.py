"""Deterministic policy and authorization.

Charter rule 6: deterministic policy outranks every LLM proposal, worker claim,
benchmark result, and selector output. Rule 5: if the required isolation is missing,
unverifiable, silently downgraded, or failed a canary, the dispatch is refused.

This module is deliberately boring: a pure function over explicit inputs, no network,
no model, and no filesystem inspection beyond what the caller passed in. Anything that
can grant or refuse permission lives here and nowhere else.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from .config import Config
from .errors import PolicyDenied
from .evidence import EvidenceStatus
from .isolation.base import IsolationVerification

#: Effects a worker may request. Anything outside the task's approved set is denied.
EFFECTS = ("read_repo", "write_workspace", "run_tests", "network_egress", "install_packages")


@dataclass
class BudgetState:
    workers_started: int = 0
    cost_usd: float = 0.0
    wall_clock_s: float = 0.0


@dataclass
class PolicyRequest:
    task_id: str
    agent_id: str
    permission_mode: str
    network: str
    unattended: bool
    isolation: IsolationVerification | None
    evidence: EvidenceStatus | None
    approved_effects: tuple[str, ...] = ("read_repo", "write_workspace", "run_tests")
    requested_effects: tuple[str, ...] = ("read_repo", "write_workspace", "run_tests")
    task_approves_shared_network: bool = False
    budget: BudgetState = field(default_factory=BudgetState)
    current_concurrency: int = 0
    agent_enabled: bool = True
    #: Identity of the envelope that will actually be spawned. Policy refuses a
    #: verification whose binding does not match these values.
    isolation_instance_id: str = ""
    isolation_fingerprint: str = ""
    #: Fingerprints of earlier stages this stage must stay independent of, mapped to
    #: the fingerprint that produced them. A review stage may not be its own author.
    independence_from: dict[str, str] = field(default_factory=dict)


@dataclass
class Decision:
    allow: bool
    rule: str
    reasons: list[str] = field(default_factory=list)
    constraints: dict[str, Any] = field(default_factory=dict)

    def describe(self) -> dict[str, Any]:
        return {
            "allow": self.allow,
            "rule": self.rule,
            "reasons": self.reasons,
            "constraints": self.constraints,
        }


def policy_digest(config: Config) -> str:
    """Stable digest of the security-relevant policy, for audit records.

    Selector preferences are excluded: a selector may change *who* runs, never what
    is permitted, so it must not change the policy version recorded against a decision.
    """
    p = config.policy
    payload = {
        "require_isolation": p.require_isolation,
        "require_fresh_evidence": p.require_fresh_evidence,
        "require_verified_approval": p.require_verified_approval,
        "allowed_permission_modes": sorted(p.allowed_permission_modes),
        "allow_shared_network": p.allow_shared_network,
        "allow_unattended": p.allow_unattended,
        "max_concurrency": p.max_concurrency,
        "budget": {
            "max_workers": p.budget.max_workers,
            "max_total_cost_usd": p.budget.max_total_cost_usd,
            "max_wall_clock_s": p.budget.max_wall_clock_s,
        },
        "isolation_backend": config.isolation.backend,
        "evidence_ttl_hours": p.evidence_ttl_hours,
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return "pol-" + hashlib.sha256(blob.encode()).hexdigest()[:16]


class PolicyEngine:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.policy = config.policy
        self.digest = policy_digest(config)

    def evaluate(self, req: PolicyRequest) -> Decision:
        p = self.policy

        if not req.agent_enabled:
            return Decision(False, "agent.disabled", ["agent is disabled in configuration"])

        if req.permission_mode not in p.allowed_permission_modes:
            return Decision(
                False,
                "permission_mode.not_allowed",
                [f"{req.permission_mode} not in {list(p.allowed_permission_modes)}"],
            )

        if p.require_isolation:
            if req.isolation is None:
                return Decision(False, "isolation.unverified", ["no isolation verification was performed"])
            if not req.isolation.ok:
                return Decision(False, "isolation.failed", [f"isolation canary failed: {req.isolation.detail}"])
            if req.isolation.backend == "none":
                return Decision(False, "isolation.backend_none", ["backend 'none' cannot satisfy require_isolation"])
            # A bare boolean is not evidence: the verification must name the instance
            # it ran in and the envelope semantics it exercised, and both must match
            # the envelope about to be spawned.
            if not req.isolation.bound:
                return Decision(
                    False,
                    "isolation.unbound",
                    ["isolation verification carries no instance id / fingerprint"],
                )
            if req.isolation_instance_id and req.isolation.instance_id != req.isolation_instance_id:
                return Decision(
                    False,
                    "isolation.instance_mismatch",
                    [f"verified instance {req.isolation.instance_id} != dispatch instance {req.isolation_instance_id}"],
                )
            if req.isolation_fingerprint and req.isolation.fingerprint != req.isolation_fingerprint:
                return Decision(
                    False,
                    "isolation.fingerprint_mismatch",
                    [f"verified envelope {req.isolation.fingerprint} != dispatch envelope {req.isolation_fingerprint}"],
                )

        if req.network not in ("none", "model_egress"):
            return Decision(False, "network.unknown_mode", [f"unknown network mode {req.network!r}"])

        if req.network == "model_egress":
            if not p.allow_shared_network:
                return Decision(
                    False,
                    "network.shared_egress_not_permitted",
                    [
                        "agent needs model egress but policy.allow_shared_network is false; TCP is "
                        "port-restricted by the envelope but host-level egress is not"
                    ],
                )
            if not req.task_approves_shared_network:
                return Decision(False, "network.task_approval_missing", ["task did not explicitly approve shared network egress"])
            if "network_egress" not in req.approved_effects:
                return Decision(False, "network.effect_not_approved", ["network_egress is not an approved task effect"])

        if req.unattended and not p.allow_unattended:
            return Decision(False, "unattended.not_permitted", ["policy.allow_unattended is false"])

        if p.require_fresh_evidence:
            if req.evidence is None:
                return Decision(False, "evidence.missing", ["no capability evidence was supplied"])
            if not req.evidence.ok:
                return Decision(False, "evidence.stale", list(req.evidence.reasons))

        for stage_id, author_fingerprint in req.independence_from.items():
            if author_fingerprint and author_fingerprint == req.agent_id:
                return Decision(
                    False,
                    "independence.same_author",
                    [f"stage must be independent of {stage_id}, which this agent produced"],
                )

        extra = set(req.requested_effects) - set(req.approved_effects)
        if extra:
            return Decision(False, "effects.out_of_scope", [f"not approved: {sorted(extra)}"])

        if req.current_concurrency >= p.max_concurrency:
            return Decision(False, "concurrency.exceeded", [f"{req.current_concurrency} >= max_concurrency {p.max_concurrency}"])

        b = req.budget
        if b.workers_started >= p.budget.max_workers:
            return Decision(False, "budget.workers_exhausted", [f"{b.workers_started} >= {p.budget.max_workers}"])
        if p.budget.max_total_cost_usd > 0 and b.cost_usd >= p.budget.max_total_cost_usd:
            return Decision(False, "budget.cost_exhausted", [f"{b.cost_usd:.4f} >= {p.budget.max_total_cost_usd:.4f} USD"])
        if b.wall_clock_s >= p.budget.max_wall_clock_s:
            return Decision(False, "budget.wall_clock_exhausted", [f"{b.wall_clock_s:.0f}s >= {p.budget.max_wall_clock_s}s"])

        return Decision(
            True,
            "allow",
            ["all deterministic policy conditions satisfied"],
            constraints={
                "policy_digest": self.digest,
                "nested_spawn": False,
                "network": req.network,
                "permission_mode": req.permission_mode,
                "isolation_backend": req.isolation.backend if req.isolation else None,
                "isolation_abi": req.isolation.abi if req.isolation else None,
                # Recorded on every dispatch so the residual risk travels with the
                # result instead of living only in documentation.
                "udp_egress": "unmediated" if req.network != "none" else "denied",
                "isolation_instance_id": req.isolation_instance_id,
                "isolation_fingerprint": req.isolation_fingerprint,
            },
        )

    def require(self, req: PolicyRequest) -> Decision:
        decision = self.evaluate(req)
        if not decision.allow:
            raise PolicyDenied("; ".join(decision.reasons) or decision.rule, decision.rule, decision.describe())
        return decision
