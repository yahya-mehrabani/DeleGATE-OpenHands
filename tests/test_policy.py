from __future__ import annotations

from pathlib import Path

import pytest

from delegate.config import AgentConfig, Config, IsolationConfig, PolicyConfig
from delegate.errors import PolicyDenied
from delegate.evidence import EvidenceStatus
from delegate.isolation.base import IsolationVerification
from delegate.policy import BudgetState, PolicyEngine, PolicyRequest

OK_ISO = IsolationVerification(True, "landlock", 4, {}, "ok", "iso-test", "iso-fp")


def engine(**policy) -> PolicyEngine:
    defaults = dict(require_isolation=True, allow_shared_network=False, allow_unattended=False)
    defaults.update(policy)
    cfg = Config(
        version=1,
        home="/tmp/policy-test",
        policy=PolicyConfig(**defaults),
        isolation=IsolationConfig(backend="landlock", network_allowed_ports=[443]),
        agents=[AgentConfig(id="a", adapter="mock", executable="mock", model="mock/ok")],
    )
    return PolicyEngine(cfg)


def req(**kw) -> PolicyRequest:
    base = dict(
        task_id="t",
        agent_id="a",
        permission_mode="read_only",
        network="none",
        unattended=False,
        isolation=OK_ISO,
        evidence=EvidenceStatus(True),
    )
    base.update(kw)
    return PolicyRequest(**base)


def test_allow_when_everything_is_satisfied():
    decision = engine().evaluate(req())
    assert decision.allow and decision.rule == "allow"
    assert decision.constraints["nested_spawn"] is False


def test_missing_isolation_is_refused():
    assert engine().evaluate(req(isolation=None)).rule == "isolation.unverified"


def test_failed_canary_is_refused():
    failed = IsolationVerification(False, "landlock", 4, {}, "outside write succeeded", "iso-test", "iso-fp")
    decision = engine().evaluate(req(isolation=failed))
    assert not decision.allow and decision.rule == "isolation.failed"
    assert "outside write succeeded" in decision.reasons[0]


def test_backend_none_cannot_satisfy_require_isolation():
    decision = engine().evaluate(req(isolation=IsolationVerification(True, "none", 0, {}, "noop", "i", "f")))
    assert decision.rule == "isolation.backend_none"


def test_stale_evidence_is_refused():
    stale = EvidenceStatus(False, missing=["agent.headless"], reasons=["agent.headless: not tested"])
    decision = engine().evaluate(req(evidence=stale))
    assert decision.rule == "evidence.stale"
    assert "not tested" in decision.reasons[0]


def test_shared_network_needs_policy_and_task_approval():
    e = engine()
    assert e.evaluate(req(network="model_egress")).rule == "network.shared_egress_not_permitted"
    e = engine(allow_shared_network=True)
    assert e.evaluate(req(network="model_egress")).rule == "network.task_approval_missing"
    ok = e.evaluate(
        req(
            network="model_egress",
            task_approves_shared_network=True,
            approved_effects=("read_repo", "write_workspace", "run_tests", "network_egress"),
            requested_effects=("read_repo", "write_workspace", "run_tests", "network_egress"),
        )
    )
    assert ok.allow


def test_unattended_requires_policy_permission():
    assert engine().evaluate(req(unattended=True)).rule == "unattended.not_permitted"
    assert engine(allow_unattended=True).evaluate(req(unattended=True)).allow


def test_effects_outside_scope_are_refused():
    decision = engine().evaluate(req(requested_effects=("read_repo", "install_packages")))
    assert decision.rule == "effects.out_of_scope"


def test_budget_and_concurrency_limits():
    assert engine().evaluate(req(budget=BudgetState(workers_started=99))).rule == "budget.workers_exhausted"
    assert engine().evaluate(req(current_concurrency=9)).rule == "concurrency.exceeded"
    assert engine().evaluate(req(budget=BudgetState(wall_clock_s=99999))).rule == "budget.wall_clock_exhausted"


def test_unknown_permission_mode_is_refused():
    assert engine().evaluate(req(permission_mode="yolo")).rule == "permission_mode.not_allowed"


def test_disabled_agent_is_refused():
    assert engine().evaluate(req(agent_enabled=False)).rule == "agent.disabled"


def test_require_raises_policy_denied_with_structured_detail():
    with pytest.raises(PolicyDenied) as excinfo:
        engine().require(req(isolation=None))
    assert excinfo.value.rule == "isolation.unverified"
    assert excinfo.value.details["allow"] is False
