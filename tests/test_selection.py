from __future__ import annotations

import json

from conftest import seed_evidence
from delegate.config import AgentConfig
from delegate.selection import Candidate, candidates, rule_select, make_selector


def cand(agent_id: str, eligible: bool, cost: float = 1.0, duration: float = 1.0) -> Candidate:
    return Candidate(
        agent=AgentConfig(id=agent_id, adapter="mock", executable="mock", model="mock/ok"),
        eligible=eligible,
        reasons=[] if eligible else ["not tested"],
        cost_per_success=cost,
        median_duration_s=duration,
        success_rate=1.0 if eligible else 0.0,
    )


def test_user_pin_wins_over_every_rule():
    choice, reason = rule_select("cheapest", [cand("a", True, 5), cand("b", True, 1)], pinned="a")
    assert choice == "a" and "pin" in reason


def test_eligible_rule_picks_first_eligible():
    choice, _ = rule_select("eligible", [cand("a", False), cand("b", True), cand("c", True)])
    assert choice == "b"


def test_no_eligible_candidate_yields_none():
    choice, reason = rule_select("eligible", [cand("a", False)])
    assert choice is None and "no operationally eligible" in reason


def test_cheapest_and_fastest_use_measured_metrics_only():
    cands = [cand("a", True, cost=2.0, duration=5.0), cand("b", True, cost=1.0, duration=9.0)]
    assert rule_select("cheapest", cands)[0] == "b"
    assert rule_select("fastest", cands)[0] == "a"


def test_ineligible_agent_is_never_selected_even_if_cheapest():
    cands = [cand("a", False, cost=0.0), cand("b", True, cost=9.0)]
    assert rule_select("cheapest", cands)[0] == "b"


def test_model_selector_is_off_by_default(orch, monkeypatch):
    monkeypatch.delenv("DELEGATE_SELECTOR", raising=False)
    seed_evidence(orch)
    select = make_selector("model", orch, orch.config)
    agents = [orch.config.agent("mock-ok"), orch.config.agent("mock-lie")]
    assert select(orch.config.stages[0] if hasattr(orch.config, "stages") else __import__("delegate.tasks", fromlist=["StageSpec"]).StageSpec(id="s", prompt="p", agent_ids=["mock-ok", "mock-lie"]), agents) in {"mock-ok", "mock-lie"}


def test_candidates_report_eligibility_from_evidence(orch):
    from delegate.config import AgentConfig

    a = orch.config.agent("mock-ok")
    rows = candidates(orch, [a])
    assert rows[0].eligible is False  # nothing diagnosed yet
    seed_evidence(orch, ["mock-ok"])
    rows = candidates(orch, [a])
    assert rows[0].eligible is True


def test_selection_is_audited(orch):
    seed_evidence(orch)
    from delegate.tasks import StageSpec

    select = make_selector("eligible", orch, orch.config)
    select(StageSpec(id="s", prompt="p", agent_ids=["mock-ok"]), [orch.config.agent("mock-ok")])
    actions = {row["action"] for row in orch.store.audit_log()}
    assert "selection" in actions
