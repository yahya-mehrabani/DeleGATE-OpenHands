from __future__ import annotations

from delegate.onboarding import check_drift, guidance_apply_guard, onboard_agent


def test_onboarding_proposes_guidance_without_activating(orch):
    result = onboard_agent(orch, orch.config.agent("mock-ok"), propose_only=True)
    assert result["status"] == "proposed"
    text = open(result["guidance_path"], encoding="utf-8").read()
    assert result["fingerprint"] in text
    assert "grants no authority" in text
    stored = orch.store.get_agent("mock-ok")
    assert stored["payload"]["status"] == "proposed"


def test_onboarding_is_idempotent_for_the_same_fingerprint(orch):
    first = onboard_agent(orch, orch.config.agent("mock-ok"))
    second = onboard_agent(orch, orch.config.agent("mock-ok"))
    assert first["fingerprint"] == second["fingerprint"]
    assert second["guidance_changed"] is False


def test_activation_requires_diagnostics_to_pass(orch):
    result = onboard_agent(orch, orch.config.agent("mock-fail"), propose_only=False)
    assert result["status"] == "proposed"  # failing diagnostics cannot be activated


def test_guidance_guard_rejects_authority_changes():
    assert guidance_apply_guard('{"allow_shared_network": true}') == ['allow_shared_network": true']
    assert guidance_apply_guard("--dangerously-skip-permissions") == ["--dangerously-skip-permissions"]
    assert guidance_apply_guard("normal documentation") == []


def test_drift_detection_invalidates_evidence(orch):
    agent = orch.config.agent("mock-ok")
    live = orch.agent_dimensions(agent)
    stale_dims = {**live, "model": "mock/previous"}
    for check in ("agent.headless", "isolation.canary"):
        orch.evidence.record(agent_id="mock-ok", dimensions=stale_dims, check=check,
                             level="verified", payload={"ok": True}, procedure="before drift")
    orch.store.put_agent("mock-ok", {"dimensions": stale_dims, "fingerprint": "old"})

    report = check_drift(orch, agent)
    assert "model" in report["drift"]
    assert report["requires_rediagnosis"] is True
    assert report["invalidated_records"]
    assert not orch.evidence.evaluate("mock-ok", live, ["agent.headless"]).ok

    orch.store.put_agent("mock-ok", {"dimensions": live, "fingerprint": "now"})
    assert check_drift(orch, agent)["drift"] == []
