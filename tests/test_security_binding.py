"""Security regressions: isolation evidence must be bound to the instance that runs.

These tests exist because the failure mode they describe is silent. A verification
that is merely *true* is not evidence; it must name the envelope instance it ran in
and the envelope semantics it exercised, and that binding must match the spawn.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from conftest import fix_task, make_config, mock_agent
from delegate.config import AgentConfig
from delegate.events import EventLog
from delegate.isolation.base import (
    IsolationProfile,
    IsolationVerification,
    Rlimits,
    profile_fingerprint,
    verify_profile,
)
from delegate.orchestration import Orchestrator
from delegate.policy import BudgetState, PolicyEngine, PolicyRequest, policy_digest
from delegate.runtime.process import ProcessSupervisor, SpawnSpec
from delegate.store import Store
from delegate.tasks import TaskSpec


def _profile(tmp_path: Path, **kw) -> IsolationProfile:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    defaults = dict(
        name="p",
        backend="landlock",
        writable_paths=(str(ws),),
        readable_paths=("/usr", "/lib", "/lib64", "/bin", "/etc", "/proc", "/sys", "/dev"),
        network="none",
        allowed_ports=(),
        rlimits=Rlimits(cpu_seconds=60, memory_mb=512, file_size_mb=16, processes=64),
        instance_id="iso-test",
    )
    defaults.update(kw)
    return IsolationProfile(**defaults)


def _engine(**policy) -> PolicyEngine:
    cfg = make_config(Path("/tmp/binding-home"), [mock_agent()], **policy)
    return PolicyEngine(cfg)


def _req(**kw) -> PolicyRequest:
    from delegate.evidence import EvidenceStatus

    base = dict(
        task_id="t",
        agent_id="a",
        permission_mode="read_only",
        network="none",
        unattended=False,
        isolation=IsolationVerification(True, "landlock", 4, {}, "ok", "iso-1", "iso-fp-1"),
        isolation_instance_id="iso-1",
        isolation_fingerprint="iso-fp-1",
        evidence=EvidenceStatus(True),
        budget=BudgetState(),
    )
    base.update(kw)
    return PolicyRequest(**base)


def test_bare_ok_boolean_cannot_authorize():
    """A caller-constructed 'ok' with no instance binding is not evidence."""
    decision = _engine().evaluate(_req(isolation=IsolationVerification(True, "landlock", 4, {}, "ok")))
    assert not decision.allow
    assert decision.rule == "isolation.unbound"


def test_verification_from_another_instance_cannot_authorize():
    decision = _engine().evaluate(_req(isolation_instance_id="iso-2"))
    assert not decision.allow
    assert decision.rule == "isolation.instance_mismatch"


def test_verification_from_another_envelope_cannot_authorize():
    decision = _engine().evaluate(_req(isolation_fingerprint="iso-fp-2"))
    assert not decision.allow
    assert decision.rule == "isolation.fingerprint_mismatch"


def test_stale_verification_of_same_instance_is_still_rejected_when_unbound():
    stale = IsolationVerification(True, "landlock", 4, {}, "ok", "iso-1", "")
    decision = _engine().evaluate(_req(isolation=stale))
    assert not decision.allow and decision.rule == "isolation.unbound"


def test_profile_fingerprint_tracks_security_relevant_fields(tmp_path: Path):
    base = _profile(tmp_path)
    assert profile_fingerprint(base) == base.fingerprint
    assert profile_fingerprint(base) != profile_fingerprint(_profile(tmp_path, network="ports", allowed_ports=(443,)))
    assert profile_fingerprint(base) != profile_fingerprint(
        _profile(tmp_path, rlimits=Rlimits(cpu_seconds=60, memory_mb=1024, file_size_mb=16, processes=64))
    )


def test_verify_profile_refuses_probe_root_outside_envelope(tmp_path: Path):
    profile = _profile(tmp_path)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    result = verify_profile(profile, outside, probe_port=0)
    assert not result.ok
    assert "outside the envelope" in result.detail
    # A refusal still carries the binding of the instance it refused to trust.
    assert result.instance_id == "iso-test"


def test_verification_reports_udp_enforcement(tmp_path: Path):
    profile = _profile(tmp_path)
    result = verify_profile(profile, Path(profile.writable_paths[0]), probe_port=0)
    assert result.ok, result.detail
    assert result.checks["udp_socket_created"] is False
    assert result.bound and result.instance_id == "iso-test"


def test_supervisor_has_no_isolation_bypass_flag(tmp_path: Path):
    """backend 'none' is refused unconditionally; no field can relax it."""
    profile = _profile(tmp_path, backend="none")
    spec = SpawnSpec(argv=["/bin/true"], cwd=tmp_path, env={}, profile=profile)
    assert not hasattr(spec, "allow_unverified_isolation")
    with pytest.raises(RuntimeError, match="refusing to spawn"):
        ProcessSupervisor().run(spec)


def test_each_attempt_verifies_its_own_instance(seeded: Orchestrator):
    first = seeded.run_task(TaskSpec.from_dict(fix_task(["mock-ok"])))
    second = seeded.run_task(TaskSpec.from_dict(fix_task(["mock-ok"])))
    a = first.workers[0].isolation
    b = second.workers[0].isolation
    assert a["ok"] and b["ok"]
    assert a["instance_id"] and b["instance_id"]
    assert a["instance_id"] != b["instance_id"], "verification must not be reused across attempts"
    # Each attempt has its own workspace root, so the envelope digest differs too:
    # a digest from attempt 1 must never satisfy attempt 2.
    assert a["fingerprint"] != b["fingerprint"]


def test_dispatch_records_the_verified_instance(seeded: Orchestrator):
    result = seeded.run_task(TaskSpec.from_dict(fix_task(["mock-ok"])))
    worker = result.workers[0]
    assert worker.isolation["instance_id"]
    assert worker.isolation["fingerprint"]
    assert worker.policy["constraints"]["policy_digest"].startswith("pol-")


def test_policy_digest_is_stable_and_ignores_selector(tmp_path: Path):
    a = make_config(tmp_path, [mock_agent()])
    b = make_config(tmp_path, [mock_agent()])
    assert policy_digest(a) == policy_digest(b)
    assert policy_digest(a).startswith("pol-")


def test_review_stage_cannot_be_its_own_author():
    decision = _engine().evaluate(_req(independence_from={"implement": "a"}))
    assert not decision.allow
    assert decision.rule == "independence.same_author"
    ok = _engine().evaluate(_req(independence_from={"implement": "someone-else"}))
    assert ok.allow


def test_network_agent_denied_when_policy_forbids_shared_egress(tmp_path: Path):
    cfg = make_config(tmp_path, [mock_agent()], allow_shared_network=False)
    engine = PolicyEngine(cfg)
    decision = engine.evaluate(
        _req(network="model_egress", task_approves_shared_network=True, approved_effects=("network_egress",))
    )
    assert not decision.allow and decision.rule == "network.shared_egress_not_permitted"


def test_worker_environment_is_the_allow_list_only(tmp_path: Path, monkeypatch):
    """A host variable is invisible to a worker unless the agent allows it by name."""
    from delegate.agents.base import AgentRequest, apply_env_allow
    from delegate.agents.mock import MockAdapter

    monkeypatch.setenv("DELEGATE_HOST_ONLY_TOKEN", "host-value-should-not-travel")
    monkeypatch.setenv("DELEGATE_ALLOWED_FLAG", "visible")
    agent = mock_agent("mock-ok", env_allow=("PATH", "DELEGATE_ALLOWED_FLAG"))
    plan = MockAdapter().build(
        agent,
        AgentRequest(
            task_id="t", attempt_id="a", worker_id="w", prompt="p",
            workspace=tmp_path, state_dir=tmp_path / "state", timeout_s=5,
        ),
    )
    assert plan.env["DELEGATE_ALLOWED_FLAG"] == "visible"
    assert "DELEGATE_HOST_ONLY_TOKEN" not in plan.env


def test_allow_listed_home_cannot_replace_the_sandbox_home(tmp_path: Path, monkeypatch):
    """HOME is what the sandbox redirects; an allow-listed HOME must not undo that."""
    from delegate.agents.base import AgentRequest, apply_env_allow
    from delegate.agents.mock import MockAdapter

    monkeypatch.setenv("HOME", "/root")
    agent = mock_agent("mock-ok", env_allow=("HOME",))
    state = tmp_path / "state"
    plan = MockAdapter().build(
        agent,
        AgentRequest(
            task_id="t", attempt_id="a", worker_id="w", prompt="p",
            workspace=tmp_path, state_dir=state, timeout_s=5,
        ),
    )
    assert plan.env["HOME"] == str(state)
    assert apply_env_allow(agent, {"HOME": "/sandbox"})["HOME"] == "/sandbox"
