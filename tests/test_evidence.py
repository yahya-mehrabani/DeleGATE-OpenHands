from __future__ import annotations

import time

from delegate.evidence import (
    EvidenceRegistry,
    EvidenceStatus,
    compute_fingerprint,
    fingerprint_subset,
)

DIMS = {
    "agent_id": "a",
    "adapter": "mock",
    "executable": "/bin/mock",
    "executable_digest": "abc",
    "agent_version": "1.0.0",
    "model": "m",
    "permission_mode": "read_only",
    "network": "none",
    "isolation_backend": "landlock",
    "isolation_abi": "4",
    "isolation_profile": "none:",
    "allowed_ports": "",
    "runtime_version": "3.13",
    "os": "linux",
    "kernel": "6.8",
    "extensions": "none",
    "auth_class": "none",
}


def test_fingerprint_is_deterministic_and_order_independent():
    assert compute_fingerprint(DIMS) == compute_fingerprint(dict(reversed(list(DIMS.items()))))
    assert len(compute_fingerprint(DIMS)) == 16


def test_fingerprint_changes_when_a_dimension_changes():
    other = dict(DIMS, model="different")
    assert compute_fingerprint(DIMS) != compute_fingerprint(other)


def test_subset_fingerprint_only_depends_on_subset():
    a = fingerprint_subset(DIMS, ("adapter", "model"))
    b = fingerprint_subset(dict(DIMS, kernel="9.9"), ("adapter", "model"))
    assert a == b


def test_missing_evidence_is_unknown_not_supported(store):
    reg = EvidenceRegistry(store)
    status = reg.evaluate("a", DIMS, ["agent.headless"])
    assert not status.ok
    assert status.missing == ["agent.headless"]
    assert "not tested" in status.reasons[0]


def test_verified_evidence_satisfies_gate(store):
    reg = EvidenceRegistry(store)
    reg.record(agent_id="a", dimensions=DIMS, check="agent.headless", level="verified",
               payload={"ok": True}, procedure="test")
    assert reg.evaluate("a", DIMS, ["agent.headless"]).ok


def test_declared_evidence_does_not_satisfy_gate(store):
    reg = EvidenceRegistry(store)
    reg.record(agent_id="a", dimensions=DIMS, check="agent.headless", level="declared",
               payload={"ok": True}, procedure="readme")
    status = reg.evaluate("a", DIMS, ["agent.headless"])
    assert not status.ok and status.missing == ["agent.headless"]
    assert "only declared" in status.reasons[0]


def test_drift_invalidates_only_dependent_checks(store):
    reg = EvidenceRegistry(store)
    reg.record(agent_id="a", dimensions=DIMS, check="isolation.canary", level="verified",
               payload={"ok": True}, procedure="canary")
    reg.record(agent_id="a", dimensions=DIMS, check="agent.headless", level="verified",
               payload={"ok": True}, procedure="run")
    drifted = dict(DIMS, agent_version="2.0.0")
    assert not reg.evaluate("a", drifted, ["agent.headless"]).ok
    # isolation does not depend on the agent version, so it stays valid
    assert reg.evaluate("a", drifted, ["isolation.canary"]).ok


def test_expiry(store):
    reg = EvidenceRegistry(store)
    reg.record(agent_id="a", dimensions=DIMS, check="agent.headless", level="verified",
               payload={"ok": True}, procedure="run", ttl_hours=1)
    future = time.time() + 7200
    status = reg.evaluate("a", DIMS, ["agent.headless"], now=future)
    assert not status.ok and status.stale == ["agent.headless"]
    assert "expired" in status.reasons[0]


def test_contradicted_evidence_blocks(store):
    reg = EvidenceRegistry(store)
    reg.record(agent_id="a", dimensions=DIMS, check="agent.headless", level="contradicted",
               payload={"ok": False}, procedure="run")
    status = reg.evaluate("a", DIMS, ["agent.headless"])
    assert not status.ok and status.contradicted == ["agent.headless"]


def test_recorded_failure_blocks_even_when_verified_level(store):
    reg = EvidenceRegistry(store)
    reg.record(agent_id="a", dimensions=DIMS, check="agent.headless", level="verified",
               payload={"ok": False}, procedure="run")
    assert not reg.evaluate("a", DIMS, ["agent.headless"]).ok


def test_invalidate_check_and_sweep(store):
    reg = EvidenceRegistry(store)
    reg.record(agent_id="a", dimensions=DIMS, check="agent.headless", level="verified",
               payload={"ok": True}, procedure="run")
    assert reg.invalidate_check("a", "agent.headless", "manual") == 1
    assert not reg.evaluate("a", DIMS, ["agent.headless"]).ok

    reg.record(agent_id="a", dimensions=DIMS, check="isolation.canary", level="verified",
               payload={"ok": True}, procedure="canary")
    swept = reg.sweep_drift("a", dict(DIMS, isolation_abi="3"))
    assert swept
    assert not reg.evaluate("a", dict(DIMS, isolation_abi="3"), ["isolation.canary"]).ok


def test_summary_reports_status_per_check(store):
    reg = EvidenceRegistry(store)
    reg.record(agent_id="a", dimensions=DIMS, check="isolation.canary", level="verified",
               payload={"ok": True}, procedure="canary")
    summary = reg.summary("a", DIMS)
    assert summary["isolation.canary"]["status"] == "current"
    assert summary["agent.headless"] == {"level": "unknown", "status": "not tested"}


def test_evidence_status_describe_is_serialisable():
    status = EvidenceStatus(False, ["x"], ["y"], ["z"], ["why"])
    assert status.describe()["reasons"] == ["why"]
