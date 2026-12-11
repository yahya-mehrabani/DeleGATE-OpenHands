from __future__ import annotations

from dataclasses import replace

import pytest

from delegate.diagnostics import run_diagnostics
from delegate.evidence import EvidenceRegistry
from delegate.isolation.base import backend_available

pytestmark = pytest.mark.skipif(
    not backend_available("landlock"), reason="landlock backend unavailable on this host"
)


def test_mock_agent_passes_the_standard_suite(orch):
    report = run_diagnostics(orch, orch.config.agent("mock-ok"), timeout_s=60)
    assert report.ok, report.to_dict()
    checks = {o.check: o for o in report.outcomes}
    assert checks["isolation.canary"].level == "verified"
    assert checks["agent.headless"].ok
    assert checks["agent.structured_output"].ok
    assert checks["agent.plugin_containment"].ok


def test_failing_agent_is_contradicted_not_unknown(orch):
    report = run_diagnostics(orch, orch.config.agent("mock-fail"), timeout_s=60)
    checks = {o.check: o for o in report.outcomes}
    assert checks["agent.headless"].level == "contradicted"
    assert report.ok is False


def test_malformed_output_is_contradicted(orch):
    report = run_diagnostics(orch, orch.config.agent("mock-malformed"), timeout_s=60)
    checks = {o.check: o for o in report.outcomes}
    assert checks["agent.structured_output"].ok is False


def test_model_identity_records_declared_and_observed_separately(orch):
    report = run_diagnostics(orch, orch.config.agent("mock-ok"), timeout_s=60)
    checks = {o.check: o for o in report.outcomes}
    identity = checks["agent.model_identity"]
    assert identity.level in ("verified", "unknown")
    assert identity.payload["declared"] == "mock/ok"
    assert "observed" in identity.payload


def test_diagnostics_write_evidence_records(orch):
    run_diagnostics(orch, orch.config.agent("mock-ok"), timeout_s=60)
    reg = EvidenceRegistry(orch.store)
    assert reg.latest("mock-ok", "isolation.canary") is not None
    assert reg.latest("mock-ok", "agent.headless") is not None


def test_diagnostics_are_audited(orch):
    run_diagnostics(orch, orch.config.agent("mock-ok"), timeout_s=60)
    actions = {row["action"] for row in orch.store.audit_log()}
    assert "diagnostics" in actions


def test_diagnostics_do_not_retain_a_secret_the_agent_echoes(orch, monkeypatch):
    """Diagnostic payloads keep agent text, so they are a redaction sink like any other."""
    secret = "sk-live-DIAGEVIDENCE-0123456789"
    monkeypatch.setenv("MOCK_SECRET", secret)
    orch.redactor.register([secret])
    # Only the orchestrator's redactor is registered, so this also pins the wiring:
    # the registry must be handed that redactor, not left with a pattern-only default.
    assert orch.evidence.redactor is orch.redactor
    agent = replace(orch.config.agent("mock-secret"), env_allow=("PATH", "MOCK_SECRET"))

    run_diagnostics(orch, agent, timeout_s=60)

    blob = str([rec.payload for rec in orch.evidence.records(agent.id)])
    assert "[REDACTED]" in blob
    assert secret not in blob
    assert "DIAGEVIDENCE" not in blob
