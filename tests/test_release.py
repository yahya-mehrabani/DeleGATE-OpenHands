from __future__ import annotations

from pathlib import Path

from conftest import make_config, mock_agent
from delegate.release import release_check
from delegate.store import Store


def test_release_is_not_ready_without_docs(tmp_path: Path, home: Path):
    cfg = make_config(home, [mock_agent()])
    report = release_check(cfg, Store(home / "r.db"), repo_root=tmp_path)
    assert report["status"] == "NOT READY"
    docs_gate = next(g for g in report["gates"] if g["gate"] == "docs.required")
    assert docs_gate["status"] == "FAIL"


def test_unsafe_defaults_fail_the_gate(tmp_path: Path, home: Path):
    cfg = make_config(home, [mock_agent()], allow_unattended=True, require_isolation=False)
    report = release_check(cfg, Store(home / "r.db"), repo_root=tmp_path)
    gate = next(g for g in report["gates"] if g["gate"] == "security.defaults")
    assert gate["status"] == "FAIL"
    assert "allow_unattended" in gate["detail"]


def test_network_agents_make_the_release_conditional(tmp_path: Path, home: Path):
    from delegate.config import AgentConfig

    agent = AgentConfig(id="net", adapter="opencode", executable="opencode", model="m", network="model_egress")
    cfg = make_config(home, [agent], allow_shared_network=True)
    report = release_check(cfg, Store(home / "r.db"), repo_root=tmp_path)
    gate = next(g for g in report["gates"] if g["gate"] == "security.network")
    assert gate["status"] == "CONDITIONAL"
    assert "UDP/DNS" in gate["detail"]


def test_fingerprints_are_reported_per_agent(tmp_path: Path, home: Path):
    cfg = make_config(home, [mock_agent()])
    report = release_check(cfg, Store(home / "r.db"), repo_root=tmp_path)
    assert "mock-ok" in report["fingerprints"]
    assert len(report["fingerprints"]["mock-ok"]) == 16
