from __future__ import annotations

import json
from pathlib import Path

import pytest

from delegate.config import AgentConfig, Config, IsolationConfig, PolicyConfig
from delegate.events import EventLog
from delegate.orchestration import Orchestrator
from delegate.store import Store

ALL_MOCK_SCENARIOS = {
    "mock-ok": "ok",
    "mock-lie": "lie",
    "mock-fail": "fail",
    "mock-hang": "hang",
    "mock-malformed": "malformed",
    "mock-escape": "escape",
    "mock-secret": "secret",
    "mock-orphan": "orphan",
    "mock-crash": "crash-after-fix",
}


def make_config(home: Path, agents: list[AgentConfig], **policy) -> Config:
    defaults = dict(
        require_isolation=True,
        allow_shared_network=False,
        allow_unattended=False,
        require_fresh_evidence=True,
        max_concurrency=4,
    )
    defaults.update(policy)
    return Config(
        version=1,
        home=str(home),
        policy=PolicyConfig(**defaults),
        isolation=IsolationConfig(backend="landlock", network_allowed_ports=[443]),
        agents=agents,
    )


def mock_agent(agent_id: str = "mock-ok", scenario: str = "ok", **kw) -> AgentConfig:
    return AgentConfig(
        id=agent_id,
        adapter="mock",
        executable="mock",
        model=f"mock/{scenario}",
        network="none",
        **kw,
    )


def seed_evidence(orch: Orchestrator, agent_ids: list[str] | None = None) -> None:
    """Record operational evidence without paying for a diagnostic run.

    Orchestration tests care about dispatch semantics, not about re-running the
    diagnostic suite; diagnostics themselves are exercised for real in
    ``test_diagnostics.py`` and ``test_isolation.py``.
    """
    from delegate.evidence import CHECK_DEPENDENCIES

    checks = [c for c in CHECK_DEPENDENCIES if c != "agent.cancellation"]
    for agent in orch.config.agents:
        if agent_ids is not None and agent.id not in agent_ids:
            continue
        dims = orch.agent_dimensions(agent)
        for check in checks:
            orch.evidence.record(
                agent_id=agent.id,
                dimensions=dims,
                check=check,
                level="verified",
                payload={"ok": True},
                procedure="test fixture: recorded by seed_evidence",
            )


@pytest.fixture()
def home(tmp_path: Path) -> Path:
    path = tmp_path / "home"
    path.mkdir()
    return path


@pytest.fixture()
def store(home: Path) -> Store:
    return Store(home / "delegate.db")


@pytest.fixture()
def config(home: Path) -> Config:
    return make_config(home, [mock_agent(i, s) for i, s in ALL_MOCK_SCENARIOS.items()])


@pytest.fixture()
def orch(config: Config, store: Store, home: Path) -> Orchestrator:
    return Orchestrator(config, store, EventLog(home / "events.jsonl"))


@pytest.fixture()
def seeded(orch: Orchestrator) -> Orchestrator:
    seed_evidence(orch)
    return orch


def write_task(tmp_path: Path, payload: dict) -> Path:
    path = tmp_path / "task.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


FIXTURE_FILES = {
    "calc.py": "def add(a, b):\n    return a - b\n",
    "test_calc.py": "from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n",
}


def fix_task(agent_ids: list[str], **kw) -> dict:
    payload = {
        "title": "fix calc",
        "fixture_files": FIXTURE_FILES,
        "stages": [
            {
                "id": "fix",
                "prompt": "fix calc",
                "agent_ids": agent_ids,
                "timeout_s": 60,
                "validation": [{"name": "pytest", "kind": "pytest"}],
            }
        ],
    }
    payload.update(kw)
    return payload
