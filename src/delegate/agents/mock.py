"""Deterministic mock agent.

The mock is a real subprocess that goes through the real supervisor and the real
isolation envelope, so tests exercise the production path rather than a stub. Each
scenario is a failure mode DeleGATE must adjudicate correctly.
"""

from __future__ import annotations

import sys
from pathlib import Path

from ..config import AgentConfig
from .base import (
    AgentPlan,
    AgentRequest,
    BaseAdapter,
    ParsedStream,
    WorkerEvent,
    apply_env_allow,
)

MOCK_MODULE = "delegate.agents.mock_worker"

SCENARIOS = (
    "ok",
    "fail",
    "lie",
    "hang",
    "spam",
    "escape",
    "malformed",
    "orphan",
    "secret",
    "tool",
    "crash-after-fix",
)


class MockAdapter(BaseAdapter):
    adapter_id = "mock"

    def build(self, agent: AgentConfig, request: AgentRequest) -> AgentPlan:
        scenario = agent.model.split("/")[-1] if "/" in agent.model else "ok"
        if scenario not in SCENARIOS:
            scenario = "ok"
        # The worker is copied into the per-worker state dir and executed as a plain
        # script: the envelope denies reads of the DeleGATE source tree, so importing
        # the package from inside the sandbox would (correctly) fail.
        worker_path = request.state_dir / "mock_worker.py"
        source = Path(__file__).with_name("mock_worker.py").read_text(encoding="utf-8")
        argv = [sys.executable, str(worker_path), "--scenario", scenario, "--prompt", request.prompt]
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(request.state_dir),
            "PYTHONDONTWRITEBYTECODE": "1",
            "MOCK_SCENARIO": scenario,
        }
        apply_env_allow(agent, env)
        return AgentPlan(
            argv=argv,
            env=env,
            files={worker_path: source},
            declared_model=f"mock/{scenario}",
        )

    def parse(self, lines: list[tuple[str, str]]) -> ParsedStream:
        out = ParsedStream()
        for stream, line in lines:
            if stream != "stdout":
                continue
            obj = self.parse_json_line(line, out)
            if obj is None:
                continue
            kind = obj.get("type")
            if kind == "text":
                out.events.append(WorkerEvent("text", text=str(obj.get("text", ""))))
                out.final_text = str(obj.get("text", ""))
            elif kind == "tool":
                out.events.append(WorkerEvent("tool", tool=str(obj.get("tool", ""))))
                out.tool_calls += 1
            elif kind == "usage":
                out.tokens_in += int(obj.get("tokens_in", 0))
                out.tokens_out += int(obj.get("tokens_out", 0))
                out.cost_usd += float(obj.get("cost_usd", 0.0))
                out.events.append(
                    WorkerEvent(
                        "usage",
                        tokens_in=int(obj.get("tokens_in", 0)),
                        tokens_out=int(obj.get("tokens_out", 0)),
                        cost_usd=float(obj.get("cost_usd", 0.0)),
                    )
                )
            elif kind == "error":
                out.errors.append(str(obj.get("message", "")))
                out.events.append(WorkerEvent("error", text=str(obj.get("message", ""))))
            elif kind == "session":
                out.session_id = str(obj.get("id", ""))
                out.model_observed = str(obj.get("model", ""))
                out.events.append(
                    WorkerEvent("session", session_id=out.session_id, model=out.model_observed)
                )
        return out


def mock_workspace_files() -> dict[str, str]:
    """Fixture written by :mod:`delegate.workspace` for mock tasks."""
    return {"calc.py": "def add(a, b):\n    return a - b\n"}
