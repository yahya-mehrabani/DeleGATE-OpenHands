"""Agent adapter contract.

An adapter knows one thing: how to invoke a particular agent CLI/API and how to turn
its output into normalized events. It does not decide permissions, isolation, or
whether the work succeeded — those belong to policy, the isolation envelope, and
adjudication respectively.

Charter rule 2: the adapter is distinct from the runtime adapter. The runtime
(:mod:`delegate.runtime.process`) owns process mechanics; the adapter owns the agent's
protocol. Charter rule 1: nothing here names a vendor in the core task model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from ..config import AgentConfig


@dataclass(frozen=True)
class AgentRequest:
    task_id: str
    attempt_id: str
    worker_id: str
    prompt: str
    workspace: Path
    state_dir: Path
    timeout_s: float
    #: Local TCP port reserved for the agent's own loopback server, if it needs one.
    local_port: int | None = None


@dataclass
class AgentPlan:
    """A fully-resolved invocation, still subject to policy and isolation."""

    argv: list[str]
    env: dict[str, str]
    files: dict[Path, str] = field(default_factory=dict)
    declared_model: str = ""
    notes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class WorkerEvent:
    kind: str  # text | tool | usage | error | session | step
    text: str = ""
    tool: str = ""
    model: str = ""
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    session_id: str = ""


@dataclass
class ParsedStream:
    events: list[WorkerEvent] = field(default_factory=list)
    final_text: str = ""
    session_id: str = ""
    model_observed: str = ""
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    tool_calls: int = 0
    parse_errors: int = 0
    errors: list[str] = field(default_factory=list)


@runtime_checkable
class AgentAdapter(Protocol):
    adapter_id: str

    def build(self, agent: AgentConfig, request: AgentRequest) -> AgentPlan: ...

    def parse(self, lines: list[tuple[str, str]]) -> ParsedStream: ...


class BaseAdapter:
    adapter_id = "base"

    def parse(self, lines: list[tuple[str, str]]) -> ParsedStream:
        raise NotImplementedError

    def build(self, agent: AgentConfig, request: AgentRequest) -> AgentPlan:
        raise NotImplementedError

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def parse_json_line(line: str, out: ParsedStream) -> dict | None:
        import json

        line = line.strip()
        if not line:
            return None
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            out.parse_errors += 1
            return None
        if not isinstance(obj, dict):
            out.parse_errors += 1
            return None
        return obj
