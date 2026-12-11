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

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from ..config import AgentConfig
from ..errors import AdapterError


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


def apply_env_allow(agent: AgentConfig, env: dict[str, str]) -> dict[str, str]:
    """Add the agent's allow-listed host variables to an adapter's minimal environment.

    ``setdefault`` is deliberate: the adapter's own values (``HOME``, ``PATH``, the XDG
    directories) describe the sandbox and must never be replaced by the operator's host
    values, so an allow-listed ``HOME`` cannot leak the real home directory into a worker.
    """
    for name in agent.env_allow:
        if name in env:
            continue
        value = os.environ.get(name)
        if value is not None:
            env[name] = value
    return env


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


def resolve_executable(name: str) -> str:
    """Resolve an agent executable against the operator's PATH, once, up front.

    Workers run with an allowlisted PATH that deliberately excludes user bin
    directories, so a bare ``opencode`` would fail to exec (127) even though it is
    installed. Resolving here keeps the allowlist strict and the failure explicit.
    """
    import os
    import shutil

    candidate = Path(name)
    if candidate.is_absolute() or os.sep in name:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        raise AdapterError(f"agent executable {name!r} is not an executable file")
    found = shutil.which(name)
    if not found:
        raise AdapterError(f"agent executable {name!r} is not on PATH")
    return str(Path(found).resolve())


def agent_read_paths(agent: AgentConfig, base: tuple[str, ...]) -> tuple[str, ...]:
    """Read-only roots for an agent, including the directory holding its executable.

    A worker's envelope grants read/execute only on the system roots and the Python
    toolchain, so an agent installed under a user prefix could not even be exec'd.
    The binary's own directory is the minimum additional grant; a missing executable
    is left for diagnostics to report rather than raising here.
    """
    if agent.adapter == "mock":
        return base
    try:
        exe = Path(resolve_executable(agent.executable))
    except AdapterError:
        return base
    return tuple(dict.fromkeys((*base, str(exe.parent))))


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
