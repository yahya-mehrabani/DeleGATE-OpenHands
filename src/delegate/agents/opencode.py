"""OpenCode CLI adapter (verified against opencode 1.19.6, MIT licence).

Invocation shape: ``opencode run --format json --pure --port N -m provider/model "<prompt>"``
which emits one JSON object per line (``step_start``, ``tool_use``, ``text``,
``step_finish``, ``error``).

Two containment details matter more than the flag list:

1. ``OPENCODE_CONFIG_CONTENT`` is used for the permission policy, because a project
   ``opencode.json`` inside a (possibly hostile) repository outranks
   ``OPENCODE_CONFIG`` in opencode's precedence order. Inline config outranks the
   project config, so the permission policy cannot be overridden by the repo.
2. ``--pure`` disables external plugins, and HOME/XDG directories are redirected into
   the per-worker state dir so sessions cannot collide across concurrent workers.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..config import AgentConfig
from .base import (
    AgentPlan,
    AgentRequest,
    BaseAdapter,
    ParsedStream,
    WorkerEvent,
    apply_env_allow,
    resolve_executable,
)

#: Tools denied in every mode: web fetch and nested sub-agent spawning.
_ALWAYS_DENY = {"webfetch": "deny", "websearch": "deny", "task": "deny"}

_READ_ONLY_TOOLS = ("read", "grep", "glob", "list")


class OpencodeAdapter(BaseAdapter):
    adapter_id = "opencode"

    def permission_policy(self, mode: str) -> dict[str, str]:
        policy: dict[str, str] = {"*": "deny"}
        for tool in _READ_ONLY_TOOLS:
            policy[tool] = "allow"
        if mode == "workspace_write":
            policy["edit"] = "allow"
            policy["bash"] = "allow"
        policy.update(_ALWAYS_DENY)
        return policy

    def config_content(self, agent: AgentConfig) -> str:
        cfg = {
            "$schema": "https://opencode.ai/config.json",
            "permission": self.permission_policy(agent.permission_mode),
            "autoupdate": False,
            "share": "disabled",
        }
        if agent.model:
            cfg["model"] = agent.model
        return json.dumps(cfg)

    def build(self, agent: AgentConfig, request: AgentRequest) -> AgentPlan:
        port = request.local_port or 0
        argv = [
            resolve_executable(agent.executable),
            "run",
            "--format",
            "json",
            "--pure",
            "--port",
            str(port),
            "-m",
            agent.model,
            *agent.extra_args,
            request.prompt,
        ]
        state = request.state_dir
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(state),
            "XDG_DATA_HOME": str(state / "data"),
            "XDG_CONFIG_HOME": str(state / "config"),
            "XDG_CACHE_HOME": str(state / "cache"),
            "XDG_STATE_HOME": str(state / "state"),
            "TMPDIR": str(state / "tmp"),
            "LANG": "C.UTF-8",
            "TERM": "dumb",
            "OPENCODE_CONFIG_CONTENT": self.config_content(agent),
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "DO_NOT_TRACK": "1",
        }
        apply_env_allow(agent, env)
        for d in ("data", "config", "cache", "state", "tmp"):
            (state / d).mkdir(parents=True, exist_ok=True)
        return AgentPlan(
            argv=argv,
            env=env,
            declared_model=agent.model,
            notes=[f"permission_mode={agent.permission_mode}", f"local_port={port}"],
        )

    def parse(self, lines: list[tuple[str, str]]) -> ParsedStream:
        out = ParsedStream()
        for stream, line in lines:
            if stream != "stdout":
                continue
            obj = self.parse_json_line(line, out)
            if obj is None:
                continue
            if sid := obj.get("sessionID"):
                out.session_id = str(sid)
            kind = obj.get("type")
            part = obj.get("part") if isinstance(obj.get("part"), dict) else {}
            if kind == "text":
                text = str(part.get("text", ""))
                out.final_text = text
                out.events.append(WorkerEvent("text", text=text))
            elif kind == "tool_use":
                out.tool_calls += 1
                state = part.get("state") if isinstance(part.get("state"), dict) else {}
                out.events.append(
                    WorkerEvent(
                        "tool",
                        tool=str(part.get("tool", "")),
                        text=str(state.get("status", "")),
                    )
                )
            elif kind == "step_finish":
                tokens = part.get("tokens") if isinstance(part.get("tokens"), dict) else {}
                cost = float(part.get("cost", 0.0) or 0.0)
                out.tokens_in += int(tokens.get("input", 0) or 0)
                out.tokens_out += int(tokens.get("output", 0) or 0)
                out.cost_usd += cost
                out.events.append(
                    WorkerEvent(
                        "usage",
                        tokens_in=int(tokens.get("input", 0) or 0),
                        tokens_out=int(tokens.get("output", 0) or 0),
                        cost_usd=cost,
                    )
                )
            elif kind == "error":
                msg = json.dumps(part)[:500]
                out.errors.append(msg)
                out.events.append(WorkerEvent("error", text=msg))
            elif kind == "step_start":
                out.events.append(WorkerEvent("step"))
        return out
