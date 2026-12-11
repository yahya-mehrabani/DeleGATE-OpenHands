"""Task intake, stages, and dependency graph.

Stages are authored explicitly by the operator (charter: bounded decomposition, not
autonomous LLM planning). A stage names the agents eligible for it; naming the same
agent twice asks for two independent workers of that agent, each with its own
workspace and state directory.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .config import PERMISSION_MODES
from .errors import ConfigError
from .ids import new_id

VALIDATION_KINDS = ("pytest", "command", "file_contains", "file_absent", "diff_nonempty", "python_syntax")


@dataclass(frozen=True)
class ValidationSpec:
    name: str
    kind: str
    mandatory: bool = True
    argv: tuple[str, ...] = ()
    path: str = ""
    expect: str = ""

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ValidationSpec":
        unknown = set(d) - {"name", "kind", "mandatory", "argv", "path", "expect"}
        if unknown:
            raise ConfigError(f"validation: unknown key(s) {sorted(unknown)}")
        kind = d.get("kind")
        if kind not in VALIDATION_KINDS:
            raise ConfigError(f"validation.kind must be one of {VALIDATION_KINDS}")
        argv = d.get("argv", [])
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise ConfigError("validation.argv must be a list of strings")
        return cls(
            name=str(d.get("name") or kind),
            kind=kind,
            mandatory=bool(d.get("mandatory", True)),
            argv=tuple(argv),
            path=str(d.get("path", "")),
            expect=str(d.get("expect", "")),
        )


@dataclass(frozen=True)
class StageSpec:
    id: str
    prompt: str
    agent_ids: tuple[str, ...]
    depends_on: tuple[str, ...] = ()
    timeout_s: float = 300.0
    validation: tuple[ValidationSpec, ...] = ()
    replicas: int = 1
    permission_mode: str = ""
    mode: str = "compare"
    #: When set, the agent that produced any dependency stage may not run this one.
    #: Review stages use this so a worker is never the sole judge of its own work.
    require_independent_author: bool = False

    @classmethod
    def from_dict(cls, d: dict[str, Any], index: int) -> "StageSpec":
        unknown = set(d) - {
            "id", "prompt", "agent_ids", "depends_on", "timeout_s", "validation", "replicas",
            "permission_mode", "mode", "require_independent_author",
        }
        if unknown:
            raise ConfigError(f"stage {index}: unknown key(s) {sorted(unknown)}")
        prompt = d.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            raise ConfigError(f"stage {index}: prompt is required")
        agents = d.get("agent_ids")
        if not isinstance(agents, list) or not agents or not all(isinstance(a, str) for a in agents):
            raise ConfigError(f"stage {index}: agent_ids must be a non-empty list of agent ids")
        deps = d.get("depends_on", [])
        if not isinstance(deps, list) or not all(isinstance(x, str) for x in deps):
            raise ConfigError(f"stage {index}: depends_on must be a list of stage ids")
        perm = str(d.get("permission_mode", ""))
        if perm and perm not in PERMISSION_MODES:
            raise ConfigError(f"stage {index}: permission_mode must be one of {PERMISSION_MODES}")
        validation = tuple(ValidationSpec.from_dict(v) for v in d.get("validation", []))
        replicas = int(d.get("replicas", 1))
        if replicas < 1 or replicas > 8:
            raise ConfigError(f"stage {index}: replicas must be 1..8")
        mode = str(d.get("mode", "compare"))
        if mode not in ("compare", "select"):
            raise ConfigError(f"stage {index}: mode must be 'compare' or 'select'")
        return cls(
            id=str(d.get("id") or f"stage-{index + 1}"),
            prompt=prompt,
            agent_ids=tuple(agents),
            depends_on=tuple(deps),
            timeout_s=float(d.get("timeout_s", 300.0)),
            validation=validation,
            replicas=replicas,
            permission_mode=perm,
            mode=mode,
            require_independent_author=bool(d.get("require_independent_author", False)),
        )

    def worker_agents(self) -> list[str]:
        """Expand replicas into distinct worker slots (ids may repeat)."""
        return list(self.agent_ids) * self.replicas


@dataclass(frozen=True)
class TaskSpec:
    id: str
    title: str
    objective: str
    stages: tuple[StageSpec, ...]
    repo: str = ""
    fixture_files: dict[str, str] = field(default_factory=dict)
    approved_effects: tuple[str, ...] = ("read_repo", "write_workspace", "run_tests")
    approve_shared_network: bool = False
    unattended: bool = False
    max_attempts: int = 2
    #: Client-supplied key. A second submission with the same key is refused rather
    #: than dispatched again, so a retried CLI invocation cannot run work twice.
    idempotency_key: str = ""

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TaskSpec":
        unknown = set(d) - {
            "id", "title", "objective", "stages", "repo", "fixture_files", "approved_effects",
            "approve_shared_network", "unattended", "max_attempts", "idempotency_key",
        }
        if unknown:
            raise ConfigError(f"task: unknown key(s) {sorted(unknown)}")
        stages_raw = d.get("stages")
        if not isinstance(stages_raw, list) or not stages_raw:
            raise ConfigError("task.stages must be a non-empty list")
        stages = tuple(StageSpec.from_dict(s, i) for i, s in enumerate(stages_raw))
        spec = cls(
            id=str(d.get("id") or new_id("task")),
            title=str(d.get("title", "untitled")),
            objective=str(d.get("objective", "")),
            stages=stages,
            repo=str(d.get("repo", "")),
            fixture_files=dict(d.get("fixture_files", {})),
            approved_effects=tuple(d.get("approved_effects", ["read_repo", "write_workspace", "run_tests"])),
            approve_shared_network=bool(d.get("approve_shared_network", False)),
            unattended=bool(d.get("unattended", False)),
            max_attempts=int(d.get("max_attempts", 2)),
            idempotency_key=str(d.get("idempotency_key", "")),
        )
        spec.validate_graph()
        return spec

    def validate_graph(self) -> None:
        ids = [s.id for s in self.stages]
        if len(ids) != len(set(ids)):
            raise ConfigError("task: duplicate stage id")
        known = set(ids)
        for s in self.stages:
            for dep in s.depends_on:
                if dep not in known:
                    raise ConfigError(f"stage {s.id}: unknown dependency {dep!r}")
                if dep == s.id:
                    raise ConfigError(f"stage {s.id}: depends on itself")
        self.topological_order()

    def topological_order(self) -> list[str]:
        """Kahn's algorithm; raises on a cycle instead of looping forever."""
        indeg = {s.id: 0 for s in self.stages}
        children: dict[str, list[str]] = {s.id: [] for s in self.stages}
        for s in self.stages:
            for dep in s.depends_on:
                indeg[s.id] += 1
                children[dep].append(s.id)
        ready = sorted([sid for sid, n in indeg.items() if n == 0])
        order: list[str] = []
        while ready:
            cur = ready.pop(0)
            order.append(cur)
            for child in sorted(children[cur]):
                indeg[child] -= 1
                if indeg[child] == 0:
                    ready.append(child)
        if len(order) != len(self.stages):
            cyclic = sorted(set(indeg) - set(order))
            raise ConfigError(f"task: dependency cycle among stages {cyclic}")
        return order

    def stage(self, stage_id: str) -> StageSpec:
        for s in self.stages:
            if s.id == stage_id:
                return s
        raise ConfigError(f"unknown stage {stage_id!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "objective": self.objective,
            "repo": self.repo,
            "fixture_files": self.fixture_files,
            "approved_effects": list(self.approved_effects),
            "approve_shared_network": self.approve_shared_network,
            "unattended": self.unattended,
            "max_attempts": self.max_attempts,
            "idempotency_key": self.idempotency_key,
            "stages": [
                {
                    "id": s.id,
                    "prompt": s.prompt,
                    "agent_ids": list(s.agent_ids),
                    "depends_on": list(s.depends_on),
                    "timeout_s": s.timeout_s,
                    "replicas": s.replicas,
                    "permission_mode": s.permission_mode,
                    "mode": s.mode,
                    "validation": [
                        {"name": v.name, "kind": v.kind, "mandatory": v.mandatory, "argv": list(v.argv),
                         "path": v.path, "expect": v.expect}
                        for v in s.validation
                    ],
                }
                for s in self.stages
            ],
        }
