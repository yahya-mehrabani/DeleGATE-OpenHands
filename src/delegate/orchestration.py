"""Delegation orchestration.

The orchestrator owns workflow state and requests work. It is a role, not a
dependency on any particular agent (charter rule 1): every agent-specific decision
lives in an adapter, every permission decision lives in :mod:`delegate.policy`, and
every confinement decision lives in :mod:`delegate.isolation`.

Per worker attempt the sequence is fixed:

    fingerprint -> isolation verify -> evidence gate -> policy gate
    -> provision workspace -> spawn (supervised, enveloped) -> parse
    -> capture patch -> objective validation -> adjudicate -> persist

Nothing in that chain can be influenced by the worker: it runs before the worker
exists, or (validation) in a separate process outside the worker's tree.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import platform
import shutil
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .agents.base import AgentRequest, ParsedStream
from .agents.base import agent_read_paths
from .agents.registry import get_adapter
from .config import AgentConfig, Config
from .errors import StoreError, DelegateError, DuplicateDispatch, PolicyDenied
from .events import Correlation, EventLog
from .evidence import EvidenceRegistry, EvidenceStatus, compute_fingerprint
from .ids import new_id
from .isolation.base import (
    IsolationVerification,
    python_read_paths,
    ProbeListener,
    Rlimits,
    backend_available,
    landlock_abi,
    profile_for,
    verify_profile,
)
from .outcomes import Adjudication, CheckResult, Outcome, ProcessResult, adjudicate
from .policy import BudgetState, PolicyEngine, PolicyRequest
from .redact import Redactor
from .runtime.process import ProcessSupervisor, SpawnSpec, SupervisedRun
from .store import Store
from .tasks import StageSpec, TaskSpec
from .validation import Validator
from .workspace import Patch, WorkspaceProvisioner, capture_patch

#: Evidence a real (non-mock) agent must carry before it may be dispatched.
REQUIRED_EVIDENCE = (
    "isolation.canary",
    "agent.headless",
    "agent.structured_output",
    "agent.permission_enforcement",
)
MOCK_REQUIRED_EVIDENCE = ("isolation.canary", "agent.headless")

DEVICE_PATHS = (
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
    "/dev/tty",
    "/dev/shm",
    "/dev/pts",
)

EXEC_PROBE_READ_PATHS = python_read_paths()


@dataclass
class WorkerResult:
    worker_id: str
    attempt_id: str
    task_id: str
    stage_id: str
    agent_id: str
    fingerprint: str
    outcome: Outcome
    reasons: list[str] = field(default_factory=list)
    checks: list[CheckResult] = field(default_factory=list)
    process: ProcessResult | None = None
    parsed: ParsedStream | None = None
    patch: Patch | None = None
    artifact_path: str = ""
    policy: dict[str, Any] = field(default_factory=dict)
    isolation: dict[str, Any] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    usage: dict[str, float] = field(default_factory=dict)
    duration_s: float = 0.0
    completion: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "attempt_id": self.attempt_id,
            "stage_id": self.stage_id,
            "agent_id": self.agent_id,
            "fingerprint": self.fingerprint,
            "outcome": str(self.outcome),
            "reasons": self.reasons,
            "checks": [{"name": c.name, "passed": c.passed, "detail": c.detail} for c in self.checks],
            "patch_files": self.patch.files_changed if self.patch else [],
            "untracked": self.patch.untracked if self.patch else [],
            "artifact_path": self.artifact_path,
            "policy": self.policy,
            "isolation": self.isolation,
            "evidence": self.evidence,
            "usage": self.usage,
            "duration_s": self.duration_s,
            "completion": self.completion,
            "warnings": self.warnings,
            "process": (
                {
                    "exit_code": self.process.exit_code,
                    "signal": self.process.signal,
                    "timed_out": self.process.timed_out,
                    "cancelled": self.process.cancelled,
                    "stdout_truncated": self.process.stdout_truncated,
                    "orphans_killed": self.process.orphans_killed,
                }
                if self.process
                else None
            ),
            "session_id": self.parsed.session_id if self.parsed else "",
            "model_observed": self.parsed.model_observed if self.parsed else "",
        }


@dataclass
class TaskRun:
    task_id: str
    spec: TaskSpec
    workers: list[WorkerResult] = field(default_factory=list)
    stage_status: dict[str, str] = field(default_factory=dict)
    started_at: float = 0.0
    finished_at: float = 0.0

    @property
    def succeeded(self) -> bool:
        return all(s == "succeeded" for s in self.stage_status.values()) and bool(self.stage_status)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "title": self.spec.title,
            "succeeded": self.succeeded,
            "stage_status": self.stage_status,
            "duration_s": round(self.finished_at - self.started_at, 3),
            "workers": [w.to_dict() for w in self.workers],
        }


_CRASH_MARKERS = ("Bun has crashed", "panic(", "Aborted", "core dumped", "Segmentation fault")


def _version_from_package_json(real: Path) -> str:
    """Read a declared version from a package manifest next to the executable.

    Cheaper and more deterministic than executing the binary: a probe that runs the
    agent can crash (observed with a Bun standalone build), and a crash dump is full of
    numbers that must never be mistaken for a version.
    """
    for parent in list(real.parents)[:4]:
        for name in ("package.json",):
            candidate = parent / name
            if candidate.is_file():
                try:
                    data = json.loads(candidate.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                version = data.get("version")
                if isinstance(version, str) and _SEMVER_RE.search(version):
                    return _SEMVER_RE.search(version).group(0)
    return ""


_SEMVER_RE = re.compile(r"(?<![\d.])\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.]+)?(?![\d.])")
_BARE_VERSION_RE = re.compile(r"^v?\d+\.\d+$")
_EXACT_VERSION_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.]+)?$")


def _extract_version(output: str) -> str:
    """Pick the version token out of ``--version`` output.

    Agent CLIs decorate this output with banners, update notices and colour codes, and
    the decoration can contain numbers of its own. A three-part semver anywhere in the
    output is the strongest signal; a bare ``x.y`` line is accepted only when the whole
    line is the version. Anything else is a probe failure, not a version.
    """
    if any(marker in output for marker in _CRASH_MARKERS):
        raise DelegateError("agent --version crashed instead of reporting a version")
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    for line in lines:
        if _EXACT_VERSION_RE.match(line):
            return line.lstrip("v")[:40]
    for line in lines:
        match = _SEMVER_RE.search(line)
        if match:
            return match.group(0)[:40]
    if len(lines) == 1 and _BARE_VERSION_RE.match(lines[0]):
        return lines[0][:40]
    for line in lines:
        match = re.match(r"^[A-Za-z][A-Za-z0-9 _-]*?v?(\d+\.\d+)$", line)
        if match:
            return match.group(1)[:40]
    raise DelegateError(
        f"agent --version output has no recognisable version: {output.strip()[:200]!r}"
    )


def _sha256_file(path: Path, limit: int = 16 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        remaining = limit
        while remaining > 0:
            chunk = fh.read(min(1 << 20, remaining))
            if not chunk:
                break
            h.update(chunk)
            remaining -= len(chunk)
    return h.hexdigest()[:32]


class Orchestrator:
    def __init__(
        self,
        config: Config,
        store: Store,
        log: EventLog | None = None,
        *,
        secrets: tuple[str, ...] = (),
        auto_diagnose: bool = False,
        keep_workspaces: bool = False,
    ) -> None:
        self.config = config
        self.store = store
        self.redactor = log.redactor if log is not None else Redactor()
        self.redactor.register_many(secrets)
        self.log = log or EventLog()
        self.log.redactor = self.redactor
        # The orchestrator is the only component that knows the registered secrets, so the
        # store shares its redactor rather than keeping a second, secret-blind one.
        store.redactor = self.redactor
        self.log.sink = store.add_event
        self.evidence = EvidenceRegistry(store, redactor=self.redactor)
        self.policy = PolicyEngine(config)
        self.provisioner = WorkspaceProvisioner(config.workspaces_path)
        self.auto_diagnose = auto_diagnose
        self.keep_workspaces = keep_workspaces
        #: Verification runs in a per-agent scratch dir; two workers of the same agent that
        #: both miss the cache must not race on the same canary files.
        self._dims_cache: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ dims
    def _probe_cache(self) -> dict[str, Any]:
        path = self.config.home_path / "probe-cache.json"
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _probe_cache_put(self, key: str, value: dict[str, Any]) -> None:
        cache = self._probe_cache()
        cache[key] = value
        path = self.config.home_path / "probe-cache.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cache, indent=2, sort_keys=True), encoding="utf-8")

    def probe_executable(self, executable: str) -> dict[str, Any]:
        """Resolve the executable and its version inside a read-only envelope.

        The result is cached against (path, size, mtime): re-running the agent's
        ``--version`` on every dispatch is wasteful, and a transient probe failure must
        not look like a configuration change (which would silently invalidate evidence).
        """
        info: dict[str, Any] = {"path": "", "version": "", "digest": ""}
        resolved = shutil.which(executable)
        if not resolved:
            return info
        real = Path(os.path.realpath(resolved))
        info["path"] = str(real)
        try:
            st = real.stat()
            info["digest"] = _sha256_file(real)
        except OSError as exc:
            raise DelegateError(f"cannot stat agent executable {real}: {exc}") from exc
        cache_key = f"{real}:{st.st_size}:{st.st_mtime_ns}"
        cached = self._probe_cache().get(cache_key)
        if cached:
            return {**info, "version": cached.get("version", ""), "source": cached.get("source", "cache")}

        declared = _version_from_package_json(real)
        if declared:
            self._probe_cache_put(cache_key, {"version": declared, "source": "package.json"})
            return {**info, "version": declared, "source": "package.json"}
        scratch = self.config.home_path / "probe" / real.name
        scratch.mkdir(parents=True, exist_ok=True)
        profile = profile_for(
            name="probe",
            backend=self.config.isolation.backend,
            workspace=scratch,
            state_dirs=(scratch,),
            read_only_paths=EXEC_PROBE_READ_PATHS,
            network="none",
            rlimits=Rlimits(cpu_seconds=30, memory_mb=1024),
        )
        profile = type(profile)(
            name=profile.name,
            backend=profile.backend,
            writable_paths=profile.writable_paths + DEVICE_PATHS,
            readable_paths=profile.readable_paths,
            network=profile.network,
            rlimits=profile.rlimits,
            version=profile.version,
        )
        run = ProcessSupervisor().run(
            SpawnSpec(
                argv=[str(real), "--version"],
                cwd=scratch,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(scratch), "LANG": "C.UTF-8"},
                profile=profile,
                timeout_s=30,
                stdout_limit=4096,
                stderr_limit=4096,
                label="probe",
            )
        )
        out = (run.stdout + run.stderr).strip()
        if os.environ.get("DELEGATE_DEBUG_PROBE"):
            print(f"[probe] {executable} raw={out[:400]!r} rc={run.result.exit_code}", file=sys.stderr)
        if run.isolation_failed:
            raise DelegateError(f"agent probe could not be isolated: {run.stderr.strip()[:300]}")
        try:
            version = _extract_version(out)
        except DelegateError as exc:
            raise DelegateError(f"{exc} (exit={run.result.exit_code})") from exc
        self._probe_cache_put(cache_key, {"version": version, "source": "--version"})
        info["version"] = version
        info["source"] = "--version"
        return info

    def agent_dimensions(self, agent: AgentConfig) -> dict[str, Any]:
        with self._lock:
            if agent.id in self._dims_cache:
                return dict(self._dims_cache[agent.id])
        exe = self.probe_executable(agent.executable) if agent.adapter != "mock" else {
            "path": agent.executable, "version": f"mock/{agent.model}", "digest": ""
        }
        dims = {
            "agent_id": agent.id,
            "adapter": agent.adapter,
            "executable": exe["path"] or agent.executable,
            "executable_digest": exe["digest"],
            "agent_version": exe["version"],
            "model": agent.model,
            "permission_mode": agent.permission_mode,
            "network": agent.network,
            "isolation_backend": self.config.isolation.backend,
            "isolation_abi": str(landlock_abi()),
            "isolation_profile": f"{agent.network}:{','.join(map(str, self._allowed_ports(agent)))}",
            "allowed_ports": ",".join(map(str, self._allowed_ports(agent))),
            "runtime_version": platform.python_version(),
            "os": platform.platform(),
            "kernel": platform.release(),
            "extensions": "none" if agent.adapter == "opencode" else "n/a",
            "auth_class": "none" if agent.adapter in ("mock", "opencode") else "unknown",
        }
        with self._lock:
            self._dims_cache[agent.id] = dims
        return dict(dims)

    def _allowed_ports(self, agent: AgentConfig) -> tuple[int, ...]:
        if agent.network != "model_egress":
            return ()
        ports = set(self.config.isolation.network_allowed_ports)
        ports.add(443)
        return tuple(sorted(ports))

    # ------------------------------------------------------------- isolation
    def build_execution_profile(
        self, agent: AgentConfig, workspace: Any, *, local_port: int | None = None
    ) -> IsolationProfile:
        """Construct the one envelope instance this attempt will run in.

        The instance id is minted here and travels into both the verification and the
        spawn, so policy can prove the canaries ran in the envelope that executes.
        """
        ports = self._allowed_ports(agent)
        if local_port and agent.network != "none":
            ports = tuple(sorted({*ports, local_port}))
        base = profile_for(
            name=f"{agent.id}:{agent.network}",
            backend=self.config.isolation.backend,
            workspace=workspace.path,
            state_dirs=(workspace.state_dir,),
            read_only_paths=agent_read_paths(agent, EXEC_PROBE_READ_PATHS),
            network="ports" if agent.network != "none" else "none",
            allowed_ports=ports,
            rlimits=Rlimits(
                cpu_seconds=self.config.isolation.cpu_seconds,
                memory_mb=self.config.isolation.memory_mb,
                file_size_mb=self.config.isolation.max_file_size_mb,
                processes=self.config.isolation.max_processes,
            ),
        )
        return type(base)(
            name=base.name,
            backend=base.backend,
            writable_paths=base.writable_paths + DEVICE_PATHS,
            readable_paths=base.readable_paths,
            network=base.network,
            allowed_ports=base.allowed_ports,
            rlimits=base.rlimits,
            version=base.version,
            instance_id=new_id("iso"),
        )

    def verify_isolation(self, agent: AgentConfig, *, local_port: int | None = None) -> IsolationVerification:
        """Diagnostic capability probe for one agent configuration.

        Used by ``delegate diag`` and ``doctor``. Dispatch never consumes this result:
        each attempt verifies its own envelope instance (see ``_run_worker``).
        """
        if not backend_available(self.config.isolation.backend):
            return IsolationVerification(
                False, self.config.isolation.backend, 0, {}, "isolation backend unavailable on this host"
            )
        verify_root = self.config.home_path / "verify" / agent.id
        verify_root.mkdir(parents=True, exist_ok=True)
        verify_ws = Path(tempfile.mkdtemp(prefix="run-", dir=verify_root))
        ports = self._allowed_ports(agent)
        if local_port:
            ports = tuple(sorted({*ports, local_port}))
        with ProbeListener() as listener:
            base = profile_for(
                name=f"verify-{agent.id}",
                backend=self.config.isolation.backend,
                workspace=verify_ws,
                state_dirs=(verify_ws / "state",),
                read_only_paths=agent_read_paths(agent, EXEC_PROBE_READ_PATHS),
                network="ports" if agent.network != "none" else "none",
                allowed_ports=ports,
                rlimits=Rlimits(
                    cpu_seconds=self.config.isolation.cpu_seconds,
                    memory_mb=self.config.isolation.memory_mb,
                    file_size_mb=self.config.isolation.max_file_size_mb,
                    processes=self.config.isolation.max_processes,
                ),
            )
            profile = type(base)(
                name=base.name,
                backend=base.backend,
                writable_paths=base.writable_paths + DEVICE_PATHS,
                readable_paths=base.readable_paths,
                network=base.network,
                allowed_ports=base.allowed_ports,
                rlimits=base.rlimits,
                version=base.version,
                instance_id=new_id("iso"),
            )
            try:
                return verify_profile(profile, verify_ws, probe_port=listener.port)
            finally:
                shutil.rmtree(verify_ws, ignore_errors=True)

    def record_isolation_evidence(self, agent: AgentConfig, verification: IsolationVerification) -> None:
        dims = self.agent_dimensions(agent)
        self.evidence.record(
            agent_id=agent.id,
            dimensions=dims,
            check="isolation.canary",
            level="verified" if verification.ok else "observed",
            payload={"ok": verification.ok, "checks": verification.checks, "abi": verification.abi},
            procedure="delegate diag: canary suite (workspace write, outside read/write denial, "
            "system read, port-policy connect) inside the Landlock envelope",
            scope="security",
            limitations="Landlock restricts TCP by port only; UDP/DNS is not mediated by this backend.",
        )

    # --------------------------------------------------------------- running
    def run_task(
        self,
        spec: TaskSpec,
        *,
        cancel_event: threading.Event | None = None,
        on_worker_done: Callable[[WorkerResult], None] | None = None,
        selector: Callable[[StageSpec, list[AgentConfig]], str] | None = None,
        retry: bool = False,
    ) -> TaskRun:
        cancel_event = cancel_event or threading.Event()
        if spec.idempotency_key:
            owner = self.store.claim_idempotency(spec.idempotency_key, spec.id)
            # The key means "this work was submitted once". An existing owner — even
            # this task id — is a resubmission, so it is refused rather than re-run.
            if owner is not None:
                raise DuplicateDispatch(f"idempotency key {spec.idempotency_key!r}", owner)
        run = TaskRun(task_id=spec.id, spec=spec, started_at=time.time())
        if retry:
            # A retry reuses the task row and appends attempts; the earlier attempts
            # stay in the audit trail and are never overwritten.
            if self.store.get_task(spec.id) is None:
                raise StoreError(f"cannot retry unknown task {spec.id}")
            self.store.update_task(spec.id, "running", spec.to_dict())
        else:
            self.store.put_task(spec.id, "running", spec.to_dict())
        corr = Correlation(task_id=spec.id)
        self.log.emit("task.started", corr, title=spec.title, stages=[s.id for s in spec.stages])

        order = spec.topological_order()
        for stage_id in order:
            stage = spec.stage(stage_id)
            corr = Correlation(task_id=spec.id, stage_id=stage_id)
            if cancel_event.is_set():
                run.stage_status[stage_id] = "cancelled"
                self.store.put_stage(stage_id, spec.id, "cancelled", {})
                continue
            blocked_by = [
                d for d in stage.depends_on if run.stage_status.get(d) not in ("succeeded", "partial")
            ]
            if blocked_by:
                run.stage_status[stage_id] = "blocked"
                self.store.put_stage(stage_id, spec.id, "blocked", {"blocked_by": blocked_by})
                self.log.emit("stage.blocked", corr, blocked_by=blocked_by)
                continue

            agents = self._stage_agents(stage, selector)
            if not agents:
                run.stage_status[stage_id] = "blocked"
                self.store.put_stage(stage_id, spec.id, "blocked", {"reason": "no eligible agent"})
                continue

            if not self.store.claim_stage(stage_id, spec.id, {"agents": [a.id for a in agents]}):
                run.stage_status[stage_id] = "blocked"
                self.log.emit("stage.already_running", corr)
                continue
            self.log.emit("stage.started", corr, agents=[a.id for a in agents])

            authors = {
                dep: w.agent_id
                for dep in stage.depends_on
                for w in run.workers
                if w.stage_id == dep and w.outcome in (Outcome.SUCCEEDED, Outcome.PARTIAL)
            }
            independence = authors if stage.require_independent_author else {}

            results: list[WorkerResult] = []
            max_parallel = max(1, min(len(agents), self.config.policy.max_concurrency))
            with ThreadPoolExecutor(max_workers=max_parallel, thread_name_prefix="worker") as pool:
                futures = {
                    pool.submit(self._run_worker, spec, stage, agent, cancel_event, independence): agent
                    for agent in agents
                }
                for fut in as_completed(futures):
                    try:
                        res = fut.result()
                    except DelegateError as exc:  # pragma: no cover - defensive
                        agent = futures[fut]
                        res = WorkerResult(
                            worker_id=new_id("wrk"),
                            attempt_id=new_id("att"),
                            task_id=spec.id,
                            stage_id=stage_id,
                            agent_id=agent.id,
                            fingerprint="",
                            outcome=Outcome.FAILED,
                            reasons=[f"internal error: {exc}"],
                        )
                    results.append(res)
                    if on_worker_done:
                        on_worker_done(res)

            run.workers.extend(results)
            ok = [r for r in results if r.outcome == Outcome.SUCCEEDED]
            partial = [r for r in results if r.outcome == Outcome.PARTIAL]
            status = "succeeded" if ok else ("partial" if partial else "failed")
            run.stage_status[stage_id] = status
            self.store.put_stage(
                stage_id,
                spec.id,
                status,
                {"workers": [r.worker_id for r in results], "outcomes": [str(r.outcome) for r in results]},
            )
            self.log.emit(
                "stage.finished",
                corr,
                status=status,
                outcomes={r.worker_id: str(r.outcome) for r in results},
            )

        run.finished_at = time.time()
        self.store.update_task(spec.id, "finished", {**spec.to_dict(), "summary": run.to_dict()})
        self.log.emit("task.finished", Correlation(task_id=spec.id), succeeded=run.succeeded,
                      stage_status=run.stage_status)
        return run

    # -------------------------------------------------------------- recovery
    def recover(self) -> dict[str, Any]:
        """Reconcile state after a crash.

        An attempt that never reached a terminal state is reported as ``unknown`` — it is
        not retried silently and it is not called a success. Leftover workspace
        directories are removed because nothing can legitimately still be using them.
        """
        from .outcomes import Outcome

        orphans = self.store.unfinished_attempts()
        for attempt in orphans:
            self.store.update_attempt(
                attempt["id"],
                state="finished",
                outcome=str(Outcome.UNKNOWN),
                payload={**attempt["payload"], "recovery": "orphaned by restart"},
            )
        removed = 0
        if self.config.workspaces_path.exists():
            for child in sorted(self.config.workspaces_path.iterdir()):
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                    removed += 1
        self.store.audit("delegate", "recovery", "startup", {"orphaned_attempts": len(orphans), "workspaces_removed": removed})
        return {"orphaned_attempts": [a["id"] for a in orphans], "workspaces_removed": removed}

    def _stage_agents(self, stage: StageSpec, selector) -> list[AgentConfig]:
        configured = [a for a in self.config.agents if a.enabled]
        by_id = {a.id: a for a in configured}
        unknown = [i for i in stage.agent_ids if i not in by_id]
        if unknown:
            self.log.emit(
                "stage.unknown_agent",
                Correlation(task_id=spec.id, stage_id=stage.id),
                unknown=unknown,
                known=sorted(by_id),
            )
            return []
        if stage.mode == "select" and selector is not None:
            chosen = selector(stage, [by_id[i] for i in stage.agent_ids if i in by_id])
            return [by_id[chosen]] if chosen in by_id else []
        agents = [by_id[i] for i in stage.agent_ids if i in by_id]
        return agents * stage.replicas

    # ---------------------------------------------------------- one worker
    def _run_worker(
        self,
        spec: TaskSpec,
        stage: StageSpec,
        agent: AgentConfig,
        cancel_event: threading.Event,
        independence_from: dict[str, str] | None = None,
    ) -> WorkerResult:
        attempt_id = new_id("att")
        worker_id = new_id("wrk")
        corr = Correlation(
            task_id=spec.id,
            stage_id=stage.id,
            attempt_id=attempt_id,
            worker_id=worker_id,
            agent=agent.id,
        )
        started = time.time()
        try:
            dims = self.agent_dimensions(agent)
        except DelegateError as exc:
            result = WorkerResult(
                worker_id=worker_id, attempt_id=attempt_id, task_id=spec.id, stage_id=stage.id,
                agent_id=agent.id, fingerprint="", outcome=Outcome.BLOCKED,
                reasons=[f"agent probe failed: {exc}"],
            )
            result.duration_s = round(time.time() - started, 3)
            self._persist_worker(spec, stage, agent, result, patch=None, parsed=None, process=None)
            self.log.emit("worker.probe_failed", corr, reason=str(exc))
            self.log.emit("worker.finished", corr, outcome=str(result.outcome), reasons=result.reasons)
            return result
        fingerprint = compute_fingerprint(dims)
        result = WorkerResult(
            worker_id=worker_id,
            attempt_id=attempt_id,
            task_id=spec.id,
            stage_id=stage.id,
            agent_id=agent.id,
            fingerprint=fingerprint,
            outcome=Outcome.BLOCKED,
        )

        # --- pre-dispatch: isolate this attempt, then authorize ----------
        # The envelope is built and verified here, before any process exists, and the
        # very same object is handed to the supervisor. Policy receives its instance id
        # and fingerprint, so a verification of some other envelope cannot authorize
        # this spawn.
        local_port = self._pick_port(agent)
        workspace = None
        profile = None
        verification: IsolationVerification | None = None
        required = MOCK_REQUIRED_EVIDENCE if agent.adapter == "mock" else REQUIRED_EVIDENCE
        permission_mode = stage.permission_mode or agent.permission_mode
        budget = BudgetState(
            workers_started=len(self.store.unfinished_attempts()) + 1,
            cost_usd=self.store.usage_total(spec.id)["cost_usd"],
            wall_clock_s=time.time() - (self.store.get_task(spec.id) or {}).get("created_at", time.time()),
        )
        req = PolicyRequest(
            task_id=spec.id,
            agent_id=agent.id,
            permission_mode=permission_mode,
            network=agent.network,
            unattended=spec.unattended,
            isolation=verification,
            isolation_instance_id="",
            isolation_fingerprint="",
            evidence=None,
            approved_effects=spec.approved_effects,
            requested_effects=spec.approved_effects,
            task_approves_shared_network=spec.approve_shared_network,
            budget=budget,
            agent_enabled=agent.enabled,
            independence_from=dict(independence_from or {}),
        )
        # --- execute ------------------------------------------------------
        try:
            workspace = self.provisioner.provision(
                worker_id=worker_id,
                source_repo=Path(spec.repo) if spec.repo else None,
                fixture_files=spec.fixture_files or None,
            )
            profile = self.build_execution_profile(agent, workspace, local_port=local_port)
            # The canary must connect to something that is listening on a port the
            # envelope permits. Binding the listener on the worker's reserved port
            # keeps the probe honest: it exercises the same rule the worker will use.
            with ProbeListener(port=local_port or 0) as listener:
                verification = verify_profile(
                    profile, workspace.state_dir / "canary", probe_port=listener.port
                )
            result.isolation = verification.describe()
            self.log.emit(
                "worker.isolation_verified",
                corr,
                ok=verification.ok,
                instance_id=verification.instance_id,
                fingerprint=verification.fingerprint,
                checks=verification.checks,
            )

            evidence = self.evidence.evaluate(agent.id, dims, required)
            result.evidence = evidence.describe()
            if self.auto_diagnose and not evidence.ok:
                from .diagnostics import run_diagnostics

                run_diagnostics(self, agent)
                evidence = self.evidence.evaluate(agent.id, dims, required)
                result.evidence = evidence.describe()

            req.isolation = verification
            req.isolation_instance_id = profile.instance_id
            req.isolation_fingerprint = profile.fingerprint
            req.evidence = evidence
            decision = self.policy.evaluate(req)
            result.policy = decision.describe()
            if not decision.allow:
                result.reasons = [f"policy {decision.rule}: {r}" for r in decision.reasons]
                result.duration_s = round(time.time() - started, 3)
                self._persist_worker(spec, stage, agent, result, patch=None, parsed=None, process=None)
                self.log.emit("worker.denied", corr, rule=decision.rule, reasons=decision.reasons)
                self.log.emit(
                    "worker.finished", corr, outcome=str(result.outcome), reasons=result.reasons
                )
                return result

            request = AgentRequest(
                task_id=spec.id,
                attempt_id=attempt_id,
                worker_id=worker_id,
                prompt=stage.prompt,
                workspace=workspace.path,
                state_dir=workspace.state_dir,
                timeout_s=stage.timeout_s,
                local_port=local_port,
            )
            adapter = get_adapter(agent.adapter)
            plan = adapter.build(agent, request)
            for path, content in plan.files.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")

            env = dict(plan.env)
            env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
            self.log.emit(
                "worker.spawned",
                corr,
                argv0=plan.argv[0],
                model=plan.declared_model,
                isolation=profile.describe(),
            )
            supervisor = ProcessSupervisor(cancel_event)
            supervised: SupervisedRun = supervisor.run(
                SpawnSpec(
                    argv=plan.argv,
                    cwd=workspace.path,
                    env=env,
                    profile=profile,
                    timeout_s=stage.timeout_s,
                    label=f"{agent.id}/{stage.id}",
                )
            )
            parsed = adapter.parse(supervised.lines)
            parsed.parse_errors += 0
            patch = capture_patch(workspace.path)
            checks = Validator(
                workspace.path, workspace.state_dir / "validation", redactor=self.redactor
            ).run_all(
                stage.validation, timeout_s=min(300.0, stage.timeout_s)
            )

            adjudication: Adjudication = adjudicate(
                supervised.result,
                checks,
                artifacts_ok=patch.ok,
                artifact_detail=patch.detail,
                claimed_success=bool(parsed.final_text),
            )
            result.outcome = adjudication.outcome
            result.reasons = adjudication.reasons
            result.completion = list(adjudication.completion)
            if supervised.result.signal and str(result.outcome) == "succeeded":
                # A worker that dies by signal did not exit cleanly. The verdict still
                # rests on the checks, but the operator must see the abnormal exit.
                result.warnings.append(
                    f"worker terminated by signal {supervised.result.signal} after producing "
                    "verified artifacts; the exit status is not evidence of success"
                )
            result.checks = checks
            result.process = supervised.result
            result.parsed = parsed
            result.patch = patch
            result.usage = {
                "tokens_in": parsed.tokens_in,
                "tokens_out": parsed.tokens_out,
                "cost_usd": parsed.cost_usd,
            }
            result.artifact_path = self._write_artifact(spec, worker_id, supervised, parsed, patch)
            self.store.add_usage(
                agent_id=agent.id,
                task_id=spec.id,
                attempt_id=attempt_id,
                tokens_in=parsed.tokens_in,
                tokens_out=parsed.tokens_out,
                cost_usd=parsed.cost_usd,
            )
            self.log.emit(
                "worker.finished",
                corr,
                outcome=str(result.outcome),
                exit_code=supervised.result.exit_code,
                timed_out=supervised.result.timed_out,
                cancelled=supervised.result.cancelled,
                orphans_killed=supervised.result.orphans_killed,
                parse_errors=parsed.parse_errors,
                reasons=result.reasons,
            )
        except Exception as exc:  # noqa: BLE001 - a worker error is an outcome, not a crash
            # Provisioning, adapter planning and spawning can fail for ordinary reasons
            # (missing binary, unwritable workspace). That is a failed worker, recorded
            # as one, rather than an exception that aborts the whole stage.
            result.outcome = Outcome.FAILED
            result.reasons = [f"worker error: {type(exc).__name__}: {exc}"]
            self.log.emit(
                "worker.finished",
                corr,
                outcome=str(result.outcome),
                error=f"{type(exc).__name__}: {exc}",
                reasons=result.reasons,
            )
        finally:
            if workspace is not None and not self.keep_workspaces:
                workspace.cleanup()

        result.duration_s = round(time.time() - started, 3)
        self._persist_worker(spec, stage, agent, result, patch=result.patch,
                             parsed=result.parsed, process=result.process)
        return result

    def _pick_port(self, agent: AgentConfig) -> int | None:
        if agent.adapter != "opencode":
            return None
        import socket

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    def _write_artifact(
        self, spec: TaskSpec, worker_id: str, run: SupervisedRun, parsed: ParsedStream, patch: Patch
    ) -> str:
        art_dir = self.config.artifacts_path / spec.id / worker_id
        art_dir.mkdir(parents=True, exist_ok=True)
        (art_dir / "patch.diff").write_text(self.redactor.redact_text(patch.diff), encoding="utf-8")
        (art_dir / "stdout.log").write_text(self.redactor.redact_text(run.stdout), encoding="utf-8")
        (art_dir / "stderr.log").write_text(self.redactor.redact_text(run.stderr), encoding="utf-8")
        (art_dir / "result.json").write_text(
            __import__("json").dumps(
                {
                    "outcome": None,
                    "final_text": self.redactor.redact_text(parsed.final_text),
                    "session_id": parsed.session_id,
                    "tool_calls": parsed.tool_calls,
                    "tokens_in": parsed.tokens_in,
                    "tokens_out": parsed.tokens_out,
                    "cost_usd": parsed.cost_usd,
                    "patch_files": patch.files_changed,
                    "untracked": patch.untracked,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return str(art_dir)

    def _persist_worker(
        self,
        spec: TaskSpec,
        stage: StageSpec,
        agent: AgentConfig,
        result: WorkerResult,
        *,
        patch: Patch | None,
        parsed: ParsedStream | None,
        process: ProcessResult | None,
    ) -> None:
        payload = result.to_dict()
        payload["artifact_path"] = result.artifact_path
        try:
            self.store.put_attempt(
                result.attempt_id,
                task_id=spec.id,
                stage_id=stage.id,
                agent_id=agent.id,
                worker_id=result.worker_id,
                fingerprint=result.fingerprint,
                state="finished",
                payload=payload,
                outcome=str(result.outcome),
            )
        except Exception:  # noqa: BLE001 - attempt already recorded (retry/recovery)
            self.store.update_attempt(result.attempt_id, state="finished", outcome=str(result.outcome), payload=payload)
