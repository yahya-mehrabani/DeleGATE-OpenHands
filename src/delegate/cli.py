"""Operator CLI.

Commands are deliberately explicit about what they do and never silently escalate:
``task run`` refuses when evidence is missing, ``accept`` only applies a patch when
``--apply`` is given, and nothing here stages, commits, pushes, or deploys.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import signal
import sys
import threading
from pathlib import Path

from . import __version__
from .config import Config, find_config, load_config
from .diagnostics import run_diagnostics
from .errors import DelegateError
from .events import Correlation, EventLog
from .evidence import compute_fingerprint
from .ids import new_id
from .isolation.base import backend_available, landlock_abi, ProbeListener, profile_for, verify_profile
from .orchestration import Orchestrator
from .store import Store
from .tasks import TaskSpec
from .workspace import apply_patch

DEVICE_PATHS = ("/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty", "/dev/shm", "/dev/pts")


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _open(args) -> tuple[Config, Store]:
    cfg = load_config(getattr(args, "config", None))
    cfg.home_path.mkdir(parents=True, exist_ok=True)
    return cfg, Store(cfg.store_path)


def _orchestrator(cfg: Config, store: Store, *, auto_diagnose: bool, keep: bool) -> Orchestrator:
    log = EventLog(cfg.logs_path / f"run-{new_id('log')}.jsonl")
    return Orchestrator(cfg, store, log, auto_diagnose=auto_diagnose, keep_workspaces=keep)


# --------------------------------------------------------------------- doctor
def cmd_doctor(args) -> int:
    cfg, store = _open(args)
    abi = landlock_abi()
    report = {
        "delegate_version": __version__,
        "platform": platform.platform(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "user": _current_user(),
        "is_root": os.geteuid() == 0,
        "isolation": {
            "configured_backend": cfg.isolation.backend,
            "landlock_abi": abi,
            "backend_available": backend_available(cfg.isolation.backend),
            "container_primitives": _container_primitives(),
        },
        "config_path": str(find_config(getattr(args, "config", None)) or "<defaults>"),
        "store_path": str(cfg.store_path),
        "policy": cfg.to_dict()["policy"],
        "agents": [],
    }
    scratch = cfg.home_path / "doctor"
    scratch.mkdir(parents=True, exist_ok=True)
    if backend_available(cfg.isolation.backend):
        with ProbeListener() as listener:
            profile = profile_for(
                name="doctor",
                backend=cfg.isolation.backend,
                workspace=scratch,
                state_dirs=(scratch,),
                read_only_paths=("/usr", "/usr/local", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys", "/dev"),
                network="none",
            )
            profile = type(profile)(
                name=profile.name, backend=profile.backend,
                writable_paths=profile.writable_paths + DEVICE_PATHS,
                readable_paths=profile.readable_paths, network=profile.network,
                rlimits=profile.rlimits, version=profile.version,
            )
            verification = verify_profile(profile, scratch, probe_port=listener.port)
        report["isolation"]["verification"] = verification.describe()
    else:
        report["isolation"]["verification"] = {"ok": False, "detail": "backend unavailable"}

    for agent in cfg.agents:
        path = shutil.which(agent.executable) if agent.adapter != "mock" else "(built-in)"
        report["agents"].append(
            {
                "id": agent.id,
                "adapter": agent.adapter,
                "executable": agent.executable,
                "resolved": path,
                "model": agent.model,
                "permission_mode": agent.permission_mode,
                "network": agent.network,
                "enabled": agent.enabled,
            }
        )
    _print(report)
    store.close()
    return 0 if report["isolation"]["verification"].get("ok") else 2


def _current_user() -> str:
    import pwd

    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except (KeyError, OSError):  # pragma: no cover
        return str(os.geteuid())


def _container_primitives() -> dict:
    """Measure the primitives a bwrap/container backend would need, rather than assuming.

    A sysctl saying "user namespaces exist" is not the same as "you may map uids", and
    bwrap fails on the latter. Doctor reports the measurement so the support matrix can
    quote something that was actually observed.
    """

    def run(argv: list[str]) -> dict:
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as exc:  # pragma: no cover - env dependent
            return {"rc": None, "detail": str(exc)}
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip().splitlines()
        return {"rc": proc.returncode, "detail": detail[0] if detail else ""}

    bwrap = shutil.which("bwrap")
    try:
        sysctl = Path("/proc/sys/user/max_user_namespaces").read_text().strip()
    except OSError:
        sysctl = "unavailable"
    return {
        "max_user_namespaces": sysctl,
        "unshare_user": run(["unshare", "-U", "true"]),
        "unshare_user_root_map": run(["unshare", "-Ur", "true"]),
        "bwrap_path": bwrap,
        "bwrap_ro_bind": run([bwrap, "--ro-bind", "/", "/", "true"]) if bwrap else None,
    }


# --------------------------------------------------------------------- config
def cmd_config_init(args) -> int:
    cfg = Config.default()
    if args.home:
        cfg = Config(**{**cfg.__dict__, "home": args.home})
    path = cfg.save(args.path)
    print(f"wrote {path}")
    return 0


# --------------------------------------------------------------------- agents
def cmd_agents(args) -> int:
    cfg, store = _open(args)
    orch = _orchestrator(cfg, store, auto_diagnose=False, keep=False)
    rows = []
    for agent in cfg.agents:
        dims = orch.agent_dimensions(agent)
        rows.append(
            {
                "id": agent.id,
                "adapter": agent.adapter,
                "model": agent.model,
                "permission_mode": agent.permission_mode,
                "network": agent.network,
                "fingerprint": compute_fingerprint(dims),
                "agent_version": dims.get("agent_version", ""),
                "evidence": orch.evidence.summary(agent.id, dims),
            }
        )
    _print(rows)
    store.close()
    return 0


# ----------------------------------------------------------------------- diag
def cmd_diag(args) -> int:
    cfg, store = _open(args)
    orch = _orchestrator(cfg, store, auto_diagnose=False, keep=False)
    agent = cfg.agent(args.agent_id)
    report = run_diagnostics(orch, agent, suite=args.suite, timeout_s=args.timeout)
    _print(report.to_dict())
    store.close()
    return 0 if report.ok else 1


# ----------------------------------------------------------------------- task
def cmd_task_validate(args) -> int:
    spec = TaskSpec.from_dict(json.loads(Path(args.file).read_text(encoding="utf-8")))
    _print({"ok": True, "order": spec.topological_order(), "task": spec.to_dict()})
    return 0


def cmd_task_run(args) -> int:
    cfg, store = _open(args)
    spec = TaskSpec.from_dict(json.loads(Path(args.file).read_text(encoding="utf-8")))
    cancel = threading.Event()

    def _sigint(_signum, _frame):
        print("\ncancelling (second Ctrl-C will not be caught)…", file=sys.stderr)
        cancel.set()

    previous = signal.signal(signal.SIGINT, _sigint)
    orch = _orchestrator(cfg, store, auto_diagnose=args.auto_diagnose, keep=args.keep_workspaces)
    selector = None
    if args.select_rule:
        from .selection import make_selector

        selector = make_selector(args.select_rule, orch, cfg)

    def on_done(res) -> None:
        if not args.json:
            print(
                f"  [{res.stage_id}] {res.agent_id} {res.worker_id} -> {res.outcome} "
                f"({res.duration_s}s)",
                file=sys.stderr,
            )

    try:
        run = orch.run_task(spec, cancel_event=cancel, on_worker_done=on_done, selector=selector)
    finally:
        signal.signal(signal.SIGINT, previous)

    summary = run.to_dict()
    _print(summary)
    store.audit("delegate", "task.run", spec.id, {"succeeded": run.succeeded})
    store.close()
    return 0 if run.succeeded else 1


def cmd_task_list(args) -> int:
    _, store = _open(args)
    rows = [
        {"id": t["id"], "status": t["status"], "title": t["payload"].get("title", "")}
        for t in store.list_tasks(args.limit)
    ]
    _print(rows)
    store.close()
    return 0


def cmd_task_show(args) -> int:
    cfg, store = _open(args)
    task = store.get_task(args.task_id)
    if task is None:
        print(f"no such task: {args.task_id}", file=sys.stderr)
        return 2
    _print({"task": task, "attempts": store.attempts_for(args.task_id),
            "usage": store.usage_total(args.task_id)})
    store.close()
    return 0


def cmd_events(args) -> int:
    _, store = _open(args)
    _print(store.events_for(task_id=args.task_id, limit=args.limit))
    store.close()
    return 0


# --------------------------------------------------------------------- accept
def cmd_accept(args) -> int:
    cfg, store = _open(args)
    attempt = store.get_attempt(args.attempt_id) or next(
        (a for a in store.attempts_for(args.task_id) if a["worker_id"] == args.worker_id), None
    )
    if attempt is None:
        print("no such attempt/worker", file=sys.stderr)
        return 2
    artifact = Path(attempt["payload"].get("artifact_path", ""))
    patch_file = artifact / "patch.diff"
    if not patch_file.exists():
        print(f"no patch artifact at {patch_file}", file=sys.stderr)
        return 2
    diff = patch_file.read_text(encoding="utf-8")
    task = store.get_task(attempt["task_id"])
    repo = Path(task["payload"].get("repo") or ".") if task else Path(".")
    if args.apply:
        ok, detail = apply_patch(repo, diff, check_only=False)
        store.audit(args.actor, "patch.applied" if ok else "patch.apply_failed", attempt["worker_id"],
                    {"repo": str(repo), "detail": detail[:300]})
        print(json.dumps({"applied": ok, "detail": detail}, indent=2))
        store.close()
        return 0 if ok else 1
    ok, detail = apply_patch(repo, diff, check_only=True)
    store.audit(args.actor, "patch.validated", attempt["worker_id"], {"repo": str(repo), "ok": ok})
    print(json.dumps({"would_apply": ok, "detail": detail, "hint": "re-run with --apply to apply"}, indent=2))
    store.close()
    return 0 if ok else 1


def cmd_recover(args) -> int:
    cfg, store = _open(args)
    orch = _orchestrator(cfg, store, auto_diagnose=False, keep=False)
    _print(orch.recover())
    store.close()
    return 0


# ---------------------------------------------------------------------- bench
def cmd_bench_run(args) -> int:
    from .benchmark import run_benchmark_suite

    cfg, store = _open(args)
    orch = _orchestrator(cfg, store, auto_diagnose=args.auto_diagnose, keep=False)
    suite = json.loads(Path(args.suite).read_text(encoding="utf-8"))
    result = run_benchmark_suite(orch, suite, trials=args.trials)
    _print(result)
    store.close()
    return 0


def cmd_bench_report(args) -> int:
    from .benchmark import load_reports, summarize_reports

    reports = load_reports(Path(args.dir) if args.dir else load_config(None).home_path / "benchmarks")
    _print(summarize_reports(reports))
    return 0


# -------------------------------------------------------------------- onboard
def cmd_onboard(args) -> int:
    from .onboarding import onboard_agent

    cfg, store = _open(args)
    orch = _orchestrator(cfg, store, auto_diagnose=False, keep=False)
    result = onboard_agent(orch, cfg.agent(args.agent_id), propose_only=not args.activate)
    _print(result)
    store.close()
    return 0


# -------------------------------------------------------------------- release
def cmd_release_check(args) -> int:
    from .release import release_check

    cfg, store = _open(args)
    report = release_check(cfg, store, repo_root=Path(args.repo_root or ".").resolve())
    _print(report)
    store.close()
    return 0 if report["status"] != "NOT READY" else 1


# ----------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="delegate", description="DeleGATE — policy-governed agent delegation")
    p.add_argument("--version", action="version", version=f"delegate {__version__}")
    p.add_argument("--config", help="path to delegate.json")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="environment, isolation and agent inventory").set_defaults(func=cmd_doctor)

    c = sub.add_parser("config", help="configuration helpers")
    csub = c.add_subparsers(dest="subcommand", required=True)
    ci = csub.add_parser("init", help="write a default config")
    ci.add_argument("--path", default="delegate.json")
    ci.add_argument("--home", default="")
    ci.set_defaults(func=cmd_config_init)

    a = sub.add_parser("agents", help="list configured agents with evidence status")
    a.set_defaults(func=cmd_agents)

    d = sub.add_parser("diag", help="run capability diagnostics for an agent")
    d.add_argument("agent_id")
    d.add_argument("--suite", choices=("standard", "full"), default="standard")
    d.add_argument("--timeout", type=float, default=180.0)
    d.set_defaults(func=cmd_diag)

    t = sub.add_parser("task", help="task operations")
    tsub = t.add_subparsers(dest="subcommand", required=True)
    tv = tsub.add_parser("validate", help="validate a task file and print stage order")
    tv.add_argument("file")
    tv.set_defaults(func=cmd_task_validate)
    tr = tsub.add_parser("run", help="run a task")
    tr.add_argument("file")
    tr.add_argument("--json", action="store_true")
    tr.add_argument("--auto-diagnose", action="store_true", help="run diagnostics for agents lacking evidence")
    tr.add_argument("--keep-workspaces", action="store_true")
    tr.add_argument("--select-rule", default="", help="rule-based selection: eligible|cheapest|fastest")
    tr.set_defaults(func=cmd_task_run)
    tl = tsub.add_parser("list", help="list tasks")
    tl.add_argument("--limit", type=int, default=20)
    tl.set_defaults(func=cmd_task_list)
    ts = tsub.add_parser("show", help="show a task with attempts and usage")
    ts.add_argument("task_id")
    ts.set_defaults(func=cmd_task_show)

    e = sub.add_parser("events", help="show structured events for a task")
    e.add_argument("task_id")
    e.add_argument("--limit", type=int, default=500)
    e.set_defaults(func=cmd_events)

    ac = sub.add_parser("accept", help="validate or apply a worker patch (human approval step)")
    ac.add_argument("task_id")
    ac.add_argument("worker_id")
    ac.add_argument("--attempt-id", default="")
    ac.add_argument("--apply", action="store_true", help="actually apply the patch to the task repo")
    ac.add_argument("--actor", default=os.environ.get("USER", "operator"))
    ac.set_defaults(func=cmd_accept)

    b = sub.add_parser("bench", help="benchmarks")
    bsub = b.add_subparsers(dest="subcommand", required=True)
    br = bsub.add_parser("run", help="run a benchmark suite file")
    br.add_argument("suite")
    br.add_argument("--trials", type=int, default=1)
    br.add_argument("--auto-diagnose", action="store_true")
    br.set_defaults(func=cmd_bench_run)
    bre = bsub.add_parser("report", help="summarise stored benchmark reports")
    bre.add_argument("--dir", default="")
    bre.set_defaults(func=cmd_bench_report)

    o = sub.add_parser("onboard", help="onboard an agent and propose operating guidance")
    o.add_argument("agent_id")
    o.add_argument("--activate", action="store_true", help="activate the proposed profile")
    o.set_defaults(func=cmd_onboard)

    rc = sub.add_parser("recover", help="reconcile state after a crash (orphaned attempts become unknown)")
    rc.set_defaults(func=cmd_recover)

    r = sub.add_parser("release-check", help="evaluate release readiness gates")
    r.add_argument("--repo-root", default=".", help="repository root to check for required docs")
    r.set_defaults(func=cmd_release_check)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except DelegateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
