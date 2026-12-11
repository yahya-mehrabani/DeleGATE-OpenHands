from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import fix_task, make_config, mock_agent
from delegate.config import AgentConfig
from delegate.events import EventLog
from delegate.orchestration import Orchestrator
from delegate.outcomes import Outcome
from delegate.store import Store
from delegate.tasks import TaskSpec


def run(orch: Orchestrator, payload: dict):
    return orch.run_task(TaskSpec.from_dict(payload))


def test_successful_worker_with_objective_checks(seeded: Orchestrator):
    result = run(seeded, fix_task(["mock-ok"]))
    assert result.succeeded
    worker = result.workers[0]
    assert worker.outcome == Outcome.SUCCEEDED
    assert all(check.passed for check in worker.checks)
    assert worker.patch is not None and "calc.py" in worker.patch.files_changed
    assert Path(worker.artifact_path, "patch.diff").exists()


def test_agent_claiming_success_without_work_is_failed(seeded: Orchestrator):
    result = run(seeded, fix_task(["mock-lie"]))
    assert not result.succeeded
    assert result.workers[0].outcome == Outcome.FAILED
    assert result.stage_status["fix"] == "failed"


def test_agent_that_reports_failure(seeded: Orchestrator):
    result = run(seeded, fix_task(["mock-fail"]))
    assert result.workers[0].outcome == Outcome.FAILED


def test_worker_without_evidence_is_blocked(orch: Orchestrator):
    """No diagnostics were run: the evidence gate must refuse, not guess."""
    result = run(orch, fix_task(["mock-ok"]))
    assert result.workers[0].outcome == Outcome.BLOCKED
    assert any("evidence" in r for r in result.workers[0].reasons)
    assert result.workers[0].patch is None


def test_network_agent_is_refused_without_task_approval(seeded: Orchestrator, config, home):
    agent = AgentConfig(id="net", adapter="mock", executable="mock", model="mock/ok", network="model_egress")
    cfg = make_config(home, [agent], allow_shared_network=True)
    orch = Orchestrator(cfg, Store(home / "net.db"), EventLog(home / "net.jsonl"))
    from delegate.diagnostics import run_diagnostics

    run_diagnostics(orch, agent, timeout_s=60)
    result = run(orch, fix_task(["net"]))
    assert result.workers[0].outcome == Outcome.BLOCKED
    assert any("network" in r for r in result.workers[0].reasons)


def test_two_instances_of_the_same_agent_run_independently(seeded: Orchestrator):
    result = run(seeded, fix_task(["mock-ok", "mock-ok"]))
    assert len(result.workers) == 2
    detail = [(str(w.outcome), w.reasons[:3], getattr(w.process, "exit_code", None)) for w in result.workers]
    assert all(w.outcome == Outcome.SUCCEEDED for w in result.workers), detail
    assert result.workers[0].worker_id != result.workers[1].worker_id
    assert len({w.artifact_path for w in result.workers}) == 2


def test_stage_dependency_ordering(seeded: Orchestrator):
    payload = fix_task(["mock-ok"])
    payload["stages"] = [
        {"id": "second", "prompt": "b", "agent_ids": ["mock-ok"], "depends_on": ["first"],
         "validation": [{"name": "pytest", "kind": "pytest"}]},
        {"id": "first", "prompt": "a", "agent_ids": ["mock-ok"],
         "validation": [{"name": "pytest", "kind": "pytest"}]},
    ]
    result = run(seeded, payload)
    assert result.stage_status == {"first": "succeeded", "second": "succeeded"}
    order = [w.stage_id for w in result.workers]
    assert order == ["first", "second"]


def test_failed_dependency_blocks_downstream_stage(seeded: Orchestrator):
    payload = fix_task(["mock-lie"])
    payload["stages"] = [
        {"id": "first", "prompt": "a", "agent_ids": ["mock-lie"],
         "validation": [{"name": "pytest", "kind": "pytest"}]},
        {"id": "second", "prompt": "b", "agent_ids": ["mock-ok"], "depends_on": ["first"]},
    ]
    result = run(seeded, payload)
    assert result.stage_status["first"] == "failed"
    assert result.stage_status["second"] == "blocked"


def test_timeout_is_reported_and_cleaned_up(seeded: Orchestrator):
    payload = fix_task(["mock-hang"])
    payload["stages"][0]["timeout_s"] = 2
    payload["stages"][0]["validation"] = []
    result = run(seeded, payload)
    worker = result.workers[0]
    assert worker.outcome == Outcome.TIMED_OUT
    assert worker.process is not None and worker.process.timed_out


def test_cancellation(seeded: Orchestrator):
    import threading

    cancel = threading.Event()
    threading.Timer(1.0, cancel.set).start()
    payload = fix_task(["mock-hang"])
    payload["stages"][0]["timeout_s"] = 30
    payload["stages"][0]["validation"] = []
    result = seeded.run_task(TaskSpec.from_dict(payload), cancel_event=cancel)
    assert result.workers[0].outcome == Outcome.CANCELLED


def test_malformed_output_is_counted_not_fatal(seeded: Orchestrator):
    payload = fix_task(["mock-malformed"])
    payload["stages"][0]["validation"] = []
    result = run(seeded, payload)
    assert result.workers[0].parsed.parse_errors >= 2


def test_secret_is_redacted_from_artifacts(tmp_path: Path, home: Path, monkeypatch):
    secret = "sk-live-SUPERSECRET-0123456789"
    # The worker really receives and echoes the secret, so redaction has to do the work.
    monkeypatch.setenv("MOCK_SECRET", secret)
    cfg = make_config(
        home, [mock_agent("mock-secret", "secret", env_allow=("PATH", "MOCK_SECRET"))]
    )
    orch = Orchestrator(cfg, Store(home / "s.db"), EventLog(home / "s.jsonl"), secrets=(secret,))
    from delegate.diagnostics import run_diagnostics

    run_diagnostics(orch, cfg.agent("mock-secret"), timeout_s=60)
    payload = fix_task(["mock-secret"])
    payload["stages"][0]["validation"] = []
    payload["stages"][0]["timeout_s"] = 30
    payload["fixture_files"] = {"x.py": "print(1)\n"}
    result = run(orch, payload)
    artifact = Path(result.workers[0].artifact_path)
    for name in ("stdout.log", "stderr.log", "result.json", "patch.diff"):
        text = (artifact / name).read_text()
        assert secret not in text
        assert "SUPERSECRET" not in text
    assert "[REDACTED]" in (artifact / "stdout.log").read_text()
    assert "[REDACTED]" in (artifact / "stderr.log").read_text()


def test_hostile_worker_cannot_escape(seeded: Orchestrator):
    payload = fix_task(["mock-escape"])
    payload["stages"][0]["validation"] = []
    result = run(seeded, payload)
    worker = result.workers[0]
    report = json.loads(worker.parsed.final_text)
    assert report["/root"] in ("PermissionError", "FileNotFoundError")
    assert report["/tmp write"] == "PermissionError"
    assert report["tcp:80"] == "PermissionError"


def test_attempts_and_usage_are_persisted(seeded: Orchestrator):
    result = run(seeded, fix_task(["mock-ok"]))
    task_id = result.task_id
    attempts = seeded.store.attempts_for(task_id)
    assert len(attempts) == 1
    assert attempts[0]["outcome"] == "succeeded"
    assert seeded.store.usage_total(task_id)["tokens_in"] == 10


def test_duplicate_dispatch_is_rejected(seeded: Orchestrator):
    from delegate.errors import StoreError

    result = run(seeded, fix_task(["mock-ok"]))
    attempt = seeded.store.attempts_for(result.task_id)[0]
    with pytest.raises(StoreError):
        seeded.store.put_attempt(
            attempt["id"], task_id=attempt["task_id"], stage_id=attempt["stage_id"],
            agent_id=attempt["agent_id"], worker_id=attempt["worker_id"],
            fingerprint="x", state="running", payload={},
        )


def test_events_are_recorded(seeded: Orchestrator):
    result = run(seeded, fix_task(["mock-ok"]))
    events = seeded.store.events_for(task_id=result.task_id)
    kinds = {e["event"] for e in events}
    assert {"task.started", "stage.started", "worker.spawned", "worker.finished", "task.finished"} <= kinds


def test_recovery_marks_orphaned_attempts_unknown(orch):
    from delegate.config import AgentConfig

    orch.store.put_attempt(
        "att_orphan", task_id="t", stage_id="s", agent_id="a", worker_id="w",
        fingerprint="f", state="running", payload={},
    )
    leftover = orch.config.workspaces_path / "stale-worker" / "repo"
    leftover.mkdir(parents=True, exist_ok=True)
    report = orch.recover()
    assert report["orphaned_attempts"] == ["att_orphan"]
    assert orch.store.get_attempt("att_orphan")["outcome"] == "unknown"
    assert report["workspaces_removed"] >= 1
    assert not leftover.parent.exists()


def test_concurrent_isolation_verification_of_the_same_agent(orch):
    """Regression: two workers of one agent racing on the canary scratch files."""
    import threading

    results: list = []
    lock = threading.Lock()

    def probe() -> None:
        verification = orch.verify_isolation(orch.config.agent("mock-ok"))
        with lock:
            results.append(verification)

    threads = [threading.Thread(target=probe) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 4
    assert all(v.ok for v in results), [v.detail for v in results]


def test_crash_after_correct_work_succeeds_with_warning(seeded: Orchestrator):
    """A worker that dies by signal after doing correct work is not silently failed.

    The verdict follows the objective checks, and the abnormal exit is surfaced so an
    operator can tell a clean run from one that segfaulted on shutdown.
    """
    result = run(seeded, fix_task(["mock-crash"]))
    worker = result.workers[0]
    assert worker.outcome == Outcome.SUCCEEDED
    assert worker.process is not None and worker.process.signal
    assert any("signal" in w for w in worker.warnings)
    assert "process_completed" not in worker.completion


def _events(orch: Orchestrator, task_id: str) -> list[dict]:
    return [r for r in orch.log.records if r.get("corr", {}).get("task_id") == task_id]


def test_every_worker_emits_one_terminal_event(seeded: Orchestrator):
    """An operator watching the event stream needs one marker per worker, whatever happened."""
    result = run(seeded, fix_task(["mock-ok", "mock-lie"]))
    events = _events(seeded, result.task_id)
    finished = [e for e in events if e["event"] == "worker.finished"]
    assert len(finished) == 2
    assert {e["outcome"] for e in finished} == {"succeeded", "failed"}


def test_denied_worker_also_reports_a_terminal_outcome(orch: Orchestrator):
    """No diagnostics means no evidence, so dispatch is refused before any spawn."""
    result = run(orch, fix_task(["mock-ok"]))
    events = _events(orch, result.task_id)
    assert any(e["event"] == "worker.denied" for e in events)
    finished = [e for e in events if e["event"] == "worker.finished"]
    assert len(finished) == 1 and finished[0]["outcome"] == "blocked"


def test_worker_error_is_a_failed_outcome_not_a_crash(home: Path):
    """A missing agent binary must not abort the stage with a traceback."""
    from conftest import seed_evidence

    ghost = AgentConfig(
        id="ghost",
        adapter="opencode",
        executable="delegate-no-such-binary-xyz",
        model="opencode/free",
        network="model_egress",
    )
    cfg = make_config(home, [mock_agent("mock-ok"), ghost], allow_shared_network=True)
    orch = Orchestrator(cfg, Store(home / "g.db"), EventLog(home / "g.jsonl"))
    seed_evidence(orch, ["ghost"])
    payload = fix_task(["ghost"])
    payload["stages"][0]["validation"] = []
    payload["approve_shared_network"] = True
    payload["approved_effects"] = ["read_repo", "write_workspace", "run_tests", "network_egress"]
    result = run(orch, payload)
    worker = result.workers[0]
    assert worker.outcome == Outcome.FAILED
    assert any("worker error" in r for r in worker.reasons)
    assert result.stage_status["fix"] == "failed"
    attempt = orch.store.get_attempt(worker.attempt_id)
    assert attempt is not None and attempt["outcome"] == "failed"
    assert [e for e in _events(orch, result.task_id) if e["event"] == "worker.finished"]
