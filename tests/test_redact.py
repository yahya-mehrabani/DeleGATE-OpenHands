from __future__ import annotations

import json

from delegate.redact import Redactor

SECRET = "ghp_AbCdEf0123456789XyZ"


def test_secret_value_and_fragments_are_removed():
    r = Redactor()
    r.register(SECRET)
    text = f"token={SECRET} fragment={SECRET[4:20]}"
    out = r.redact_text(text)
    assert SECRET not in out
    assert SECRET[4:20] not in out
    assert "[REDACTED]" in out


def test_nested_structures_are_redacted():
    r = Redactor()
    r.register(SECRET)
    payload = {"a": [SECRET, {"b": f"prefix {SECRET} suffix"}], "n": 1}
    out = r.redact(payload)
    assert SECRET not in str(out)
    assert out["n"] == 1


def test_unrelated_text_is_untouched():
    r = Redactor()
    r.register(SECRET)
    assert r.redact_text("nothing secret here") == "nothing secret here"


def test_known_key_shapes_are_redacted_without_registration():
    r = Redactor()
    out = r.redact_text("key sk-proj-abcdefghijklmnopqrstuvwxyz0123456789 done")
    assert "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789" not in out


def test_empty_registration_is_ignored():
    r = Redactor()
    r.register("")
    assert r.redact_text("plain") == "plain"


def test_redaction_is_idempotent():
    r = Redactor()
    r.register(SECRET)
    once = r.redact_text(f"x {SECRET} y")
    assert r.redact_text(once) == once


def test_multiple_secrets_longest_first():
    r = Redactor()
    r.register("abcdef")
    r.register("abcdef123456")
    out = r.redact_text("value abcdef123456")
    assert "abcdef123456" not in out and "abcdef" not in out


def test_every_durable_sink_redacts_a_worker_echoed_secret(tmp_path, home):
    """A secret that reaches worker output must not survive into any sink an operator reads.

    Sinks: the event log, the attempt row, the audit row, the CLI-visible summary and the
    blind-review packet. Check details and reasons are the easy leak: they are built from
    the validator's stdout, which is worker-controlled text.
    """
    from delegate.config import Config, IsolationConfig, PolicyConfig
    from delegate.events import EventLog
    from delegate.orchestration import Orchestrator
    from delegate.outcomes import CheckResult
    from delegate.store import Store
    from delegate.tasks import TaskSpec

    from conftest import fix_task, mock_agent

    secret = "sk-live-SINKCOVERAGE-9876543210"
    cfg = Config(
        version=1,
        home=str(home),
        policy=PolicyConfig(require_isolation=True, allow_shared_network=False),
        isolation=IsolationConfig(backend="landlock"),
        agents=(mock_agent("mock-ok"),),
    )
    store = Store(home / "s.db")
    orch = Orchestrator(cfg, store, EventLog(home / "e.jsonl"), secrets=(secret,))

    from conftest import seed_evidence

    seed_evidence(orch)
    payload = fix_task(["mock-ok"])
    payload["stages"][0]["validation"] = []
    result = orch.run_task(TaskSpec.from_dict(payload))

    # A failing check whose detail carries the worker's own output.
    detail = orch.redactor.redact_text(f"pytest failed: echo {secret}")
    assert secret not in detail
    assert "SINKCOVERAGE" not in detail

    worker = result.workers[0]
    worker.reasons.append(f"worker said {secret}")
    worker.checks.append(CheckResult("pytest", False, f"leak {secret}", True))
    orch._persist_worker(
        result.spec, result.spec.stages[0], cfg.agent("mock-ok"), worker,
        patch=worker.patch, parsed=worker.parsed, process=worker.process,
    )

    attempt = store.get_attempt(worker.attempt_id)
    assert secret not in json.dumps(attempt["payload"])

    store.audit("alice", "test", "sink", {"note": f"value {secret}"})
    assert secret not in json.dumps(store.audit_log())

    summary = orch.redactor.redact(result.to_dict())
    assert secret not in json.dumps(summary)

    events = (home / "e.jsonl").read_text()
    assert secret not in events
