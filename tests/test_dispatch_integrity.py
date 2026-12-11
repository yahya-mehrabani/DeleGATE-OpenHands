"""Duplicate-dispatch prevention, independent authorship, blind review, completion chain."""

from __future__ import annotations

import pytest

from conftest import fix_task, make_config, mock_agent
from delegate.benchmark import build_blind_packet
from delegate.errors import DuplicateDispatch
from delegate.outcomes import COMPLETION_CHAIN, CheckResult, ProcessResult, adjudicate
from delegate.tasks import TaskSpec


def _task(**kw) -> TaskSpec:
    payload = fix_task(["mock-ok"])
    payload.update(kw)
    return TaskSpec.from_dict(payload)


def test_idempotency_key_prevents_a_second_dispatch(seeded):
    first = _task(idempotency_key="client-42")
    seeded.run_task(first)
    with pytest.raises(DuplicateDispatch):
        seeded.run_task(_task(idempotency_key="client-42"))


def test_distinct_idempotency_keys_dispatch_normally(seeded):
    seeded.run_task(_task(idempotency_key="a"))
    seeded.run_task(_task(idempotency_key="b"))


def test_stage_already_running_cannot_be_claimed_again(seeded):
    spec = _task()
    stage_id = spec.stages[0].id
    assert seeded.store.claim_stage(stage_id, spec.id, {}) is True
    assert seeded.store.claim_stage(stage_id, spec.id, {}) is False


def test_review_stage_refuses_its_author(seeded):
    base = fix_task(["mock-ok"])
    impl = {**base["stages"][0], "id": "impl"}
    review = {
        **base["stages"][0],
        "id": "review",
        "prompt": "review it",
        "depends_on": ["impl"],
        "require_independent_author": True,
    }
    payload = {"id": "t-review", "title": "review", "fixture_files": base["fixture_files"],
               "stages": [impl, review]}
    run = seeded.run_task(TaskSpec.from_dict(payload))
    assert run.stage_status["impl"] == "succeeded"
    review_workers = [w for w in run.workers if w.stage_id == "review"]
    assert review_workers, "the stage must still produce a recorded refusal"
    assert review_workers[0].outcome.value == "blocked"
    assert any("independence" in r for r in review_workers[0].reasons)


def test_completion_chain_requires_objective_checks():
    no_checks = adjudicate(ProcessResult(0, None, False, False, events=1), [])
    assert no_checks.outcome.value == "unknown"
    assert not no_checks.verified

    passed = adjudicate(ProcessResult(0, None, False, False, events=1), [CheckResult("t", True)])
    assert passed.verified
    assert set(COMPLETION_CHAIN) <= set(passed.completion)


def test_zero_exit_with_failed_check_is_not_success():
    result = adjudicate(ProcessResult(0, None, False, False, events=1), [CheckResult("t", False, "boom")])
    assert result.outcome.value == "failed"
    assert not result.verified


def test_timed_out_worker_never_verifies():
    result = adjudicate(ProcessResult(None, 9, True, False, events=1), [CheckResult("t", True)])
    assert result.outcome.value == "timed_out"
    assert not result.verified


def test_blind_packet_hides_identity_and_is_reproducible():
    workers = [
        {"worker_id": "w1", "outcome": "succeeded", "checks": [], "patch_diff": "diff one"},
        {"worker_id": "w2", "outcome": "failed", "checks": [], "patch_diff": "diff two"},
    ]
    a = build_blind_packet(workers, seed="task-1")
    b = build_blind_packet(list(reversed(workers)), seed="task-1")
    assert a["presentation"] == b["presentation"], "seed and content decide the order, not input order"
    assert [p["label"] for p in a["presentation"]] == ["Candidate_A", "Candidate_B"]
    assert set(a["mapping"]) == {"Candidate_A", "Candidate_B"}
    assert set(a["mapping"].values()) == {"w1", "w2"}
    blob = str(a["presentation"])
    assert "w1" not in blob and "w2" not in blob


def test_blind_packet_applies_redaction():
    workers = [{"worker_id": "w1", "outcome": "succeeded", "checks": [], "patch_diff": "token=secret-value"}]
    packet = build_blind_packet(workers, seed="s", redact=lambda text: text.replace("secret-value", "[redacted]"))
    assert "secret-value" not in packet["presentation"][0]["diff"]


def test_retry_requires_an_existing_task(seeded):
    from delegate.errors import StoreError

    spec = _task(id="task-retry-missing")
    with pytest.raises(StoreError):
        seeded.run_task(spec, retry=True)


def test_retry_appends_attempts_and_keeps_history(seeded):
    spec = _task(id="task-retry-ok")
    first = seeded.run_task(spec)
    second = seeded.run_task(spec, retry=True)
    assert first.succeeded and second.succeeded
    attempts = seeded.store._all(
        "SELECT id FROM attempts WHERE task_id=? ORDER BY created_at", (spec.id,)
    )
    assert len(attempts) == 2, "a retry adds an attempt instead of overwriting the first"
