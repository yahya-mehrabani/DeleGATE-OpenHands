from __future__ import annotations

import pytest

from delegate.errors import StoreError
from delegate.store import Store


def test_task_lifecycle(store: Store):
    store.put_task("t1", "running", {"title": "x"})
    store.update_task("t1", "finished", {"title": "x", "ok": True})
    task = store.get_task("t1")
    assert task["status"] == "finished" and task["payload"]["ok"] is True


def test_duplicate_task_is_rejected(store: Store):
    store.put_task("t1", "running", {})
    with pytest.raises(StoreError):
        store.put_task("t1", "running", {})


def test_usage_accumulates(store: Store):
    store.add_usage(agent_id="a", task_id="t", attempt_id="x", tokens_in=10, tokens_out=5, cost_usd=0.5)
    store.add_usage(agent_id="a", task_id="t", attempt_id="y", tokens_in=20, tokens_out=7, cost_usd=0.25)
    total = store.usage_total("t")
    assert total["tokens_in"] == 30 and total["cost_usd"] == pytest.approx(0.75)


def test_kv_roundtrip(store: Store):
    store.kv_set("k", {"a": [1, 2]})
    assert store.kv_get("k") == {"a": [1, 2]}
    assert store.kv_get("missing", "d") == "d"
    assert store.kv_keys("k") == ["k"]


def test_audit_is_append_only_and_readable(store: Store):
    store.audit("op", "act", "target", {"x": 1})
    store.audit("op", "act2", "target", {"x": 2})
    rows = store.audit_log()
    assert [r["action"] for r in rows][:2] == ["act2", "act"]


def test_events_are_queryable_by_task(store: Store):
    store.add_event({"event": "a", "corr": {"task_id": "t1"}})
    store.add_event({"event": "b", "corr": {"task_id": "t2"}})
    events = store.events_for(task_id="t1")
    assert [e["event"] for e in events] == ["a"]
