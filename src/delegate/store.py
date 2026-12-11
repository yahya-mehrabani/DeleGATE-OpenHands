"""SQLite persistence.

One file holds tasks, attempts, events, evidence, usage and audit records. Every
payload is JSON so schema evolution does not require migrations for detail fields,
while the columns that are queried or constrained stay typed.

Idempotency: task/attempt/worker ids are client-generated and unique, so a replayed
dispatch is rejected by the primary key instead of silently running twice.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from .errors import StoreError
from .redact import Redactor

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY, created_at REAL NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS stages (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS attempts (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, stage_id TEXT NOT NULL, agent_id TEXT NOT NULL,
  worker_id TEXT NOT NULL, fingerprint TEXT NOT NULL, state TEXT NOT NULL,
  outcome TEXT, payload TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS attempts_worker ON attempts(worker_id);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, task_id TEXT, attempt_id TEXT,
  worker_id TEXT, event TEXT NOT NULL, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, fingerprint TEXT NOT NULL, kind TEXT NOT NULL,
  check_name TEXT NOT NULL, level TEXT NOT NULL, payload TEXT NOT NULL, dimensions TEXT NOT NULL,
  depends_on TEXT NOT NULL, created_at REAL NOT NULL, ttl_hours REAL NOT NULL,
  invalidated_at REAL, invalidated_reason TEXT);
CREATE INDEX IF NOT EXISTS evidence_agent ON evidence(agent_id, check_name);
CREATE TABLE IF NOT EXISTS usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, agent_id TEXT, task_id TEXT,
  attempt_id TEXT, tokens_in INTEGER, tokens_out INTEGER, cost_usd REAL);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, worker_id TEXT NOT NULL,
  patch_sha256 TEXT NOT NULL, operator TEXT NOT NULL, issued_at REAL NOT NULL,
  expires_at REAL NOT NULL, nonce TEXT NOT NULL, signature TEXT NOT NULL,
  identity_verified INTEGER NOT NULL, payload TEXT NOT NULL, consumed_at REAL);
CREATE INDEX IF NOT EXISTS approvals_worker ON approvals(worker_id);
CREATE TABLE IF NOT EXISTS idempotency (
  key TEXT PRIMARY KEY, task_id TEXT NOT NULL, created_at REAL NOT NULL);
"""


class Store:
    def __init__(self, path: str | Path, redactor: Redactor | None = None) -> None:
        self.path = Path(path)
        self.redactor = redactor or Redactor()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.commit()

    # -- helpers ---------------------------------------------------------
    def _exec(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return cur

    def _one(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchone()

    def _all(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, tuple(params)).fetchall())

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- tasks / stages --------------------------------------------------
    def put_task(self, task_id: str, status: str, payload: dict[str, Any]) -> None:
        try:
            self._exec(
                "INSERT INTO tasks(id, created_at, status, payload) VALUES (?,?,?,?)",
                (task_id, time.time(), status, json.dumps(payload)),
            )
        except sqlite3.IntegrityError as exc:
            raise StoreError(f"task {task_id} already exists") from exc

    def update_task(self, task_id: str, status: str, payload: dict[str, Any]) -> None:
        self._exec(
            "UPDATE tasks SET status=?, payload=? WHERE id=?", (status, json.dumps(payload), task_id)
        )

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM tasks WHERE id=?", (task_id,))
        if row is None:
            return None
        out = dict(row)
        out["payload"] = json.loads(out["payload"])
        return out

    def list_tasks(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?", (limit,))
        return [{**dict(r), "payload": json.loads(r["payload"])} for r in rows]

    def put_stage(self, stage_id: str, task_id: str, status: str, payload: dict[str, Any]) -> None:
        self._exec(
            "INSERT OR REPLACE INTO stages(id, task_id, status, payload) VALUES (?,?,?,?)",
            (stage_id, task_id, status, json.dumps(payload)),
        )

    def stages_for(self, task_id: str) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM stages WHERE task_id=?", (task_id,))
        return [{**dict(r), "payload": json.loads(r["payload"])} for r in rows]

    # -- attempts --------------------------------------------------------
    def put_attempt(
        self,
        attempt_id: str,
        *,
        task_id: str,
        stage_id: str,
        agent_id: str,
        worker_id: str,
        fingerprint: str,
        state: str,
        payload: dict[str, Any],
        outcome: str | None = None,
    ) -> None:
        now = time.time()
        try:
            self._exec(
                """INSERT INTO attempts(id, task_id, stage_id, agent_id, worker_id, fingerprint,
                                        state, outcome, payload, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (attempt_id, task_id, stage_id, agent_id, worker_id, fingerprint, state, outcome,
                 json.dumps(self.redactor.redact(payload)), now, now),
            )
        except sqlite3.IntegrityError as exc:
            raise StoreError(f"attempt/worker already dispatched: {attempt_id}/{worker_id}") from exc

    def update_attempt(
        self,
        attempt_id: str,
        *,
        state: str,
        outcome: str | None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        if payload is None:
            self._exec(
                "UPDATE attempts SET state=?, outcome=?, updated_at=? WHERE id=?",
                (state, outcome, time.time(), attempt_id),
            )
        else:
            self._exec(
                "UPDATE attempts SET state=?, outcome=?, payload=?, updated_at=? WHERE id=?",
                (state, outcome, json.dumps(self.redactor.redact(payload)), time.time(), attempt_id),
            )

    def get_attempt(self, attempt_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM attempts WHERE id=?", (attempt_id,))
        if row is None:
            return None
        return {**dict(row), "payload": json.loads(row["payload"])}

    def attempts_for(self, task_id: str) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM attempts WHERE task_id=? ORDER BY created_at", (task_id,))
        return [{**dict(r), "payload": json.loads(r["payload"])} for r in rows]

    def unfinished_attempts(self) -> list[dict[str, Any]]:
        rows = self._all(
            "SELECT * FROM attempts WHERE state NOT IN ('finished') ORDER BY created_at"
        )
        return [{**dict(r), "payload": json.loads(r["payload"])} for r in rows]

    # -- events ----------------------------------------------------------
    def add_event(self, record: dict[str, Any]) -> None:
        corr = record.get("corr", {})
        self._exec(
            "INSERT INTO events(ts, task_id, attempt_id, worker_id, event, payload) VALUES (?,?,?,?,?,?)",
            (
                float(record.get("ts", time.time())),
                corr.get("task_id"),
                corr.get("attempt_id"),
                corr.get("worker_id"),
                str(record.get("event", "")),
                json.dumps(record, sort_keys=True, default=str),
            ),
        )

    def events_for(self, *, task_id: str | None = None, attempt_id: str | None = None, limit: int = 500):
        if task_id:
            rows = self._all(
                "SELECT payload FROM events WHERE task_id=? ORDER BY id LIMIT ?", (task_id, limit)
            )
        elif attempt_id:
            rows = self._all(
                "SELECT payload FROM events WHERE attempt_id=? ORDER BY id LIMIT ?", (attempt_id, limit)
            )
        else:
            rows = self._all("SELECT payload FROM events ORDER BY id DESC LIMIT ?", (limit,))
        return [json.loads(r["payload"]) for r in rows]

    # -- usage -----------------------------------------------------------
    def add_usage(self, *, agent_id: str, task_id: str, attempt_id: str, tokens_in: int,
                  tokens_out: int, cost_usd: float) -> None:
        self._exec(
            "INSERT INTO usage(ts, agent_id, task_id, attempt_id, tokens_in, tokens_out, cost_usd)"
            " VALUES (?,?,?,?,?,?,?)",
            (time.time(), agent_id, task_id, attempt_id, tokens_in, tokens_out, cost_usd),
        )

    def usage_total(self, task_id: str | None = None) -> dict[str, float]:
        if task_id:
            row = self._one(
                "SELECT COALESCE(SUM(cost_usd),0) c, COALESCE(SUM(tokens_in),0) ti,"
                " COALESCE(SUM(tokens_out),0) to_ FROM usage WHERE task_id=?",
                (task_id,),
            )
        else:
            row = self._one(
                "SELECT COALESCE(SUM(cost_usd),0) c, COALESCE(SUM(tokens_in),0) ti,"
                " COALESCE(SUM(tokens_out),0) to_ FROM usage"
            )
        return {"cost_usd": float(row["c"]), "tokens_in": int(row["ti"]), "tokens_out": int(row["to_"])}

    # -- audit -----------------------------------------------------------
    # ---------------------------------------------------------- idempotency
    def claim_idempotency(self, key: str, task_id: str) -> str | None:
        """Claim a key for ``task_id``.

        Returns ``None`` when this caller won the claim, otherwise the task id that
        already owns the key. Winning is decided by the insert, not by a re-read, so
        two processes racing on the same key cannot both be told they won.
        """
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO idempotency(key, task_id, created_at) VALUES (?,?,?)",
                (key, task_id, time.time()),
            )
            self._conn.commit()
            if cur.rowcount == 1:
                return None
            row = self._one("SELECT task_id FROM idempotency WHERE key=?", (key,))
            return row["task_id"] if row else task_id

    def claim_stage(self, stage_id: str, task_id: str, payload: dict[str, Any]) -> bool:
        """Move a stage to ``running`` unless another dispatcher already holds it.

        A stage that is already running belongs to a live dispatch; claiming it again
        would run the same work twice. Finished stages remain re-runnable.
        """
        blob = json.dumps(payload, sort_keys=True, default=str)
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO stages(id, task_id, status, payload) VALUES (?,?,'pending',?)",
                (stage_id, task_id, blob),
            )
            cur = self._conn.execute(
                "UPDATE stages SET status='running', payload=? WHERE id=? AND status!='running'",
                (blob, stage_id),
            )
            self._conn.commit()
            return cur.rowcount == 1

    # ------------------------------------------------------------- approvals
    def put_approval(self, receipt: dict[str, Any]) -> None:
        self._exec(
            "INSERT INTO approvals(id, task_id, worker_id, patch_sha256, operator, issued_at,"
            " expires_at, nonce, signature, identity_verified, payload, consumed_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)",
            (
                receipt["approval_id"], receipt["task_id"], receipt["worker_id"],
                receipt["patch_sha256"], receipt["operator"], receipt["issued_at"],
                receipt["expires_at"], receipt["nonce"], receipt["signature"],
                1 if receipt["identity_verified"] else 0, json.dumps(receipt, sort_keys=True),
            ),
        )

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM approvals WHERE id=?", (approval_id,))
        if row is None:
            return None
        return {**dict(row), "payload": json.loads(row["payload"]), "consumed": row["consumed_at"] is not None}

    def consume_approval(self, approval_id: str, *, actor: str) -> bool:
        """Mark a receipt used. Returns False if it was already consumed (replay)."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE approvals SET consumed_at=? WHERE id=? AND consumed_at IS NULL",
                (time.time(), approval_id),
            )
            self._conn.commit()
            if cur.rowcount != 1:
                return False
            self.audit(actor, "approval.consumed", approval_id, {})
            return True

    def approvals_for_worker(self, worker_id: str) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM approvals WHERE worker_id=? ORDER BY issued_at", (worker_id,))
        return [{**dict(r), "payload": json.loads(r["payload"]), "consumed": r["consumed_at"] is not None} for r in rows]

    def audit(self, actor: str, action: str, target: str, detail: dict[str, Any]) -> None:
        self._exec(
            "INSERT INTO audit(ts, actor, action, target, detail) VALUES (?,?,?,?,?)",
            (
                time.time(),
                actor,
                action,
                target,
                json.dumps(self.redactor.redact(detail), sort_keys=True, default=str),
            ),
        )

    def audit_log(self, limit: int = 200) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))
        return [{**dict(r), "detail": json.loads(r["detail"])} for r in rows]

    # -- kv --------------------------------------------------------------
    def kv_set(self, key: str, value: Any) -> None:
        self._exec(
            "INSERT OR REPLACE INTO kv(key, value) VALUES (?,?)", (key, json.dumps(value, default=str))
        )

    def kv_get(self, key: str, default: Any = None) -> Any:
        row = self._one("SELECT value FROM kv WHERE key=?", (key,))
        return json.loads(row["value"]) if row else default

    def kv_keys(self, prefix: str = "") -> list[str]:
        rows = self._all("SELECT key FROM kv WHERE key LIKE ? ORDER BY key", (prefix + "%",))
        return [r["key"] for r in rows]

    # -- agents (onboarded profiles) -------------------------------------
    def put_agent(self, agent_id: str, payload: dict[str, Any]) -> None:
        self._exec(
            "INSERT OR REPLACE INTO agents(id, payload, updated_at) VALUES (?,?,?)",
            (agent_id, json.dumps(self.redactor.redact(payload), default=str), time.time()),
        )

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM agents WHERE id=?", (agent_id,))
        return {**dict(row), "payload": json.loads(row["payload"])} if row else None

    def list_agents(self) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM agents ORDER BY id")
        return [{**dict(r), "payload": json.loads(r["payload"])} for r in rows]
