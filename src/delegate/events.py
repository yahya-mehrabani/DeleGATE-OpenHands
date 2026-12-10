"""Structured event log.

One JSON object per line. Every record carries a correlation tuple
(task, stage, attempt, worker) plus a monotonic sequence number, and every string is
redacted before it is written. The log is the audit trail of record for a run.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .redact import Redactor


@dataclass(slots=True)
class Correlation:
    task_id: str = ""
    stage_id: str = ""
    attempt_id: str = ""
    worker_id: str = ""
    agent: str = ""
    runtime: str = ""
    workspace: str = ""
    isolation: str = ""
    evaluation: str = ""

    def as_dict(self) -> dict[str, str]:
        from dataclasses import fields

        return {f.name: getattr(self, f.name) for f in fields(self) if getattr(self, f.name)}


@dataclass
class EventLog:
    """Append-only JSONL event sink with redaction and in-memory mirror."""

    path: Path | None = None
    redactor: Redactor = field(default_factory=Redactor)
    records: list[dict[str, Any]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _seq: int = 0
    _fh: Any = None
    sink: Any = None

    def __post_init__(self) -> None:
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = open(self.path, "a", encoding="utf-8")

    def emit(self, event: str, corr: Correlation | None = None, **fields: Any) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            record: dict[str, Any] = {
                "seq": self._seq,
                "ts": round(time.time(), 6),
                "event": event,
            }
            if corr is not None:
                record["corr"] = corr.as_dict()
            record.update(fields)
            record = self.redactor.redact(record)
            self.records.append(record)
            if self._fh is not None:
                self._fh.write(json.dumps(record, sort_keys=True, default=str) + "\n")
                self._fh.flush()
            if self.sink is not None:
                try:
                    self.sink(record)
                except Exception:  # noqa: BLE001 - event persistence must not break a run
                    pass
            return record

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None

    def __enter__(self) -> "EventLog":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def read_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def default_log_dir() -> Path:
    base = os.environ.get("DELEGATE_HOME") or str(Path.home() / ".delegate")
    return Path(base) / "logs"
