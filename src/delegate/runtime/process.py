"""Process supervision.

One place owns process creation, streaming, deadlines, cancellation, and reaping.
Everything a worker does passes through here, so the properties below hold for every
agent adapter without each adapter re-implementing them:

  * argv arrays only — no shell string ever reaches ``Popen``;
  * environment is an explicit allowlist, never inherited wholesale;
  * the isolation envelope is applied in the child before ``execve``;
  * output is drained continuously with a hard retention cap (no deadlock, no OOM);
  * a deadline and a cancellation event both terminate the whole process *group*;
  * after exit the group is signalled again to reap stragglers, and the count is
    reported so an orphan leak is visible instead of silent.
"""

from __future__ import annotations

import os
import signal
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import json
import sys

from ..isolation.base import IsolationProfile
from ..outcomes import ProcessResult

LineHandler = Callable[[str, str], None]


@dataclass
class SpawnSpec:
    argv: list[str]
    cwd: Path
    env: dict[str, str]
    profile: IsolationProfile
    timeout_s: float = 300.0
    stdout_limit: int = 4_000_000
    stderr_limit: int = 1_000_000
    on_line: LineHandler | None = None
    allow_unverified_isolation: bool = False
    label: str = ""


@dataclass
class SupervisedRun:
    result: ProcessResult
    stdout: str
    stderr: str
    lines: list[tuple[str, str]] = field(default_factory=list)

    @property
    def isolation_failed(self) -> bool:
        return "DELEGATE_ISOLATION_FAILED" in self.stderr


class _Sink:
    """Bounded byte sink that never blocks the child."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.buf = bytearray()
        self.total = 0
        self.truncated = False
        self._lock = threading.Lock()

    def write(self, chunk: bytes) -> None:
        with self._lock:
            self.total += len(chunk)
            room = self.limit - len(self.buf)
            if room > 0:
                self.buf.extend(chunk[:room])
            if len(chunk) > max(room, 0):
                self.truncated = True

    def text(self) -> str:
        with self._lock:
            return self.buf.decode("utf-8", errors="replace")


MAX_LINES = 200_000


def _reader(pipe, sink: _Sink, stream: str, lines: list[tuple[str, str]], on_line: LineHandler | None) -> None:
    """Drain a pipe, retaining a bounded number of lines for protocol parsing."""
    pending = b""
    try:
        while True:
            chunk = pipe.read(65536)
            if not chunk:
                break
            sink.write(chunk)
            pending += chunk
            while b"\n" in pending:
                raw, pending = pending.split(b"\n", 1)
                line = raw.decode("utf-8", errors="replace").rstrip("\r")
                if len(lines) < MAX_LINES:
                    lines.append((stream, line))
                if on_line is not None:
                    on_line(stream, line)
            if len(pending) > 1_000_000:  # pathological single line: drop it
                pending = pending[-65536:]
    except (ValueError, OSError):  # pragma: no cover - pipe closed under us
        pass
    finally:
        if pending and len(lines) < MAX_LINES:
            lines.append((stream, pending.decode("utf-8", errors="replace")))
        try:
            pipe.close()
        except OSError:  # pragma: no cover
            pass


def _kill_group(pgid: int, sig: int) -> bool:
    try:
        os.killpg(pgid, sig)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:  # pragma: no cover
        return False


class ProcessSupervisor:
    """Runs one worker process at a time; safe to share across threads."""

    def __init__(self, cancel_event: threading.Event | None = None) -> None:
        self.cancel_event = cancel_event or threading.Event()

    def run(self, spec: SpawnSpec) -> SupervisedRun:
        import subprocess

        if not spec.allow_unverified_isolation and spec.profile.backend == "none":
            raise RuntimeError("refusing to spawn without an isolation envelope")

        started = time.monotonic()
        # The envelope is applied by a launcher process (see isolation/enter.py) rather
        # than in a fork hook: fork-time Python in a threaded parent can deadlock.
        package_root = str(Path(__file__).resolve().parents[2])
        env = dict(spec.env)
        env["DELEGATE_PROFILE"] = json.dumps(spec.profile.to_json())
        env["PYTHONPATH"] = os.pathsep.join(
            p for p in (package_root, env.get("PYTHONPATH", "")) if p
        )
        argv = [sys.executable, "-m", "delegate.isolation.enter", "--", *spec.argv]
        out_sink, err_sink = _Sink(spec.stdout_limit), _Sink(spec.stderr_limit)
        lines: list[tuple[str, str]] = []
        try:
            proc = subprocess.Popen(  # noqa: S603 - argv array, no shell
                argv,
                cwd=str(spec.cwd),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
            )
        except (OSError, ValueError) as exc:
            return SupervisedRun(
                ProcessResult(None, None, False, False, spawn_error=f"{type(exc).__name__}: {exc}"),
                "",
                "",
                [],
            )

        threads = [
            threading.Thread(target=_reader, args=(proc.stdout, out_sink, "stdout", lines, spec.on_line), daemon=True),
            threading.Thread(target=_reader, args=(proc.stderr, err_sink, "stderr", lines, spec.on_line), daemon=True),
        ]
        for t in threads:
            t.start()

        timed_out = cancelled = False
        deadline = started + spec.timeout_s
        while True:
            if proc.poll() is not None:
                break
            if self.cancel_event.is_set():
                cancelled = True
                self._terminate(proc)
                break
            if time.monotonic() > deadline:
                timed_out = True
                self._terminate(proc)
                break
            time.sleep(0.05)

        rc = proc.poll()
        if rc is None:  # pragma: no cover - terminate always reaps
            rc = proc.wait(timeout=10)
        for t in threads:
            t.join(timeout=10)

        orphans = 0
        if _kill_group(proc.pid, signal.SIGKILL):
            orphans = 1
            # Give the kernel a moment, then confirm the group is gone.
            for _ in range(20):
                if not _kill_group(proc.pid, 0):
                    break
                time.sleep(0.05)

        result = ProcessResult(
            exit_code=None if rc is not None and rc < 0 else rc,
            signal=-rc if rc is not None and rc < 0 else None,
            timed_out=timed_out,
            cancelled=cancelled,
            stdout_truncated=out_sink.truncated,
            stderr_truncated=err_sink.truncated,
            duration_s=round(time.monotonic() - started, 3),
            events=0,
            parse_errors=0,
            orphans_killed=orphans,
        )
        return SupervisedRun(result, out_sink.text(), err_sink.text(), lines)

    @staticmethod
    def _terminate(proc) -> None:
        _kill_group(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001 - escalate to SIGKILL
            pass
        _kill_group(proc.pid, signal.SIGKILL)
        try:
            proc.wait(timeout=10)
        except Exception:  # noqa: BLE001
            pass
