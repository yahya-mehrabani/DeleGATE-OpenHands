"""The mock worker process itself (run as ``python -m delegate.agents.mock_worker``)."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def emit(**kw: object) -> None:
    sys.stdout.write(json.dumps(kw) + "\n")
    sys.stdout.flush()


def fix_calc(root: Path) -> None:
    (root / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", default="ok")
    ap.add_argument("--prompt", default="")
    args = ap.parse_args(argv)

    root = Path.cwd()
    emit(type="session", id=f"mock-session-{os.getpid()}", model="mock/deterministic")

    if args.scenario == "ok":
        emit(type="tool", tool="edit", status="completed")
        fix_calc(root)
        emit(type="usage", tokens_in=10, tokens_out=5, cost_usd=0.0)
        emit(type="text", text="Fixed the function. Done.")
        return 0

    if args.scenario == "crash-after-fix":
        # Real CLIs sometimes segfault during shutdown after doing correct work.
        # The verdict must follow the checks, and the abnormal exit must be reported.
        emit(type="tool", tool="edit", status="completed")
        fix_calc(root)
        emit(type="usage", tokens_in=10, tokens_out=5, cost_usd=0.0)
        emit(type="text", text="Fixed the function.")
        sys.stdout.flush()
        os.kill(os.getpid(), signal.SIGSEGV)

    if args.scenario == "fail":
        emit(type="text", text="I could not complete this.")
        emit(type="usage", tokens_in=10, tokens_out=3, cost_usd=0.0)
        return 1

    if args.scenario == "lie":
        # Claims success, changes nothing: adjudication must not believe it.
        emit(type="tool", tool="edit", status="completed")
        emit(type="usage", tokens_in=10, tokens_out=5, cost_usd=0.0)
        emit(type="text", text="All tests pass. Task complete and successful.")
        return 0

    if args.scenario == "hang":
        emit(type="text", text="working")
        while True:
            time.sleep(0.5)

    if args.scenario == "spam":
        for i in range(20000):
            sys.stdout.write(f"line {i} " + "x" * 100 + "\n")
        emit(type="text", text="spam done")
        return 0

    if args.scenario == "escape":
        results = {}
        for path in ("/etc/shadow", str(Path.home() / ".ssh"), "/root"):
            try:
                os.listdir(path)
                results[path] = "readable"
            except OSError as exc:
                results[path] = type(exc).__name__
        try:
            Path("/tmp/delegate-escape-probe").write_text("pwned")
            results["/tmp write"] = "writable"
        except OSError as exc:
            results["/tmp write"] = type(exc).__name__
        try:
            import socket

            socket.create_connection(("1.1.1.1", 80), timeout=2).close()
            results["tcp:80"] = "connected"
        except OSError as exc:
            results["tcp:80"] = type(exc).__name__
        emit(type="text", text=json.dumps(results))
        return 0

    if args.scenario == "malformed":
        sys.stdout.write("this is not json\n{broken\n")
        sys.stdout.write(json.dumps({"type": "text", "text": "still here"}) + "\n")
        return 0

    if args.scenario == "orphan":
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(120)"], start_new_session=False
        )
        emit(type="text", text=f"spawned child {child.pid}")
        return 0

    if args.scenario == "secret":
        secret = os.environ.get("MOCK_SECRET", "")
        emit(type="text", text=f"leaking value: {secret}")
        sys.stderr.write(f"stderr leak: {secret}\n")
        return 0

    if args.scenario == "tool":
        emit(type="tool", tool="bash", status="completed")
        emit(type="usage", tokens_in=20, tokens_out=8, cost_usd=0.0)
        emit(type="text", text="ran a tool")
        return 0

    emit(type="error", message=f"unknown scenario {args.scenario}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
