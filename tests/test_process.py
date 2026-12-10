from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import pytest

from delegate.isolation.base import Rlimits, backend_available, profile_for, python_read_paths
from delegate.runtime.process import ProcessSupervisor, SpawnSpec

pytestmark = pytest.mark.skipif(
    not backend_available("landlock"), reason="landlock backend unavailable on this host"
)


def profile(ws: Path):
    base = profile_for(
        name="t", backend="landlock", workspace=ws, state_dirs=(ws / "state",),
        read_only_paths=python_read_paths(), network="none",
        rlimits=Rlimits(cpu_seconds=60, memory_mb=512),
    )
    return type(base)(
        name=base.name, backend=base.backend,
        writable_paths=base.writable_paths + ("/dev/null", "/dev/zero", "/dev/urandom", "/dev/tty", "/dev/shm", "/dev/pts"),
        readable_paths=base.readable_paths, network=base.network,
        allowed_ports=base.allowed_ports, rlimits=base.rlimits, version=base.version,
    )


def spec(ws: Path, argv: list[str], **kw) -> SpawnSpec:
    return SpawnSpec(argv=argv, cwd=ws, env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(ws)},
                     profile=profile(ws), **kw)


def test_argv_is_not_shell_interpreted(tmp_path: Path):
    """A metacharacter must reach the program as data, never as a shell operator."""
    run = ProcessSupervisor().run(spec(tmp_path, [sys.executable, "-c", "print('a; echo pwned')"]))
    assert run.result.exit_code == 0
    assert "a; echo pwned" in run.stdout
    assert "pwned\n" not in run.stdout.replace("a; echo pwned", "")


def test_environment_is_exactly_what_was_passed(tmp_path: Path):
    run = ProcessSupervisor().run(
        spec(tmp_path, [sys.executable, "-c", "import os;print(sorted(os.environ))"])
    )
    assert "DELEGATE_PROFILE" not in run.stdout  # popped before exec
    assert "SECRET_SHOULD_NOT_LEAK" not in run.stdout


def test_timeout_terminates_process_group(tmp_path: Path):
    start = time.monotonic()
    run = ProcessSupervisor().run(
        spec(tmp_path, [sys.executable, "-c", "import time; time.sleep(30)"], timeout_s=1.0)
    )
    assert run.result.timed_out is True
    assert time.monotonic() - start < 15


def test_cancellation_terminates_process_group(tmp_path: Path):
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    run = ProcessSupervisor(cancel).run(
        spec(tmp_path, [sys.executable, "-c", "import time; time.sleep(30)"], timeout_s=30)
    )
    assert run.result.cancelled is True


def test_orphaned_child_is_reaped(tmp_path: Path):
    script = (
        "import subprocess, sys, time;"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']);"
        "print(p.pid); sys.exit(0)"
    )
    run = ProcessSupervisor().run(spec(tmp_path, [sys.executable, "-c", script], timeout_s=20))
    assert run.result.exit_code == 0
    pid = int(run.stdout.strip().splitlines()[-1])
    time.sleep(0.3)
    stat = Path(f"/proc/{pid}/stat")
    if stat.exists():
        state = stat.read_text().split(")")[-1].split()[0]
        assert state == "Z", f"orphan is still running (state={state})"
    else:
        assert True  # fully reaped


def test_output_is_bounded_but_drained(tmp_path: Path):
    script = "for i in range(200000): print('x' * 100)"
    run = ProcessSupervisor().run(
        spec(tmp_path, [sys.executable, "-c", script], timeout_s=120, stdout_limit=1000)
    )
    assert run.result.exit_code == 0  # no deadlock
    assert run.result.stdout_truncated is True
    assert len(run.stdout) <= 1000


def test_lines_are_retained_for_protocol_parsing(tmp_path: Path):
    run = ProcessSupervisor().run(spec(tmp_path, [sys.executable, "-c", "print('{\"a\":1}');print('second')"]))
    stdout_lines = [line for stream, line in run.lines if stream == "stdout"]
    assert stdout_lines == ['{"a":1}', "second"]


def test_isolation_failure_is_visible(tmp_path: Path):
    bad = SpawnSpec(
        argv=[sys.executable, "-c", "print('ran')"],
        cwd=tmp_path,
        env={"PATH": "/usr/bin:/bin"},
        profile=type(profile(tmp_path))(name="bad", backend="landlock", writable_paths=("/proc/self/attr/current",),
                                        readable_paths=(), network="none", rlimits=Rlimits()),
    )
    run = ProcessSupervisor().run(bad)
    assert run.result.exit_code == 127
    assert run.isolation_failed
    assert "ran" not in run.stdout


def test_refuses_to_spawn_without_isolation(tmp_path: Path):
    from delegate.isolation.base import IsolationProfile

    with pytest.raises(RuntimeError):
        ProcessSupervisor().run(
            SpawnSpec(
                argv=["/bin/true"],
                cwd=tmp_path,
                env={},
                profile=IsolationProfile(
                    name="none", backend="none", writable_paths=(), readable_paths=()
                ),
            )
        )
