from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from delegate.isolation.base import (
    IsolationProfile,
    ProbeListener,
    Rlimits,
    backend_available,
    landlock_abi,
    profile_for,
    python_read_paths,
    verify_profile,
)

pytestmark = pytest.mark.skipif(
    not backend_available("landlock"), reason="landlock backend unavailable on this host"
)


def _profile(workspace: Path, network: str = "none", ports: tuple[int, ...] = ()) -> IsolationProfile:
    base = profile_for(
        name="test",
        backend="landlock",
        workspace=workspace,
        state_dirs=(workspace / "state",),
        read_only_paths=python_read_paths(),
        network=network,
        allowed_ports=ports,
        rlimits=Rlimits(cpu_seconds=60, memory_mb=512),
    )
    return IsolationProfile(
        name=base.name,
        backend=base.backend,
        writable_paths=base.writable_paths + ("/dev/null", "/dev/zero", "/dev/urandom", "/dev/tty", "/dev/shm", "/dev/pts"),
        readable_paths=base.readable_paths,
        network=base.network,
        allowed_ports=base.allowed_ports,
        rlimits=base.rlimits,
        version=base.version,
    )


def test_landlock_abi_detected():
    assert landlock_abi() >= 1


def test_canary_passes_for_workspace_profile(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    with ProbeListener() as listener:
        result = verify_profile(_profile(ws), ws, probe_port=listener.port)
    assert result.ok, result.detail
    assert result.checks["outside_read_denied"] is True
    assert result.checks["outside_write_denied"] is True
    assert result.checks["workspace_writable"] is True


def test_port_policy_is_enforced(tmp_path: Path):
    """With no allowed ports, connecting to a listening socket must fail."""
    ws = tmp_path / "ws"
    ws.mkdir()
    with ProbeListener() as listener:
        result = verify_profile(_profile(ws, network="none"), ws, probe_port=listener.port)
    assert result.ok
    assert result.checks["probe_port_connect"] is False


def test_allowed_port_connects(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    with ProbeListener() as listener:
        result = verify_profile(
            _profile(ws, network="ports", ports=(listener.port,)), ws, probe_port=listener.port
        )
    assert result.ok
    assert result.checks["probe_port_connect"] is True


def test_profile_json_roundtrip(tmp_path: Path):
    profile = _profile(tmp_path)
    restored = IsolationProfile.from_json(json.loads(json.dumps(profile.to_json())))
    assert restored.writable_paths == profile.writable_paths
    assert restored.readable_paths == profile.readable_paths
    assert restored.rlimits.memory_mb == profile.rlimits.memory_mb
    assert restored.network == profile.network


def test_launcher_refuses_without_profile(tmp_path: Path):
    """Fail closed: no envelope means no exec."""
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    proc = subprocess.run(
        [sys.executable, "-m", "delegate.isolation.enter", "--", "/bin/echo", "should-not-run"],
        capture_output=True, text=True, env=env, cwd=str(tmp_path),
    )
    assert proc.returncode == 127
    assert "DELEGATE_ISOLATION_FAILED" in proc.stderr
    assert "should-not-run" not in proc.stdout


def test_launcher_reports_enforcement_failure(tmp_path: Path):
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        "DELEGATE_PROFILE": json.dumps({"name": "bad", "backend": "definitely-not-a-backend"}),
    }
    proc = subprocess.run(
        [sys.executable, "-m", "delegate.isolation.enter", "--", "/bin/echo", "nope"],
        capture_output=True, text=True, env=env, cwd=str(tmp_path),
    )
    assert proc.returncode == 127
    assert "DELEGATE_ISOLATION_FAILED" in proc.stderr


def test_python_read_paths_are_absolute():
    for path in python_read_paths():
        assert os.path.isabs(path)
