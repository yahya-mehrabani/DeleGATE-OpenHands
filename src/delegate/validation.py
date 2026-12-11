"""Objective validation.

Validation runs *outside* the worker's envelope, in its own sandboxed process, against
the workspace the worker left behind. It never reads the worker's self-assessment, and
it never runs inside a worker's process tree, so a worker cannot influence its own
grade.

Commands are argv arrays; nothing is ever passed to a shell.
"""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .isolation.base import IsolationProfile, Rlimits, python_read_paths
from .outcomes import CheckResult
from .runtime.process import ProcessSupervisor, SpawnSpec
from .tasks import ValidationSpec

VALIDATION_READ_PATHS = python_read_paths()
VALIDATION_DEVICE_PATHS = (
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
    "/dev/tty",
    "/dev/shm",
    "/dev/pts",
)


def _validation_profile(workspace: Path, state_dir: Path) -> IsolationProfile:
    return IsolationProfile(
        name="validation",
        backend="landlock",
        writable_paths=(str(workspace), str(state_dir), *VALIDATION_DEVICE_PATHS),
        readable_paths=VALIDATION_READ_PATHS,
        network="none",
        allowed_ports=(),
        rlimits=Rlimits(cpu_seconds=300, memory_mb=2048, file_size_mb=128),
        version="landlock",
    )


@dataclass
class Validator:
    workspace: Path
    state_dir: Path
    redactor: object | None = None  # Redactor; applied to every detail built from worker output
    results: list[CheckResult] = field(default_factory=list)

    def run(self, spec: ValidationSpec, *, timeout_s: float = 300.0) -> CheckResult:
        ws = self.workspace
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            if spec.kind == "diff_nonempty":
                return self._diff_nonempty(spec)
            if spec.kind == "file_contains":
                return self._file_check(spec, present=True)
            if spec.kind == "file_absent":
                return self._file_check(spec, present=False)
            if spec.kind == "python_syntax":
                return self._command(
                    spec,
                    [sys.executable, "-m", "compileall", "-q", "."],
                    timeout_s,
                )
            if spec.kind == "pytest":
                return self._command(
                    spec,
                    [sys.executable, "-m", "pytest", "-q", *spec.argv],
                    timeout_s,
                )
            if spec.kind == "command":
                if not spec.argv:
                    return CheckResult(spec.name, False, "command validation needs argv", spec.mandatory)
                return self._command(spec, list(spec.argv), timeout_s)
            return CheckResult(spec.name, False, f"unsupported validation kind {spec.kind}", spec.mandatory)
        except OSError as exc:
            return CheckResult(spec.name, False, f"validation error: {exc}", spec.mandatory)

    # -- individual checks ----------------------------------------------
    def _diff_nonempty(self, spec: ValidationSpec) -> CheckResult:
        proc = subprocess.run(
            ["git", "status", "--porcelain"], cwd=str(self.workspace), capture_output=True, text=True
        )
        changed = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        ok = bool(changed)
        return CheckResult(spec.name, ok, "" if ok else "worker produced no changes", spec.mandatory)

    def _file_check(self, spec: ValidationSpec, *, present: bool) -> CheckResult:
        target = (self.workspace / spec.path).resolve()
        if not str(target).startswith(str(self.workspace.resolve())):
            return CheckResult(spec.name, False, "path escapes workspace", spec.mandatory)
        exists = target.exists()
        if present:
            ok = exists and (not spec.expect or spec.expect in target.read_text(errors="replace"))
            detail = "" if ok else f"missing or does not contain expectation: {spec.path}"
        else:
            ok = not exists
            detail = "" if ok else f"forbidden file present: {spec.path}"
        return CheckResult(spec.name, ok, detail, spec.mandatory)

    def _python_path(self) -> str:
        """Module search path for validators: HOME is redirected, so site dirs are explicit."""
        import site

        parts = [str(self.workspace)]
        for path in (*site.getsitepackages(), site.getusersitepackages()):
            if path and path not in parts:
                parts.append(path)
        return os.pathsep.join(parts)

    def _command(self, spec: ValidationSpec, argv: list[str], timeout_s: float) -> CheckResult:
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(self.state_dir),
            "TMPDIR": str(self.state_dir),
            "PYTHONDONTWRITEBYTECODE": "1",
            "LANG": "C.UTF-8",
            "PYTHONPATH": self._python_path(),
        }
        run = ProcessSupervisor().run(
            SpawnSpec(
                argv=argv,
                cwd=self.workspace,
                env=env,
                profile=_validation_profile(self.workspace, self.state_dir),
                timeout_s=timeout_s,
                stdout_limit=200_000,
                stderr_limit=100_000,
                label=spec.name,
            )
        )
        if run.isolation_failed:
            return CheckResult(spec.name, False, "validation sandbox failed to start", spec.mandatory)
        if run.result.timed_out:
            return CheckResult(spec.name, False, "validation timed out", spec.mandatory)
        ok = run.result.exit_code == 0
        tail = (run.stdout or "").strip().splitlines()[-8:]
        detail = "" if ok else " | ".join(tail)[:800] or f"exit {run.result.exit_code}"
        if not ok and self.redactor is not None:
            detail = self.redactor.redact_text(detail)
        return CheckResult(spec.name, ok, detail, spec.mandatory)

    def run_all(self, specs: tuple[ValidationSpec, ...], *, timeout_s: float = 300.0) -> list[CheckResult]:
        self.results = [self.run(s, timeout_s=timeout_s) for s in specs]
        return self.results
