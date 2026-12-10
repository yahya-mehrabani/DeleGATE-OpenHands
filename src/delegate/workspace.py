"""Workspace provisioning and artifact capture.

Isolation of the *repository* is not security (charter rule 3) — it prevents workers
from stepping on each other and keeps the source tree pristine. The security boundary
is the isolation envelope in :mod:`delegate.isolation`.

A workspace is either a fresh ``git worktree`` of the task repository or a plain
materialised directory for fixtures. Each worker gets its own worktree, its own
branch name, and its own state directory, so two workers of the same agent never
share mutable state.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .errors import WorkspaceError

DEFAULT_EXCLUDES = (".git",)


@dataclass
class Workspace:
    path: Path
    mode: str  # "worktree" | "copy"
    branch: str = ""
    base_repo: Path | None = None
    state_dir: Path | None = None

    def cleanup(self) -> None:
        if self.mode == "worktree" and self.base_repo is not None:
            subprocess.run(
                ["git", "-C", str(self.base_repo), "worktree", "remove", "--force", str(self.path)],
                capture_output=True,
                text=True,
            )
        if self.path.exists():
            shutil.rmtree(self.path, ignore_errors=True)
        if self.state_dir and self.state_dir.exists():
            shutil.rmtree(self.state_dir, ignore_errors=True)


def _git(*args: str, cwd: Path | None = None) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(cwd) if cwd else None, capture_output=True, text=True
    )
    if proc.returncode != 0:
        raise WorkspaceError(f"git {' '.join(args)} failed: {proc.stderr.strip()[:400]}")
    return proc.stdout


def is_git_repo(path: Path) -> bool:
    try:
        _git("rev-parse", "--git-dir", cwd=path)
        return True
    except WorkspaceError:
        return False


class WorkspaceProvisioner:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def provision(
        self,
        *,
        worker_id: str,
        source_repo: Path | None = None,
        fixture_files: dict[str, str] | None = None,
        state_root: Path | None = None,
    ) -> Workspace:
        path = self.root / worker_id / "repo"
        state_dir = (state_root or self.root) / worker_id / "state"
        path.parent.mkdir(parents=True, exist_ok=True)
        state_dir.mkdir(parents=True, exist_ok=True)

        if source_repo is not None:
            source_repo = Path(source_repo).resolve()
            if not is_git_repo(source_repo):
                raise WorkspaceError(f"source repo is not a git repository: {source_repo}")
            branch = f"delegate/{worker_id}"
            # A detached worktree at HEAD is enough: workers never push, and the
            # orchestrator captures a patch rather than committing on their behalf.
            _git("worktree", "add", "--detach", str(path), "HEAD", cwd=source_repo)
            return Workspace(path=path, mode="worktree", branch=branch, base_repo=source_repo, state_dir=state_dir)

        path.mkdir(parents=True, exist_ok=True)
        for rel, content in (fixture_files or {}).items():
            target = (path / rel).resolve()
            if not str(target).startswith(str(path.resolve())):
                raise WorkspaceError(f"fixture path escapes workspace: {rel}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return Workspace(path=path, mode="copy", state_dir=state_dir)


@dataclass
class Patch:
    ok: bool
    diff: str
    files_changed: list[str]
    untracked: list[str]
    detail: str = ""


def capture_patch(workspace: Path, *, max_bytes: int = 2_000_000) -> Patch:
    """Capture what a worker changed, as an untrusted artifact.

    Binary diffs are refused rather than truncated: a truncated patch that is applied
    later would silently corrupt the tree.
    """
    if not is_git_repo(workspace):
        files = sorted(
            str(p.relative_to(workspace)) for p in workspace.rglob("*") if p.is_file()
        )
        return Patch(True, "", files, files, "non-git workspace: file list only")

    # `git diff HEAD` covers staged *and* unstaged edits: a worker that runs `git add`
    # must not be able to hide its changes from patch capture.
    try:
        diff = _git("diff", "HEAD", "--no-color", "--no-ext-diff", "--binary", cwd=workspace)
        names = _git("diff", "HEAD", "--name-only", cwd=workspace)
    except WorkspaceError:  # repository without commits
        diff = _git("diff", "--no-color", "--no-ext-diff", "--binary", cwd=workspace)
        names = _git("diff", "--name-only", cwd=workspace)
    if "GIT binary patch" in diff:
        return Patch(False, "", [], [], "binary changes are not accepted as artifacts")
    if len(diff.encode()) > max_bytes:
        return Patch(False, "", [], [], f"diff exceeds {max_bytes} bytes")

    changed = [line.split()[-1] for line in names.splitlines() if line.strip()]
    untracked = [
        line
        for line in _git("ls-files", "--others", "--exclude-standard", cwd=workspace).splitlines()
        if line.strip()
    ]
    return Patch(True, diff, changed, untracked)


def apply_patch(repo: Path, diff: str, *, check_only: bool = True) -> tuple[bool, str]:
    """Validate (and optionally apply) a captured patch.

    ``--check`` first so a conflicting patch can never half-apply.
    """
    args = ["apply", "--whitespace=nowarn"] + (["--check"] if check_only else []) + ["-"]
    proc = subprocess.run(["git", *args], cwd=str(repo), input=diff, capture_output=True, text=True)
    return proc.returncode == 0, (proc.stderr or proc.stdout).strip()[:1000]
