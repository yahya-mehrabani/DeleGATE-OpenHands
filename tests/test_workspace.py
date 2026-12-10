from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from delegate.errors import WorkspaceError
from delegate.workspace import WorkspaceProvisioner, apply_patch, capture_patch, is_git_repo


def git_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=path, check=True)
    (path / "a.txt").write_text("one\n")
    subprocess.run(["git", "add", "-A"], cwd=path, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=path, check=True)
    return path


def test_worktree_is_isolated_from_the_source_repo(tmp_path: Path):
    repo = git_repo(tmp_path / "src")
    prov = WorkspaceProvisioner(tmp_path / "work")
    ws = prov.provision(worker_id="w1", source_repo=repo)
    assert ws.mode == "worktree"
    (ws.path / "a.txt").write_text("changed\n")
    assert (repo / "a.txt").read_text() == "one\n"
    ws.cleanup()
    assert not ws.path.exists()


def test_two_workers_get_separate_worktrees(tmp_path: Path):
    repo = git_repo(tmp_path / "src")
    prov = WorkspaceProvisioner(tmp_path / "work")
    a = prov.provision(worker_id="w1", source_repo=repo)
    b = prov.provision(worker_id="w2", source_repo=repo)
    assert a.path != b.path
    (a.path / "a.txt").write_text("a\n")
    assert (b.path / "a.txt").read_text() == "one\n"
    a.cleanup()
    b.cleanup()


def test_fixture_workspace_rejects_escaping_paths(tmp_path: Path):
    prov = WorkspaceProvisioner(tmp_path / "work")
    with pytest.raises(WorkspaceError, match="escapes workspace"):
        prov.provision(worker_id="w", fixture_files={"../evil.txt": "x"})


def test_patch_capture_and_apply(tmp_path: Path):
    repo = git_repo(tmp_path / "src")
    prov = WorkspaceProvisioner(tmp_path / "work")
    ws = prov.provision(worker_id="w1", source_repo=repo)
    (ws.path / "a.txt").write_text("two\n")
    patch = capture_patch(ws.path)
    assert patch.ok and patch.diff and "a.txt" in patch.files_changed
    ok, detail = apply_patch(repo, patch.diff, check_only=False)
    assert ok, detail
    assert (repo / "a.txt").read_text() == "two\n"
    ws.cleanup()


def test_conflicting_patch_fails_check(tmp_path: Path):
    repo = git_repo(tmp_path / "src")
    prov = WorkspaceProvisioner(tmp_path / "work")
    ws = prov.provision(worker_id="w1", source_repo=repo)
    (ws.path / "a.txt").write_text("worker\n")
    patch = capture_patch(ws.path)
    (repo / "a.txt").write_text("someone else\n")
    ok, detail = apply_patch(repo, patch.diff, check_only=True)
    assert not ok and detail
    ws.cleanup()


def test_binary_changes_are_refused(tmp_path: Path):
    repo = git_repo(tmp_path / "src")
    prov = WorkspaceProvisioner(tmp_path / "work")
    ws = prov.provision(worker_id="w1", source_repo=repo)
    (ws.path / "blob.bin").write_bytes(b"\x00\x01\x02\x03")
    subprocess.run(["git", "add", "-A"], cwd=ws.path, check=True)
    patch = capture_patch(ws.path)
    assert not patch.ok and "binary" in patch.detail
    ws.cleanup()


def test_non_git_workspace_reports_file_list(tmp_path: Path):
    prov = WorkspaceProvisioner(tmp_path / "work")
    ws = prov.provision(worker_id="w", fixture_files={"x.py": "print(1)\n"})
    assert not is_git_repo(ws.path)
    patch = capture_patch(ws.path)
    assert patch.ok and "x.py" in patch.files_changed
    ws.cleanup()
