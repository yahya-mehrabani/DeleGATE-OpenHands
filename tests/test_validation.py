from __future__ import annotations

from pathlib import Path

from delegate.tasks import ValidationSpec
from delegate.validation import Validator


def make_ws(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (ws / "test_calc.py").write_text(
        "from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n", encoding="utf-8"
    )
    return ws


def test_pytest_check_runs_in_the_workspace(tmp_path: Path):
    ws = make_ws(tmp_path)
    result = Validator(ws, tmp_path / "state").run(ValidationSpec(name="pytest", kind="pytest"))
    assert result.passed, result.detail


def test_pytest_failure_is_reported_with_output(tmp_path: Path):
    ws = make_ws(tmp_path)
    (ws / "calc.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    result = Validator(ws, tmp_path / "state").run(ValidationSpec(name="pytest", kind="pytest"))
    assert not result.passed
    assert "assert" in result.detail


def test_file_contains_and_absent(tmp_path: Path):
    ws = make_ws(tmp_path)
    v = Validator(ws, tmp_path / "state")
    assert v.run(ValidationSpec(name="c", kind="file_contains", path="calc.py", expect="return a + b")).passed
    assert not v.run(ValidationSpec(name="c", kind="file_contains", path="calc.py", expect="nope")).passed
    assert v.run(ValidationSpec(name="a", kind="file_absent", path="missing.txt")).passed
    assert not v.run(ValidationSpec(name="a", kind="file_absent", path="calc.py")).passed


def test_path_traversal_is_refused(tmp_path: Path):
    ws = make_ws(tmp_path)
    result = Validator(ws, tmp_path / "state").run(
        ValidationSpec(name="t", kind="file_contains", path="../../etc/passwd", expect="root")
    )
    assert not result.passed
    assert "escapes workspace" in result.detail


def test_python_syntax_check(tmp_path: Path):
    ws = make_ws(tmp_path)
    v = Validator(ws, tmp_path / "state")
    assert v.run(ValidationSpec(name="s", kind="python_syntax")).passed
    (ws / "broken.py").write_text("def f(:\n", encoding="utf-8")
    assert not v.run(ValidationSpec(name="s", kind="python_syntax")).passed


def test_diff_nonempty(tmp_path: Path):
    ws = make_ws(tmp_path)
    result = Validator(ws, tmp_path / "state").run(ValidationSpec(name="d", kind="diff_nonempty"))
    assert not result.passed  # not a git repo, nothing tracked


def test_command_requires_argv(tmp_path: Path):
    ws = make_ws(tmp_path)
    result = Validator(ws, tmp_path / "state").run(ValidationSpec(name="c", kind="command"))
    assert not result.passed and "argv" in result.detail


def test_unknown_kind_is_reported(tmp_path: Path):
    ws = make_ws(tmp_path)
    spec = ValidationSpec(name="x", kind="pytest")
    object.__setattr__(spec, "kind", "mystery")
    result = Validator(ws, tmp_path / "state").run(spec)
    assert not result.passed and "unsupported" in result.detail
