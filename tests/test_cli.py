from __future__ import annotations

import json
from pathlib import Path

from delegate import cli


def test_version_and_help(capsys):
    import pytest

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])
    assert excinfo.value.code == 0


def test_config_init_writes_a_loadable_file(tmp_path: Path, capsys):
    target = tmp_path / "delegate.json"
    assert cli.main(["config", "init", "--path", str(target), "--home", str(tmp_path / "home")]) == 0
    data = json.loads(target.read_text())
    assert data["policy"]["require_isolation"] is True
    assert data["policy"]["allow_unattended"] is False


def test_task_validate_reports_order(tmp_path: Path, capsys):
    task = tmp_path / "task.json"
    task.write_text(json.dumps({"stages": [{"id": "a", "prompt": "p", "agent_ids": ["mock-ok"]}]}))
    assert cli.main(["task", "validate", str(task)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["order"] == ["a"]


def test_task_validate_rejects_cycles(tmp_path: Path, capsys):
    task = tmp_path / "task.json"
    task.write_text(json.dumps({"stages": [
        {"id": "a", "prompt": "p", "agent_ids": ["x"], "depends_on": ["b"]},
        {"id": "b", "prompt": "p", "agent_ids": ["x"], "depends_on": ["a"]},
    ]}))
    assert cli.main(["task", "validate", str(task)]) == 2


def test_doctor_reports_isolation(tmp_path: Path, capsys):
    config = tmp_path / "delegate.json"
    cli.main(["config", "init", "--path", str(config), "--home", str(tmp_path / "home")])
    capsys.readouterr()
    rc = cli.main(["--config", str(config), "doctor"])
    report = json.loads(capsys.readouterr().out)
    assert "isolation" in report and "verification" in report["isolation"]
    assert rc in (0, 2)


def test_accept_refuses_unknown_worker(tmp_path: Path, capsys):
    config = tmp_path / "delegate.json"
    cli.main(["config", "init", "--path", str(config), "--home", str(tmp_path / "home")])
    assert cli.main(["--config", str(config), "accept", "task-x", "worker-x"]) == 2
