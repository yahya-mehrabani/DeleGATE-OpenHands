from __future__ import annotations

from pathlib import Path

from conftest import fix_task, seed_evidence
from delegate.benchmark import load_reports, run_benchmark_suite, summarize_reports, wilson_interval
from delegate.tasks import TaskSpec


def test_wilson_interval_bounds():
    lo, hi = wilson_interval(0, 10)
    assert 0 <= lo <= hi <= 1
    lo, hi = wilson_interval(10, 10)
    assert lo < 1.0 and hi == 1.0
    assert wilson_interval(0, 0) == (0.0, 1.0)


def test_summarize_reports_counts_failures_and_uncertainty():
    reports = [
        {
            "suite": "s",
            "records": [
                {"task_id": "t", "trial": 0, "succeeded": True,
                 "workers": [{"agent_id": "a", "outcome": "succeeded", "duration_s": 1.0,
                              "cost_usd": 0.0, "fingerprint": "f1"}]},
                {"task_id": "t", "trial": 1, "succeeded": False,
                 "workers": [{"agent_id": "a", "outcome": "failed", "duration_s": 3.0,
                              "cost_usd": 0.0, "fingerprint": "f1"}]},
            ],
        }
    ]
    summary = summarize_reports(reports)
    row = summary["agents"]["a"]
    assert row["trials"] == 2 and row["successes"] == 1
    assert row["success_rate"] == 0.5
    assert row["outcomes"] == {"succeeded": 1, "failed": 1}
    lo, hi = row["success_rate_ci95"]
    assert lo < 0.5 < hi


def test_benchmark_suite_runs_and_persists(seeded, tmp_path: Path):
    suite = {"name": "mock-suite", "tasks": [fix_task(["mock-ok"]), fix_task(["mock-lie"])]}
    summary = run_benchmark_suite(seeded, suite, trials=1)
    assert summary["records"] == 2
    assert summary["agents"]["mock-ok"]["success_rate"] == 1.0
    assert summary["agents"]["mock-lie"]["success_rate"] == 0.0
    reports = load_reports(seeded.config.home_path / "benchmarks")
    assert len(reports) == 1
    assert reports[0]["suite"] == "mock-suite"
    assert reports[0]["records"][0]["fingerprints"]


def test_report_records_are_conditioned_on_fingerprint(seeded):
    suite = {"name": "fp-suite", "tasks": [fix_task(["mock-ok"])]}
    summary = run_benchmark_suite(seeded, suite, trials=1)
    assert summary["agents"]["mock-ok"]["fingerprints"]
    assert summary["notes"]
