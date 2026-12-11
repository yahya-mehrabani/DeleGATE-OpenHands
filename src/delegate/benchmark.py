"""Benchmarks: reproducible comparison of agents/configurations.

Design rules that keep the numbers honest:

* every trial is recorded, including failures, timeouts and cancellations — a suite
  that only counts successes cannot be trusted;
* success rate comes with a Wilson interval, and sample counts are always reported;
* the exact configuration fingerprint and task-suite version travel with each report;
* latency is reported as a distribution (p50/p90), not just a mean;
* operational eligibility is never derived from these numbers — it is a separate gate.

This module measures; it does not rank agents universally. A result is conditional on
the task suite, model, effort, prompt, runtime and fingerprint it was produced under.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import statistics
import time
from pathlib import Path
from typing import Any

from .evidence import compute_fingerprint
from .strictjson import loads_strict_file
from .tasks import TaskSpec

SUITE_VERSION = 1


def wilson_interval(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a binomial proportion."""
    if n == 0:
        return (0.0, 1.0)
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def _percentile(values: list[float], q: float) -> float:
    if not values:
        return float("inf")
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return ordered[idx]


def build_blind_packet(workers: list[dict[str, Any]], *, seed: str, redact=None) -> dict[str, Any]:
    """Anonymize and deterministically shuffle candidate outputs for blind review.

    The presentation a judge sees contains labels and artifacts only; the mapping from
    label back to worker stays out of it. Shuffling is seeded so a review can be
    reproduced exactly, and sorted first so the order does not depend on input order.
    """
    scrub = redact or (lambda text: text)
    ordered = sorted(workers, key=lambda w: w["worker_id"])
    digest = int(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16], 16)
    random.Random(digest).shuffle(ordered)

    presentation: list[dict[str, Any]] = []
    mapping: dict[str, str] = {}
    for idx, worker in enumerate(ordered):
        label = f"Candidate_{chr(ord('A') + idx)}"
        mapping[label] = worker["worker_id"]
        presentation.append(
            {
                "label": label,
                "outcome": worker.get("outcome"),
                "completion": worker.get("completion", []),
                "checks": [
                    {"name": c.get("name"), "passed": c.get("passed")}
                    for c in worker.get("checks", [])
                ],
                "diff": scrub(str(worker.get("patch_diff", ""))),
            }
        )
    return {"seed": seed, "presentation": presentation, "mapping": mapping}


def run_benchmark_suite(orch, suite: dict[str, Any], *, trials: int = 1) -> dict[str, Any]:
    name = str(suite.get("name", "suite"))
    raw_tasks = suite.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        raise ValueError("suite.tasks must be a non-empty list")
    started = time.time()
    records: list[dict[str, Any]] = []

    for raw in raw_tasks:
        spec = TaskSpec.from_dict(raw)
        for trial in range(trials):
            run = orch.run_task(spec)
            fingerprint_by_agent = {w.agent_id: w.fingerprint for w in run.workers}
            records.append(
                {
                    "task_id": spec.id,
                    "task_title": spec.title,
                    "trial": trial,
                    "succeeded": run.succeeded,
                    "stage_status": run.stage_status,
                    "workers": [
                        {
                            "agent_id": w.agent_id,
                            "outcome": str(w.outcome),
                            "duration_s": w.duration_s,
                            "cost_usd": w.usage.get("cost_usd", 0.0),
                            "fingerprint": w.fingerprint,
                            "checks": [{"name": c.name, "passed": c.passed} for c in w.checks],
                        }
                        for w in run.workers
                    ],
                    "fingerprints": fingerprint_by_agent,
                }
            )

    report = {
        "suite": name,
        "suite_version": SUITE_VERSION,
        "trials": trials,
        "started_at": started,
        "finished_at": time.time(),
        "environment": {
            "landlock_abi": orch.config.isolation.backend,
            "policy": orch.config.to_dict()["policy"],
        },
        "records": records,
    }
    out_dir = orch.config.home_path / "benchmarks"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{name}-{int(started)}.json"
    path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    report["path"] = str(path)
    orch.store.audit("delegate", "benchmark.run", name, {"records": len(records), "path": str(path)})
    return summarize_reports([report])


def load_reports(directory: Path) -> list[dict[str, Any]]:
    directory = Path(directory)
    if not directory.exists():
        return []
    out = []
    for path in sorted(directory.glob("*.json")):
        try:
            out.append(loads_strict_file(path))
        except (OSError, json.JSONDecodeError):
            continue
    return out


def summarize_reports(reports: list[dict[str, Any]]) -> dict[str, Any]:
    per_agent: dict[str, dict[str, Any]] = {}
    for report in reports:
        for rec in report.get("records", []):
            for worker in rec.get("workers", []):
                agent = worker["agent_id"]
                row = per_agent.setdefault(
                    agent,
                    {
                        "trials": 0,
                        "successes": 0,
                        "durations": [],
                        "costs": [],
                        "outcomes": {},
                        "fingerprints": set(),
                        "suites": set(),
                    },
                )
                row["trials"] += 1
                ok = worker["outcome"] == "succeeded" and rec.get("succeeded")
                row["successes"] += 1 if ok else 0
                row["durations"].append(float(worker.get("duration_s", 0.0)))
                row["costs"].append(float(worker.get("cost_usd", 0.0)))
                row["outcomes"][worker["outcome"]] = row["outcomes"].get(worker["outcome"], 0) + 1
                if worker.get("fingerprint"):
                    row["fingerprints"].add(worker["fingerprint"])
                row["suites"].add(report.get("suite", ""))

    agents: dict[str, Any] = {}
    for agent, row in per_agent.items():
        n = row["trials"]
        lo, hi = wilson_interval(row["successes"], n)
        success_rate = row["successes"] / n if n else 0.0
        total_cost = sum(row["costs"])
        agents[agent] = {
            "trials": n,
            "successes": row["successes"],
            "success_rate": round(success_rate, 4),
            "success_rate_ci95": [round(lo, 4), round(hi, 4)],
            "median_duration_s": round(statistics.median(row["durations"]), 3) if row["durations"] else None,
            "p90_duration_s": round(_percentile(row["durations"], 0.9), 3) if row["durations"] else None,
            "total_cost_usd": round(total_cost, 6),
            "cost_per_success": (
                round(total_cost / row["successes"], 6) if row["successes"] else None
            ),
            "outcomes": row["outcomes"],
            "fingerprints": sorted(row["fingerprints"]),
            "suites": sorted(s for s in row["suites"] if s),
        }
    return {
        "agents": agents,
        "reports": len(reports),
        "records": sum(len(r.get("records", [])) for r in reports),
        "notes": [
            "success rate is task-suite specific; it is not a universal agent ranking",
            "intervals are Wilson 95%; small n gives wide intervals — report n, do not over-claim",
            "fingerprints identify the exact configuration each result was produced under",
        ],
    }


def compare_two(reports: list[dict[str, Any]], agent_a: str, agent_b: str) -> dict[str, Any]:
    """Paired comparison on tasks both agents ran, with an exact sign test."""
    from itertools import combinations

    summary = summarize_reports(reports)
    wins = {"a": 0, "b": 0, "tie": 0}
    for report in reports:
        by_task: dict[tuple[str, int], dict[str, bool]] = {}
        for rec in report.get("records", []):
            key = (rec["task_id"], rec["trial"])
            for worker in rec.get("workers", []):
                if worker["agent_id"] in (agent_a, agent_b):
                    by_task.setdefault(key, {})[worker["agent_id"]] = worker["outcome"] == "succeeded"
        for pair in by_task.values():
            if len(pair) < 2:
                continue
            a, b = pair[agent_a], pair[agent_b]
            if a and not b:
                wins["a"] += 1
            elif b and not a:
                wins["b"] += 1
            else:
                wins["tie"] += 1
    discordant = wins["a"] + wins["b"]
    p_value = 1.0
    if discordant:
        p_value = 2 * min(0.5, sum(math.comb(discordant, k) for k in range(0, min(wins["a"], wins["b"]) + 1)) / (2 ** discordant))
    return {
        "agents": [agent_a, agent_b],
        "wins": wins,
        "discordant_pairs": discordant,
        "sign_test_p": round(min(1.0, p_value), 4),
        "summary": summary,
    }
