"""Selection.

Order of authority: user pin > deterministic rule > optional model selector.

A selector only *recommends* an agent that is already operationally eligible. It
cannot grant permissions, change isolation, pick credentials, approve risky actions, or
override a pin — policy runs again, independently, after selection.

The model-based selector is off unless ``DELEGATE_SELECTOR=model`` and an explicit
command is configured. It sees only non-secret metadata (agent id, model, evidence
levels, measured cost/latency) and falls back to rules on any failure.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable

from .config import AgentConfig, Config
from .errors import DelegateError
from .tasks import StageSpec

RULES = ("eligible", "cheapest", "fastest")


@dataclass
class Candidate:
    agent: AgentConfig
    eligible: bool
    reasons: list[str]
    cost_per_success: float
    median_duration_s: float
    success_rate: float

    def to_dict(self) -> dict:
        return {
            "agent_id": self.agent.id,
            "eligible": self.eligible,
            "reasons": self.reasons,
            "cost_per_success": self.cost_per_success,
            "median_duration_s": self.median_duration_s,
            "success_rate": self.success_rate,
        }


def _metrics_for(orch, agent: AgentConfig) -> dict[str, float]:
    """Read measured metrics from stored benchmark reports, never from a model."""
    from .benchmark import load_reports, summarize_reports

    reports = load_reports(orch.config.home_path / "benchmarks")
    summary = summarize_reports(reports)
    row = summary.get("agents", {}).get(agent.id)
    if not row:
        return {"cost_per_success": float("inf"), "median_duration_s": float("inf"), "success_rate": 0.0}
    return {
        "cost_per_success": row.get("cost_per_success", float("inf")),
        "median_duration_s": row.get("median_duration_s", float("inf")),
        "success_rate": row.get("success_rate", 0.0),
    }


def candidates(orch, agents: list[AgentConfig]) -> list[Candidate]:
    from .orchestration import MOCK_REQUIRED_EVIDENCE, REQUIRED_EVIDENCE

    out: list[Candidate] = []
    for agent in agents:
        dims = orch.agent_dimensions(agent)
        required = MOCK_REQUIRED_EVIDENCE if agent.adapter == "mock" else REQUIRED_EVIDENCE
        status = orch.evidence.evaluate(agent.id, dims, required)
        m = _metrics_for(orch, agent)
        out.append(
            Candidate(
                agent=agent,
                eligible=status.ok,
                reasons=status.reasons,
                cost_per_success=m["cost_per_success"],
                median_duration_s=m["median_duration_s"],
                success_rate=m["success_rate"],
            )
        )
    return out


def rule_select(rule: str, cands: list[Candidate], pinned: str | None = None) -> tuple[str | None, str]:
    if pinned:
        return pinned, f"user pin: {pinned}"
    eligible = [c for c in cands if c.eligible]
    if not eligible:
        return None, "no operationally eligible candidate"
    if rule == "eligible":
        chosen = eligible[0]
        return chosen.agent.id, f"rule eligible: first eligible ({chosen.agent.id})"
    if rule == "cheapest":
        chosen = min(eligible, key=lambda c: (c.cost_per_success, c.agent.id))
        return chosen.agent.id, f"rule cheapest: cost_per_success={chosen.cost_per_success}"
    if rule == "fastest":
        chosen = min(eligible, key=lambda c: (c.median_duration_s, c.agent.id))
        return chosen.agent.id, f"rule fastest: median_duration_s={chosen.median_duration_s}"
    raise ValueError(f"unknown rule {rule!r}; known: {RULES}")


def model_select(orch, cands: list[Candidate], cfg: Config) -> tuple[str | None, str]:
    """Optional, default-off. Any failure falls back to the rule-based baseline."""
    if os.environ.get("DELEGATE_SELECTOR") != "model":
        return rule_select("eligible", cands)
    command = os.environ.get("DELEGATE_SELECTOR_CMD", "")
    if not command or not shutil.which(command.split()[0]):
        return rule_select("eligible", cands)
    payload = {
        "candidates": [c.to_dict() for c in cands if c.eligible],
        "instruction": "Return JSON {\"agent_id\": ...} choosing one eligible candidate.",
    }
    try:
        proc = subprocess.run(
            [*command.split(), json.dumps(payload)],
            capture_output=True,
            text=True,
            timeout=20,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp")},
        )
        choice = json.loads(proc.stdout.strip().splitlines()[-1]).get("agent_id")
        if any(c.agent.id == choice and c.eligible for c in cands):
            return choice, f"model selector: {choice} (rule fallback available)"
        return rule_select("eligible", cands)
    except Exception:  # noqa: BLE001 - a selector failure must never block dispatch
        return rule_select("eligible", cands)


def make_selector(rule: str, orch, cfg: Config) -> Callable[[StageSpec, list[AgentConfig]], str]:
    def _select(stage: StageSpec, agents: list[AgentConfig]) -> str:
        cands = candidates(orch, agents)
        if rule == "model":
            choice, reason = model_select(orch, cands, cfg)
        else:
            choice, reason = rule_select(rule, cands)
        orch.store.audit(
            "delegate",
            "selection",
            stage.id,
            {"rule": rule, "choice": choice, "reason": reason, "candidates": [c.to_dict() for c in cands]},
        )
        if choice is None:
            raise DelegateErrorNoEligible(reason)
        return choice

    return _select


class DelegateErrorNoEligible(DelegateError):
    """Raised when no candidate carries current operational evidence."""
