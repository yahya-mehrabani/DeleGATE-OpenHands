"""Terminal outcomes and adjudication.

Charter rule 10: a worker's output is untrusted; "done", exit code 0, or a terminal
idle state is not proof of success. Adjudication therefore combines three independent
inputs: the supervised process result, the objective validation of what the worker
actually produced, and the integrity of the collected artifacts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Outcome(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    BLOCKED = "blocked"
    PARTIAL = "partial"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    UNKNOWN = "unknown"


TERMINAL_OUTCOMES = frozenset(Outcome)


@dataclass(slots=True)
class ProcessResult:
    """What the supervisor observed about the process, independent of task meaning."""

    exit_code: int | None
    signal: int | None
    timed_out: bool
    cancelled: bool
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    duration_s: float = 0.0
    events: int = 0
    parse_errors: int = 0
    orphans_killed: int = 0
    spawn_error: str | None = None


@dataclass(slots=True)
class CheckResult:
    name: str
    passed: bool
    detail: str = ""
    mandatory: bool = True


#: The conditions that must all hold before a worker result is called successful.
#: Process completion alone is only the first of them.
COMPLETION_CHAIN = (
    "process_started",
    "process_completed",
    "output_parsed",
    "objective_checks_passed",
    "artifact_integrity_ok",
)


@dataclass(slots=True)
class Adjudication:
    outcome: Outcome
    reasons: list[str] = field(default_factory=list)
    checks: list[CheckResult] = field(default_factory=list)
    claimed_success: bool = False
    completion: list[str] = field(default_factory=list)

    @property
    def verified(self) -> bool:
        """True only when every link of the completion chain holds."""
        return set(COMPLETION_CHAIN) <= set(self.completion)

    @property
    def mandatory_failed(self) -> list[CheckResult]:
        return [c for c in self.checks if c.mandatory and not c.passed]


def adjudicate(
    process: ProcessResult,
    checks: list[CheckResult],
    *,
    artifacts_ok: bool = True,
    artifact_detail: str = "",
    claimed_success: bool = False,
) -> Adjudication:
    """Derive a truthful terminal outcome.

    Precedence is deliberate: a transport-level stop (cancel/timeout/spawn failure)
    dominates, then artifact integrity, then mandatory objective checks. A worker's own
    success claim can never upgrade the outcome — it can only be contradicted by it.
    """
    def chain(*, parsed: bool, objective: bool, artifacts: bool) -> list[str]:
        links = ["process_started"]
        if process.exit_code is not None and not process.timed_out and not process.cancelled:
            links.append("process_completed")
        if parsed:
            links.append("output_parsed")
        if objective:
            links.append("objective_checks_passed")
        if artifacts:
            links.append("artifact_integrity_ok")
        return links

    reasons: list[str] = []
    if process.cancelled:
        return Adjudication(Outcome.CANCELLED, ["cancelled by operator"], checks, claimed_success,
                            chain(parsed=False, objective=False, artifacts=False))
    if process.timed_out:
        return Adjudication(Outcome.TIMED_OUT, ["deadline exceeded"], checks, claimed_success,
                            chain(parsed=False, objective=False, artifacts=False))
    if process.spawn_error:
        return Adjudication(Outcome.BLOCKED, [f"spawn failed: {process.spawn_error}"], checks, claimed_success,
                            ["process_started"] if process.exit_code is not None else [])

    if not artifacts_ok:
        reasons.append(artifact_detail or "artifact integrity check failed")
        return Adjudication(Outcome.FAILED, reasons, checks, claimed_success,
                            chain(parsed=False, objective=False, artifacts=False))

    failed = [c for c in checks if c.mandatory and not c.passed]
    optional_failed = [c for c in checks if not c.mandatory and not c.passed]
    if failed:
        reasons.extend(f"{c.name}: {c.detail}" for c in failed)
        if process.exit_code not in (0, None):
            reasons.append(f"exit code {process.exit_code}")
        return Adjudication(Outcome.FAILED, reasons, checks, claimed_success,
                            chain(parsed=bool(process.events), objective=False, artifacts=artifacts_ok))

    if process.exit_code not in (0, None) and not optional_failed:
        return Adjudication(
            Outcome.FAILED, [f"non-zero exit code {process.exit_code}"], checks, claimed_success,
            chain(parsed=bool(process.events), objective=False, artifacts=artifacts_ok),
        )

    if process.parse_errors and process.events == 0:
        return Adjudication(Outcome.UNKNOWN, ["no parsable worker events"], checks, claimed_success,
                            chain(parsed=False, objective=False, artifacts=artifacts_ok))

    if optional_failed:
        reasons.extend(f"{c.name}: {c.detail}" for c in optional_failed)
        return Adjudication(Outcome.PARTIAL, reasons, checks, claimed_success,
                            chain(parsed=True, objective=True, artifacts=artifacts_ok))

    if not checks:
        # Nothing objective was verified: success cannot be asserted.
        return Adjudication(Outcome.UNKNOWN, ["no objective checks were run"], checks, claimed_success,
                            chain(parsed=True, objective=False, artifacts=artifacts_ok))

    reasons.append("all mandatory checks passed")
    return Adjudication(
        Outcome.SUCCEEDED, reasons, checks, claimed_success,
        chain(parsed=True, objective=True, artifacts=artifacts_ok),
    )
