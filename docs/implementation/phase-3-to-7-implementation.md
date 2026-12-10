# Implementation report (Phases 3–7)

A single report because the phases share one codebase; each section states what exists, what it
proves, and what it does not.

## Phase 3 — Execution baseline and isolation foundation

**Built**

- `runtime/process.py`: `SpawnSpec`/`ProcessSupervisor`. Argument arrays, explicit environment,
  separate stdout/stderr readers with a bounded buffer, line retention for parsing, `SIGTERM` →
  `SIGKILL` on the process **group**, orphan sweep, `orphans_killed`, `isolation_failed` detection.
- `isolation/base.py`: `IsolationProfile`, `profile_for`, Landlock ruleset construction via ctypes,
  rlimits, `python_read_paths()`, `verify_profile()` with five canaries.
- `isolation/enter.py`: fail-closed exec launcher (`DELEGATE_ISOLATION_FAILED`, exit 127).
- `workspace.py`: `git worktree` per worker (or a fixture tree), `git diff HEAD` capture,
  binary-diff refusal, `git apply --check` before apply, idempotent cleanup.
- `agents/base.py`, `agents/mock.py` (+ `mock_worker.py`), `agents/registry.py`:
  adapter contract and deterministic mock scenarios `ok`, `fail`, `lie`, `hang`, `malformed`,
  `escape`, `secret`, `orphan`.

**Proved** (`tests/test_process.py`, `tests/test_isolation.py`, `tests/test_workspace.py`)

- Isolation is enforced and verified: outside reads denied, outside writes denied, workspace
  writable, system paths readable, port policy enforced (`probe_port_connect` false/true).
- Launcher refuses to run without a profile, and reports enforcement failure explicitly.
- Timeout, cancellation and orphan reaping kill the whole process group.
- Output is bounded without deadlocking (200k lines drained, 1 kB retained).
- A shell metacharacter reaches the program as data, not as a shell operator.

**Not proved**: per-worker CPU accounting (no cgroups here); read confidentiality for
world-readable host files (R1).

## Phase 4 — Diagnostics, capability profiles, evidence

**Built**

- `evidence.py`: dimensions, `compute_fingerprint` (16 hex), levels, `CHECK_DEPENDENCIES`,
  TTL/expiry, `evaluate`, `sweep_drift`, `invalidate_check`, `summary`.
- `diagnostics.py`: `isolation.canary`, `agent.headless`, `agent.structured_output`,
  `agent.permission_enforcement`, `agent.plugin_containment`, `agent.network_policy`,
  `agent.model_identity`, plus optional `agent.cancellation`. Each probe runs in a disposable
  isolated workspace and records a level, payload and procedure.
- `delegate agents` shows, per agent, `unknown (not tested)` vs `verified` vs `contradicted` vs
  `stale`.

**Proved** (`tests/test_evidence.py`, `tests/test_diagnostics.py`)

- Missing evidence → `not tested`, `declared` never satisfies the gate, drift invalidates only
  dependent checks, expiry works, `contradicted` blocks, a recorded failure blocks even at
  `verified` level.
- Diagnostics record real evidence rows and audit entries; a failing agent is `contradicted`.

## Phase 5 — Delegation MVP

**Built**

- `tasks.py`: strict task/stage schema, topological order, cycle/duplicate/unknown-dependency
  rejection, `replicas`, `mode`, validation specs.
- `policy.py`: pure `evaluate()` with 16 stable rule ids; evidence, isolation, network, effects,
  unattended, budget, concurrency, permission-mode and agent-enabled checks.
- `orchestration.py`: stage scheduling with dependency-aware worker pools, per-worker workspace
  and state dir, pre-dispatch policy, isolation verification, artifact capture, objective
  adjudication, usage accounting, event/audit logging, crash recovery.
- `validation.py`: `pytest`, `file_contains`, `file_absent`, `python_syntax`, `diff_nonempty`,
  `command` (argv only), path-traversal protection, restored fixture files.
- `cli.py`: `doctor`, `config init`, `agents`, `diag`, `task validate|run`, `events`, `accept`,
  `bench`, `onboard`, `recover`, `release-check`.

**Proved** (`tests/test_orchestration.py`, `tests/test_policy.py`, `tests/test_validation.py`,
`tests/test_cli.py`)

- Success requires objective checks; a lying agent is `failed`.
- Two instances of the same agent run concurrently with separate workspaces and artifacts.
- Dependency order is respected; a failed dependency blocks downstream stages.
- Timeout/cancel are reported truthfully; malformed output is counted, not fatal.
- Secrets are redacted in every artifact class; a hostile worker cannot escape.
- Without evidence, dispatch is `blocked` (no silent run).
- Recovery converts orphaned attempts to `unknown` and removes stale workspaces.

**Live evidence**: `opencode` 1.19.6 ran `examples/tasks/fix-calc-opencode.json` end-to-end;
patched `calc.py`, pytest passed, isolation canaries green, usage recorded (`cost_usd: 0.0` for a
free model).

## Phase 6 — Comparison and decision models

**Built**: `benchmark.py` (trials, per-fingerprint records, Wilson intervals, stored reports),
`selection.py` (pin, `eligible`, `cheapest`, `fastest`, optional model selector),
`docs/evaluation/benchmark-methodology.md`.

**Proved**: the harness records failures and uncertainty; the selector never picks an ineligible
candidate; a pin wins; the model selector is off by default.

**Deferred**: no model selector is enabled because there is no held-out evidence it beats rules,
and enabling one would also require sending metadata to an external service (T6.3, D8).

## Phase 7 — Onboarding, guidance, drift

**Built**: `onboarding.py` (diagnose → profile → byte-stable guidance proposal → optional
activation), `guidance_apply_guard` (rejects guidance that tries to change authority),
`check_drift` (invalidates affected evidence and audits the event).

**Proved**: guidance is a proposal with no authority; activation requires passing diagnostics;
repeated onboarding of the same fingerprint is idempotent; a model/version change is detected and
invalidates the dependent evidence.
