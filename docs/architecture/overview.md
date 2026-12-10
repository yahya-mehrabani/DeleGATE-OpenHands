# Architecture overview

DeleGATE is a local, single-user delegation engine. It turns a task into isolated worker
processes running real coding agents, decides success from objective evidence, and records
everything needed to audit or reproduce the decision.

```
task.json ──▶ Orchestrator ──▶ policy (pure, deterministic) ──▶ workspace ──▶ isolation ──▶ agent process
                   │                                                │              │
                   ├── stage DAG (topological, cycle-checked)        │              └── Landlock + rlimits
                   ├── selector (pin > rules > off-by-default model) │
                   ├── evidence registry (fingerprinted)  ◀──────────┘ artifacts, patch, logs, usage
                   └── store (SQLite: tasks, attempts, evidence, events, audit, usage, kv)
```

## Design commitments

1. **Policy is a pure function.** `delegate.policy.PolicyEngine.evaluate(PolicyRequest) -> PolicyDecision`
   has no I/O. It is called after selection and again immediately before spawn, so a selector
   or an LLM can never widen permissions (C6).
2. **Isolation is a kernel boundary, applied by a separate process.** `ProcessSupervisor` builds an
   `IsolationProfile`, serialises it into the child environment and executes
   `python -m delegate.isolation.enter`, which applies Landlock/rlimits and then `execve`s the
   agent. If the profile is missing or the enforcement call fails, the launcher exits 127 with
   `DELEGATE_ISOLATION_FAILED` on stderr; the supervisor turns that into `blocked` (C4/C5).
   A separate launcher is used because applying Landlock from a `preexec_fn` in a
   multi-threaded parent can deadlock between `fork()` and `exec()`.
3. **Unknown is not success.** Outcomes are `succeeded | failed | blocked | partial | cancelled |
   timed_out | unknown`. `succeeded` requires (a) a clean terminal state, (b) the adapter
   reporting completion, and (c) every mandatory validation check passing (C10).
4. **Evidence, not reputation.** Each agent has a configuration fingerprint; diagnostics record
   `verified`/`contradicted`/`unknown` per capability with a procedure and a timestamp. Dispatch
   is refused when required evidence is missing, stale, expired or contradicted (C7/C8).
5. **Everything is auditable.** Events (JSONL + SQLite), attempts, artifacts, usage and an
   append-only audit log share correlation IDs `(task, stage, attempt, worker, agent, runtime,
   workspace, isolation)`.

## Module map

| Module | Responsibility |
|--------|----------------|
| `config.py` | Strict schema-validated configuration, safe defaults, path layout |
| `tasks.py` | Task/stage model, DAG validation, cycle detection, validation specs |
| `policy.py` | Deterministic authorization: isolation, evidence, network, effects, budget, concurrency |
| `evidence.py` | Fingerprints, levels, staleness/invalidations, registry queries |
| `orchestration.py` | Stage scheduling, worker dispatch, adjudication, artifacts, recovery |
| `runtime/process.py` | Spawn, stream, bound output, timeout, cancel, process-group kill, reaping |
| `isolation/base.py` | Landlock profile construction, canary verification, rlimits |
| `isolation/enter.py` | Fail-closed exec launcher (the only place enforcement happens) |
| `workspace.py` | Git worktrees or fixture dirs, patch capture (`git diff HEAD`), patch apply |
| `agents/` | Adapter contract, mock adapter (deterministic scenarios), opencode adapter, registry |
| `diagnostics.py` | Capability probes with timeouts, evidence recording, audit |
| `selection.py` | Eligibility, pins, `eligible`/`cheapest`/`fastest`, optional model selector |
| `benchmark.py` | Trial runner, Wilson intervals, per-fingerprint reports |
| `onboarding.py` | Propose guidance, guard against authority changes, drift detection |
| `release.py` | Release-readiness gates computed from real state |
| `store.py` | SQLite persistence (WAL), events, audit, usage, kv |
| `redact.py` | Secret redaction (values, fragments, known key shapes) |
| `cli.py` | Operator interface |

## What DeleGATE deliberately does not do

- It does not implement a sandbox: it requires Landlock (or a future backend) and refuses to run
  without it.
- It does not auto-merge patches. `delegate accept --apply` is an explicit human step.
- It does not pick agents by popularity; ranking comes only from benchmarked, fingerprinted data.
