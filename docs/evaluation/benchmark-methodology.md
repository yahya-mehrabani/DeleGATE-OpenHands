# Benchmark and evaluation methodology

## Separation of concerns

1. **Operational eligibility** (Phase 4 diagnostics): can the agent run headless, under the
   isolation profile, with structured output, with permission enforcement, with no extension
   escape? This is a gate. Failing or untested means the agent cannot be dispatched at all.
2. **Task quality** (this document): among agents that are already eligible, how well do they do
   on the task categories we care about, at what cost and latency?

Quality results never make an ineligible agent eligible, and a fresh quality result never refreshes
stale security evidence (C8).

## Suites

A suite is a JSON file:

```json
{
  "name": "calc-basics",
  "tasks": [
    {"title": "fix add", "fixture_files": {"calc.py": "..."},
     "stages": [{"id": "fix", "agent_ids": ["opencode-free"], "prompt": "...",
                 "validation": [{"name": "pytest", "kind": "pytest"}]}]}
  ]
}
```

Every task carries its own objective checks. No suite may depend on network access, on a shared
mutable directory, or on the operator's home directory.

Task categories intended for a full suite: implementation, debugging, test generation, review,
refactoring, documentation, planning. The repository ships a small mock suite (deterministic, no
model calls) and one real opencode task; the rest is left to operators who can afford the tokens.

## Controls

- **Trials**: `--trials N` repeats each task; results record `task_id` and `trial`.
- **Isolation**: each trial runs in a fresh worktree or fixture tree with its own state HOME.
- **Configuration capture**: every record stores the fingerprint(s) of the agents that ran, so a
  result is never silently attributed to a different version/model.
- **Failure inclusion**: failures, timeouts, cancellations and `blocked` outcomes are recorded with
  their outcome string. Success rates are over *all* trials, not only completed ones.
- **No cherry-picking**: reports are appended to `~/.delegate/benchmarks/<suite>-<ts>.json`; the
  summary is computed from the stored records, not from a filtered view.

## Metrics

| Metric | Definition |
|--------|-----------|
| `success_rate` | succeeded trials / all trials |
| `success_rate_ci95` | Wilson score interval (small samples get wide intervals) |
| `median_duration_s` | median wall-clock of the trial |
| `cost_per_success` | (sum of recorded cost) / max(successes, 1), reported only when cost data exists |
| `outcomes` | histogram of `succeeded/failed/blocked/timed_out/...` |

`cost_usd` is taken from what the adapter reports; if the provider reports nothing, the field stays
absent rather than being estimated.

## Interpreting results

- A 2/2 result is reported as `[0.34, 1.0]`, not as "100%".
- Comparisons are only valid within the same suite version, prompt, permission mode, isolation
  profile, fingerprint and hardware.
- Differences smaller than the interval overlap are not evidence of a difference.
- Selection regret (chosen candidate's success minus the best eligible candidate's) is the number
  that matters for routing; it is recorded in Phase-6 reports when both candidates are measured.

## Guards against gaming

- Hidden checks: the operator may keep some validation entries out of the prompt; the validator
  runs them regardless.
- Fixture files are restored before validation, so an agent cannot "fix" a test by deleting it.
- The `mock-lie` scenario is a permanent regression test for agents that claim success without
  working.
- Blind review for subjective stages: worker outputs are presented without agent names.
