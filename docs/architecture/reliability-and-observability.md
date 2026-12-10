# Reliability and observability

## Process supervision

- Argument arrays only; no shell. The child environment is an explicit dict, never an inherited
  copy of the operator's environment.
- stdout/stderr are read on separate threads with a bounded buffer. Full output goes to
  artifacts; lines are retained for protocol parsing; a trailing partial line is flushed at EOF.
- Timeout and cancellation send `SIGTERM` to the **process group** (`start_new_session=True`),
  wait briefly, then `SIGKILL`; after the leader exits the group is swept again so daemons that
  detached from their parent are still reaped.
- `orphans_killed` is reported in `ProcessResult`.

## Timeouts and retries

- Per-stage `timeout_s` (validated, bounded). A timed-out worker is `timed_out`, never `failed`,
  so the cause stays visible.
- Policy `max_attempts` bounds retries; a retry produces a new attempt id. There is no in-place
  retry of a possibly-executed worker.
- Crash recovery (`delegate recover`) marks non-terminal attempts `unknown` and removes stale
  workspace directories. Recovery never re-runs work.

## Backpressure and budget

- Bounded concurrency (`policy.max_concurrency`, default 4) enforced by a thread pool; fan-out is
  refused when it would exceed `budget.max_workers` or the wall-clock budget.
- Usage (`tokens_in`, `tokens_out`, `cost_usd`) is recorded per attempt when the adapter reports
  it and summed per task. Missing data stays missing — DeleGATE never estimates cost.
- `max_total_cost_usd = 0` means "no explicit ceiling"; set a value to enforce one.

## Observability

| Signal | Where |
|--------|-------|
| Structured events | `~/.delegate/logs/events.jsonl` and table `events` (queryable by task) |
| Correlation | `corr{task_id, stage_id, attempt_id, worker_id, agent, runtime, workspace, isolation}` |
| Attempts | table `attempts` (state, outcome, fingerprint, payload) |
| Artifacts | `<home>/artifacts/<task>/<worker>/{prompt.txt, stdout.log, stderr.log, patch.diff, result.json, meta.json}` |
| Usage | table `usage`, plus `delegate events` |
| Audit | table `audit` (config changes, diagnostics, selection, acceptance, recovery) |
| Health | `delegate doctor` (isolation verification, agent resolution, policy snapshot) |

## Failure classification

| Symptom | Classification | Operator action |
|---------|----------------|-----------------|
| `blocked` + `evidence.stale` | agent configuration drifted | `delegate diag <agent>` |
| `blocked` + `isolation.failed` | kernel or canary problem | `delegate doctor`; do not run unattended |
| `blocked` + `network.*` | policy refusal | approve the effect in the task or change config |
| `timed_out` | worker too slow / model hung | raise `timeout_s`, inspect `stdout.log` |
| `succeeded: false` with a clean process | agent did not do the work | inspect `patch.diff` and `result.json` |
| `unknown` | crash during the run | inspect events, re-run, `delegate recover` |
