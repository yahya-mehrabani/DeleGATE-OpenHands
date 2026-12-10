# Operator runbook

## I. Mental model

- A **task** is a DAG of **stages**. Each stage names one or more agents and may be replicated.
- Each dispatch creates an **attempt** and a **worker** with its own workspace, state HOME and
  artifact directory.
- Before a worker starts, `policy` must allow it, which requires fresh `verified` **evidence** for
  the agent's exact configuration **fingerprint** and a verified **isolation** profile.
- After it exits, **objective checks** decide the outcome. `succeeded` is the only outcome that
  satisfies a stage.

## II. First run

```bash
python3 -m pip install -e .
delegate config init --path delegate.json --home ~/.delegate
delegate --config delegate.json doctor
```

`doctor` must show `isolation.backend: landlock`, an ABI, and a passing canary suite. If it shows
`backend: none` or failing canaries, stop: unattended dispatch will be refused (correctly).

## III. Onboarding an agent

```bash
delegate --config delegate.json agents                       # what is configured, what is proven
delegate --config delegate.json diag opencode-free           # record capability evidence
delegate --config delegate.json onboard opencode-free        # write a guidance proposal
```

`onboard` writes `~/.delegate/onboarding/<agent>/<fingerprint>/GUIDANCE.md`. Review it; it is a
proposal. `onboard --activate` marks the profile active only if diagnostics passed.

## IV. Running a task

```bash
delegate --config delegate.json task validate my-task.json
delegate --config delegate.json task run my-task.json
delegate --config delegate.json task show <task_id>
delegate --config delegate.json events <task_id>
```

Common refusals and what they mean:

| Message | Meaning | Fix |
|---------|---------|-----|
| `evidence.stale` / `evidence.missing` | the agent's configuration has no current proof | `delegate diag <agent>` |
| `isolation.failed` | the kernel canary failed | `delegate doctor`; do not force a run |
| `network.task_approval_missing` | the agent needs model egress but the task did not approve it | add `network_egress` to `approved_effects` (this is the intended friction) |
| `budget.workers_exhausted` | `budget.max_workers` reached | raise the budget or narrow the task |
| `concurrency.exceeded` | `policy.max_concurrency` reached | wait, or raise it deliberately |

## V. Reviewing and accepting

```bash
ls ~/.delegate/artifacts/<task_id>/<worker_id>/     # prompt, logs, patch, result, meta
delegate --config delegate.json accept <task_id> <worker_id>            # validate only
delegate --config delegate.json accept <task_id> <worker_id> --apply    # apply to the source repo
```

`accept` re-runs `git apply --check` and refuses binary or malformed patches. `--apply` is the only
code-changing operation and it is always a human action.

## VI. Recovery

| Situation | Action |
|-----------|--------|
| Machine crashed mid-run | `delegate recover` → orphaned attempts become `unknown`; stale workspaces removed |
| Worker hung | kill via timeout (automatic) or cancel; the process group is killed and orphanswep runs |
| Store looks inconsistent | back up `~/.delegate/delegate.db` (plus `-wal`, `-shm`), then `delegate recover` |
| Agent binary updated | `delegate agents` shows `stale`; re-run `diag` |
| Disk full | artifacts grow per attempt; prune `~/.delegate/artifacts` by task id (history is in the DB) |

## VII. Diagnostics for DeleGATE itself

```bash
delegate doctor                        # platform, isolation, agents, policy
delegate --config delegate.json release-check   # release gates from live state
python3 -m pytest                      # 130+ tests, ~110 s, offline
```

## VIII. Housekeeping

- State lives in `--home` (default `~/.delegate`). It contains patches and logs — treat it as
  sensitive.
- The event log is append-only JSONL; the SQLite store holds tasks, attempts, evidence, usage and
  audit rows.
- DeleGATE never contacts the network itself except to let an approved agent reach its provider.
