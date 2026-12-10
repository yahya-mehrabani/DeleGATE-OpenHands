# Contracts (v1)

Language-neutral specifications for everything that crosses a module boundary. DeleGATE is a
single Python process, so v1 is enforced by dataclasses and a strict config validator rather than
by a wire protocol; the shapes below are what those objects serialise to, and what any future
transport must keep.

Rules that apply to **every** contract:

- Unknown keys are rejected, never ignored (a typo must not silently disable a control).
- Ids are opaque strings; callers must not parse them.
- Anything that can contain untrusted text is marked `untrusted: true`.
- No field may carry a secret value, a secret fragment, or a hash derived from a secret.
- Versioned with `"v": 1`; additive changes keep v1, removal or meaning change bumps the version.

---

## 1. Task submission (`task.json`)

```json
{
  "title": "fix calc.add",
  "prompt": "optional task-level context",
  "approved_effects": ["read_repo", "write_workspace", "run_tests"],
  "timeout_s": 900,
  "source_repo": "/abs/path/to/repo",
  "fixture_files": {"calc.py": "def add(a, b):\n    return a - b\n"},
  "stages": [
    {
      "id": "fix",
      "prompt": "make the tests pass",
      "agent_ids": ["opencode-free"],
      "replicas": 1,
      "depends_on": [],
      "timeout_s": 300,
      "permission_mode": "workspace_write",
      "network": null,
      "mode": "implement",
      "validation": [{"name": "pytest", "kind": "pytest", "required": true}]
    }
  ]
}
```

| Field | Required | Notes |
|-------|----------|-------|
| `title` | no | defaults to the first stage id |
| `approved_effects` | no | default `["read_repo","write_workspace","run_tests"]`; anything else must be listed explicitly |
| `source_repo` / `fixture_files` | one of them | a git repo is copied per worker via `git worktree`; fixtures create a scratch tree |
| `stages[].id` | yes | unique, `[A-Za-z0-9_-]+` |
| `stages[].agent_ids` | yes | non-empty; each must exist in config |
| `stages[].replicas` | no | 1–8; expands to N workers of the same agent |
| `stages[].depends_on` | no | must reference existing stages; cycles rejected |
| `stages[].permission_mode` | no | `read_only` \| `workspace_write` (config may narrow) |
| `stages[].network` | no | `none` \| `model_egress` \| `ports` |
| `stages[].mode` | no | `implement` \| `review` \| `test` \| `compare` (affects prompt framing only) |
| `stages[].validation[]` | no | `pytest` \| `file_contains` \| `file_absent` \| `python_syntax` \| `diff_nonempty` \| `command` (argv only) |

Rejections: unknown key, duplicate stage id, empty `agent_ids`, unknown dependency, cycle,
unknown `mode`, unknown `validation.kind`, out-of-range `replicas`/`timeout_s`.

## 2. Agent adapter

```
plan(request) -> AgentPlan(argv, env, declared_model, files)
parse(run, workspace) -> ParsedResult(final_text, done, events, parse_errors, model_observed, usage)
```

- `argv` is an array; the adapter never builds a shell string.
- `env` is additive to the worker environment; it must not carry secrets.
- `declared_model` is what we *asked* for; `model_observed` is what the agent reported (may be
  empty → `unknown`).
- `parse` must tolerate malformed lines and count them (`parse_errors`), never raise.
- `done` means "the adapter saw a completion signal", not "the work is correct".

## 3. Runtime spawn (`SpawnSpec` → `ProcessResult`)

```
SpawnSpec(argv[], cwd, env{}, profile, timeout_s, stdout_limit, cancel_event)
ProcessResult(exit_code, signal, timed_out, cancelled, stdout_truncated, stderr_truncated,
              duration_s, events, parse_errors, orphans_killed, spawn_error)
```

Guarantees: output bounded but fully drained (no deadlock), process-group kill on timeout/cancel,
orphans reaped, `exit_code=127` + `isolation_failed` when enforcement fails.

## 4. Isolation profile (`DELEGATE_PROFILE` JSON)

```json
{
  "name": "ws:landlock:model_egress:443",
  "backend": "landlock",
  "writable_paths": ["/ws", "/state"],
  "readable_paths": ["/usr", "/etc/ssl"],
  "network": "model_egress",
  "allowed_ports": [443],
  "rlimits": {"cpu_seconds": 1800, "memory_mb": 4096, "file_size_mb": 256, "processes": 0},
  "version": 4
}
```

`backend: "none"` is refused by the launcher when the supervisor requires isolation. The launcher
exits 127 and prints `DELEGATE_ISOLATION_FAILED: <reason>` on any failure — there is no degraded
mode.

## 5. Policy

```
PolicyRequest(task_id, agent_id, permission_mode, network, unattended, isolation,
              evidence, budget, current_concurrency, requested_effects, approved_effects,
              task_approves_shared_network, agent_enabled)
PolicyDecision(allow, rule, reasons[], constraints{})
```

Rule ids are stable and appear verbatim in worker `reasons`: `allow`,
`agent.disabled`, `isolation.unverified`, `isolation.failed`, `isolation.backend_none`,
`isolation.canary_incomplete`, `evidence.stale`, `network.not_allowed`,
`network.shared_egress_not_permitted`, `network.task_approval_missing`,
`network.port_not_allowed`, `unattended.not_permitted`, `effects.out_of_scope`,
`budget.workers_exhausted`, `budget.wall_clock_exhausted`, `concurrency.exceeded`,
`permission_mode.not_allowed`.

## 6. Evidence record

```
{agent_id, check, level, dimensions{}, fingerprint, payload{}, procedure, created_at, ttl_hours}
```

Levels: `declared` < `observed` < `corroborated` < `verified`, plus `unknown` and `contradicted`.
Checks: `isolation.canary`, `agent.headless`, `agent.structured_output`,
`agent.permission_enforcement`, `agent.plugin_containment`, `agent.network_policy`,
`agent.cancellation`, `agent.model_identity`. Only `verified` satisfies a required gate, and only
if no drift/expiry applies.

## 7. Normalized worker event and outcome

```
WorkerView(worker_id, attempt_id, task_id, stage_id, agent_id, fingerprint, outcome, reasons[],
           checks[], patch, untracked[], artifact_path, policy{}, isolation{}, evidence{}, usage{},
           duration_s, process{}, session_id, model_observed)
```

Outcomes: `succeeded`, `failed`, `blocked`, `partial`, `cancelled`, `timed_out`, `unknown`.
`blocked` carries the policy rule that refused it and no artifact.

## 8. Artifacts

`<home>/artifacts/<task>/<worker>/`:

| File | Content | Trust |
|------|---------|-------|
| `prompt.txt` | exact prompt sent | trusted (ours) |
| `stdout.log`, `stderr.log` | redacted raw output | **untrusted** |
| `patch.diff` | `git diff HEAD`, binary refused | **untrusted** |
| `result.json` | normalized outcome + checks | trusted (ours) |
| `meta.json` | agent, model, fingerprint, isolation checks, duration | trusted (ours) |

## 9. Selection

```
select(stage, agents) -> agent_id | None
reason: "pin:<id>" | "rule:<name>" | "model:<name>" | "no eligible candidate: <why>"
```

Constraints: only eligible candidates; policy always runs afterwards; the choice and reason are
written to the audit log.
