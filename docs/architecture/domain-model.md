# Domain model

## Entities

| Entity | Identity | Key fields | Invariants |
|--------|----------|------------|-----------|
| Task | `task_<id>` | title, stages, budget, approved effects, deadline | at least one stage; effects default to read/write/run-tests only |
| Stage | `id` within task | prompt, agent_ids, replicas, depends_on, timeout_s, validation[], permission_mode, network | acyclic; dependencies exist |
| Attempt | `att_<id>` | task, stage, agent, worker, fingerprint, state, outcome | one row per dispatch; duplicate id refused |
| Worker | `wrk_<id>` | attempt, agent, workspace, isolation instance | unique workspace per worker |
| Agent | config `id` | adapter, executable, model, permission_mode, network | adapter must be registered |
| Fingerprint | 16 hex chars | sorted dimension dict | deterministic; no secrets |
| Evidence | `(agent, check, fingerprint, ts)` | level, payload, procedure, ttl, scope | append-only; never rewritten |
| IsolationProfile | `name` | writable/readable paths, network, ports, rlimits, backend, version | `backend=none` can never satisfy `require_isolation` |
| Patch | derived | diff, files_changed, untracked, ok | binary diffs refused; size-capped |
| Usage | per attempt | tokens_in/out, cost_usd | summed per task; never invented |
| Event | `seq` | event, corr{}, fields | redacted, append-only |
| AuditRecord | auto | actor, action, target, detail | append-only |

## Fingerprint dimensions

`adapter, executable, executable_digest, agent_version, model, permission_mode, network,
isolation_backend, isolation_abi, isolation_profile, allowed_ports, runtime_version, os,
kernel, extensions, auth_class`

Changing any dimension invalidates only the evidence whose declared dependencies include it
(e.g. `isolation.canary` does not depend on `agent_version`).

## Invariants enforced in code

- `TaskSpec.from_dict` rejects unknown keys, duplicate stage ids, unknown dependencies and
  cycles before anything runs.
- `Store.put_attempt` refuses a duplicate attempt id (idempotency guard).
- `capture_patch` refuses binary hunks and patches over the configured size cap.
- `apply_patch` runs `git apply --check` first; applying is a separate CLI command.
- `recover()` converts non-terminal attempts to `unknown` and deletes stale workspaces.
