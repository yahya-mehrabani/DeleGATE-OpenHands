# Lifecycle and state machines

## Worker

```mermaid
stateDiagram-v2
  [*] --> policy
  policy --> blocked: denied / stale evidence / no isolation
  policy --> provision: allow
  provision --> verify: workspace ready
  verify --> blocked: canary failed
  verify --> spawn: isolation verified
  spawn --> running
  running --> succeeded: exit ok + adapter done + all mandatory checks pass
  running --> partial: checks partly failed
  running --> failed: exit != 0 / no completion / checks failed
  running --> timed_out: deadline exceeded
  running --> cancelled: cancel requested
  running --> unknown: crash or unreconcilable state
  succeeded --> [*]
  partial --> [*]
  failed --> [*]
  timed_out --> [*]
  cancelled --> [*]
  unknown --> [*]
  blocked --> [*]
```

Rules:
- `blocked` is a first-class outcome: refused before any side effect (no workspace is executed,
  no artifact is produced). It is not a failure of the agent.
- `partial` means some mandatory checks failed but the worker produced usable output; it never
  satisfies a stage.
- `unknown` is produced by `delegate recover` for attempts that never reached a terminal state.
  It is never retried automatically.

## Stage

`pending → running → {succeeded, failed, blocked, skipped}`. A stage whose dependency did not
succeed becomes `blocked` without spending a worker (no silent cascade).

## Task

`running → {succeeded, failed, blocked, partial}`. The task succeeds only when every stage
succeeds.

## Evidence

`unknown → declared/observed → corroborated/verified`, or `contradicted`. Records are immutable;
a change of fingerprint or TTL yields a new record and the old one becomes `stale` for that
fingerprint. Security evidence (`isolation.canary`, `agent.plugin_containment`,
`agent.network_policy`) never inherits freshness from task-quality results.
