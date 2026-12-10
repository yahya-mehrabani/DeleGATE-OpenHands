# ADR-0002: Landlock applied by a dedicated exec launcher

Status: ACCEPTED (D2, D3)

## Context
Unattended coding agents need a kernel-enforced filesystem and network boundary that works
unprivileged. Each candidate mechanism was probed on the target host:

- `bwrap` / `unshare -Ur`: `bwrap` is installed but cannot set up its uid map
  (`setting up uid map: Permission denied`); `unshare -U` succeeds, `unshare -Ur` cannot write
  `/proc/self/uid_map`.
- Docker: no daemon.
- Landlock: `landlock_create_ruleset` works and reports ABI 4 (TCP scoping available).

The supervisor is threaded, so applying Landlock in a `preexec_fn` runs Python between `fork()`
and `exec()` in a process that may hold locks — a known deadlock hazard.

## Decision
`ProcessSupervisor` serialises an `IsolationProfile` into `DELEGATE_PROFILE`, runs
`python -m delegate.isolation.enter -- <argv>` with `start_new_session=True`, and the launcher
applies rlimits, `no_new_privs`, the Landlock ruleset, then `execvpe`s the agent. Any failure
prints `DELEGATE_ISOLATION_FAILED` and exits 127, which the supervisor converts to `blocked`.

## Consequences
- One extra Python process per worker (~30 ms), negligible against agents that run for minutes.
- A single, small, independently tested enforcement point (`tests/test_isolation.py`).
- Profiles are verified by canaries before every dispatch, not only at install time.
