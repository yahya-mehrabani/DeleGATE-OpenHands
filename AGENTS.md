# AGENTS.md — working notes for agents in this repository

## What this project is

DeleGATE delegates bounded software-engineering work to coding agents (one or more, same or
different families), enforces an isolation boundary around each worker, and decides success from
objective checks. Read `docs/charter.md` and `docs/architecture/overview.md` before changing
anything: the charter constraints (C1–C13) are load-bearing, especially:

- C3 workspace isolation ≠ sandboxing; C4 enforced+verified boundary for unattended runs.
- C5 no silent fallback when isolation is unavailable or a canary fails.
- C6 deterministic policy outranks every LLM/selector/worker claim.
- C7/C8 missing evidence is `unknown`, and only `verified` evidence satisfies a gate.
- C10 worker output is untrusted; exit 0 never means success.
- C12 no secret values, fragments or derivatives in logs, evidence, fingerprints or tombstones.
- C13 the agent must not stage/commit/push/publish/deploy without explicit authorization.

## Build, test, run

```bash
python3 -m pip install -e .          # editable install, console script `delegate`
python3 -m pytest                    # 130+ tests, ~110 s, no network, no model calls
delegate doctor                      # isolation canaries + agent inventory
```

The test suite must stay offline and deterministic. Live-agent checks are manual (see
`examples/tasks/fix-calc-opencode.json`) because they cost tokens and need an authenticated CLI.

## Architecture rules

1. **Policy stays pure.** `delegate/policy.py` performs no I/O. If a rule needs new state, pass it
   in `PolicyRequest` — never import the store, an adapter or an LLM there.
2. **Enforcement lives in one place.** `isolation/enter.py` is the only code that applies the
   Landlock ruleset. It must fail closed (exit 127 + `DELEGATE_ISOLATION_FAILED`).
3. **No shell.** Process invocation uses argument arrays (`SpawnSpec.argv`). Environment is an
   explicit dict; never pass `os.environ` wholesale.
4. **Adapters do not decide.** An adapter builds argv/env, parses output, reports what it observed.
   It may not claim success or bypass policy.
5. **Success is adjudicated.** `outcomes.adjudicate` combines process state, adapter completion and
   mandatory checks. Do not add shortcuts that accept an agent's word.
6. **Evidence is immutable and fingerprinted.** New evidence is a new row; never rewrite history.
   A new dimension must be added to `evidence.DIMENSIONS` and, if relevant, to
   `CHECK_DEPENDENCIES`.
7. **Unknown keys are errors.** Config and task parsers reject unknown keys on purpose.

## Worker environment gotchas (learned the hard way)

- Workers run with an allowlisted `PATH` (`/usr/local/bin:/usr/bin:/bin`). Resolve agent
  executables to an absolute path (`agents.base.resolve_executable`) and grant read/execute on
  their directory (`agents.base.agent_read_paths`), or Landlock fails the `execve` and the worker
  dies with exit 127 or `Permission denied`.
- `opencode` installs into a user prefix, not `/usr/local`:
  `npm install -g --prefix ~/.local --allow-scripts=opencode-ai opencode-ai`. Without
  `--allow-scripts` npm skips the postinstall binary fetch and the CLI cannot start.
- `HOME` decides where Python's user site-packages live. Changing `HOME` in the shell hides
  `pytest` from the validator and every `pytest` check fails for a reason unrelated to the patch.
- `model_egress` agents need `approve_shared_network: true` plus `network_egress` in
  `approved_effects`, or policy blocks the dispatch by design.

## Concurrency and process hygiene

- Worker fan-out is bounded by `policy.max_concurrency`; do not introduce unbounded threads.
- Anything keyed by agent or workspace must be safe for two workers of the same agent running at
  the same time (this bit us once: shared canary scratch files → `isolation.failed`).
- Always kill the process **group** and re-check for orphans after the leader exits.
- `RLIMIT_NPROC` is per-uid; leave `Rlimits.processes` at 0 unless you understand the blast radius.

## Secrets, environment and redaction

- `Redactor` is the single choke point: events, attempt rows, audit rows, artifacts, CLI output
  and blind-review packets all pass through it. Add a new sink, redact it there too.
- The orchestrator owns the redactor and shares it with the store; a `Store` built by hand gets
  a pattern-only redactor, which is why the orchestrator overrides `store.redactor`.
- Operator secrets are registered by name through `secrets_env` (config) and never by value.
  `delegate.cli._registered_secrets` is the only place that reads those values.
- Check details come from validator stdout, which is worker-controlled text. They are redacted
  when built; do not remove that step when adding a validation kind.
- `agents[].env_allow` is the worker environment contract: adapter-set variables win, then
  allow-listed names are copied from the operator's environment. Never let the host `HOME`,
  `PATH` or XDG variables replace the sandbox's.

## Testing conventions

- Real code paths only: no mocks of `policy`, `evidence`, `process` or `isolation`. Seeding
  *data* (e.g. `conftest.seed_evidence`) is fine; stubbing *logic* is not.
- Every security claim in `docs/architecture/security-and-threat-model.md` must map to a named test.
- Adversarial cases belong in the suite: lying worker, hostile worker, malformed stream, orphan
  process, hung process, stale evidence, secret in output, binary patch, path traversal.
- Landlock-dependent tests are skipped automatically when the backend is missing.

## Environment gotchas after a sandbox reset

- `pytest` and the package are user-installed: `python3 -m pip install --user pytest && python3 -m
  pip install --user -e .`. Without `HOME` pointing at the user that owns them, `pytest` is not
  importable.
- `opencode` installs with `npm install -g --prefix ~/.local --allow-scripts=opencode-ai
  opencode-ai`; the global prefix is unwritable and the postinstall script needs the flag.

## Common tasks

| Task | Where |
|------|-------|
| Add an agent adapter | `agents/<name>.py` + register in `agents/registry.py` + diagnostics probe + tests; then `delegate onboard <id>` |
| Add a validation kind | `validation.py` + `tasks.VALIDATION_KINDS` + test |
| Add a policy rule | `policy.py` + stable rule id + test + update `docs/contracts/README.md` §5 |
| Change the isolation profile | `isolation/base.py` + canary expectations + `docs/architecture/security-and-threat-model.md` |
| Change persistence | `store.py` (+ additive migration), then `delegate recover` must still work |

## Things that will get a change rejected

- A "temporary" bypass flag, an env var that skips isolation, or a try/except that turns a failed
  canary into a pass.
- Treating `exit_code == 0` or a parsed "done" as success.
- Logging a secret, a secret fragment, or an env dump.
- Adding a dependency without a licence/security review recorded in `docs/decision-register.md`.
- Copying code from another project without attribution and licence compatibility.
- Editing `docs/charter.md` to make a test pass.
