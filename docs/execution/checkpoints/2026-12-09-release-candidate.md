# Checkpoint — 2026-12-09 (release candidate complete)

Resume instructions: read `docs/execution/master-roadmap.md`, `docs/execution/task-ledger.md`,
`docs/release/phase-8-release-readiness.md`, then `git status` and `python3 -m pytest`.

## State

- All phases 0–8 delivered. Release verdict: **READY WITH EXPLICIT LIMITATIONS**.
- `python3 -m pytest` → 131 passed, exit 0, ~109 s (three consecutive clean runs).
- Live check: `opencode` 1.19.6, fingerprint `5a07a3bdc0fd2393`, task
  `task_1m9dt7zzfpqdx9r` → 1 worker `succeeded` in 90.8 s, pytest check passed, isolation
  canaries all green, usage 16967 in / 639 out / $0.00.
- `delegate release-check --repo-root .` → `READY WITH EXPLICIT LIMITATIONS`
  (network gate `CONDITIONAL` because Landlock cannot filter by host).
- Nothing was committed, tagged, pushed or published.

## Work completed in this session

1. Greenfield implementation under `src/delegate/` (config, tasks, policy, evidence, runtime,
   isolation, agents, workspace, validation, diagnostics, orchestration, selection, benchmark,
   onboarding, release, store, events, redact, cli).
2. Test suite `tests/` — 131 tests, offline, deterministic.
3. Documentation: charter, decision register (D1–D17), architecture + 7 ADRs, contracts,
   phase-1 research audit, benchmark methodology, execution (roadmap, ledger, assumptions,
   checkpoints), implementation report, operations runbook, release readiness, risk register,
   `README.md`, `AGENTS.md`.

## Defects fixed this session (last three found during verification)

1. Guidance document was not byte-stable (timestamp inside the body) → moved to the profile;
   idempotency test now deterministic.
2. Concurrent isolation verification raced on a shared canary scratch directory, producing
   intermittent false `isolation.failed` blocks (reproduced in 2 of 3 full suite runs) → per-agent
   lock + unique scratch dir + unique canary filename + regression test.
3. `doctor` reported a sysctl instead of a measured capability for user namespaces → replaced with
   measured `container_primitives` (which corrected an earlier wrong claim: `bwrap` *is* installed
   but cannot set up its uid map here).

## Next actions if work continues

| Priority | Action |
|----------|--------|
| 1 | Authorize a commit/branch/PR (nothing is committed yet) |
| 2 | Add an adapter for a second real agent (install CLI → `diag` → `onboard`) |
| 3 | Close risk R3 with an egress proxy or host firewall rule |
| 4 | Close risk R4 with a checksum-protected test harness |
| 5 | Add per-worker cgroup accounting on a host that delegates cgroup v2 |
| 6 | Broaden benchmark coverage and revisit the model selector with held-out data (D8) |

## Known environment facts to re-verify on a new host

`delegate doctor` must show `landlock_abi >= 1` and `verification.ok: true`; if not, dispatch is
refused by design and the platform belongs in the unsupported list.
