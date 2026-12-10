# ADR-0004: Objective adjudication of worker outcomes

Status: ACCEPTED (D6)

## Context
Agents lie, hallucinate completion, exit 0 without doing anything, or produce plausible but wrong
patches. Treating "done" as success makes the whole system unsound.

## Decision
A worker succeeds only when the process reached a clean terminal state, the adapter observed a
completion event, and every mandatory validation check passed. Otherwise it is `failed`,
`partial`, `timed_out`, `cancelled` or `unknown`. Agent self-report is stored as advisory text.

## Evidence
The `mock-lie` scenario prints "all tests pass" and exits 0 without editing the repository; the
orchestrator reports `failed` because pytest still fails
(`test_agent_claiming_success_without_work_is_failed`).
