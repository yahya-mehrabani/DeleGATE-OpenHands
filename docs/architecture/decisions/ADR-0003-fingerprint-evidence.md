# ADR-0003: Fingerprinted evidence instead of a global "supported" flag

Status: ACCEPTED (D4, D5)

## Context
Agent behaviour depends on the binary version, model alias, effort, permission mode, isolation
profile, kernel and loaded extensions. A boolean "agent X works" goes stale silently and is
indistinguishable from "never tested".

## Decision
Compute a 16-hex-character fingerprint over declared dimensions and store evidence rows keyed by
(agent, check, fingerprint) with level, procedure, payload and TTL. Each check declares the
dimensions it depends on. Dispatch requires current `verified` evidence for every required
check; `declared` is never sufficient.

## Consequences
- A version bump invalidates only the checks that depend on it
  (`test_drift_invalidates_only_dependent_checks`).
- Evidence history is preserved; records are never overwritten.
- Diagnostics must be re-run after a change — that is the intended cost.
