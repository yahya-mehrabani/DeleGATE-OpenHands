# ADR-0006: Secrets never enter the worker boundary

Status: ACCEPTED (D9)

## Context
Agents need provider credentials, and they also read, print and paste everything they can reach.

## Decision
- The worker environment is built from an explicit dict; `os.environ` is never inherited.
- Registered secrets are replaced (full value and fragments) in events, stdout/stderr artifacts,
  patch text and `result.json`.
- Known credential shapes (`sk-`, `ghp_`, `AKIA`, ...) are redacted even when not registered.
- Fingerprints, evidence and audit rows never contain secret material or derivatives.

## Verification
`test_secret_is_redacted_from_artifacts` runs a mock worker that prints a synthetic secret and
asserts that neither the full value nor its distinguishing fragment appears in any artifact.
