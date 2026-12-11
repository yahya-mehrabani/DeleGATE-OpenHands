# Checkpoint — 2026-12-09: redaction sinks, `env_allow`, evidence payloads

Resumes from `2026-12-09-release-candidate.md`. Branch `feat/delegate-engine-landlock-isolation`.

## What was wrong

Three controls were documented but not wired, and one sink was never redacted:

1. `agents[].env_allow` was parsed, validated and documented as the worker environment contract,
   but no adapter read it. An operator allow-listing a variable got nothing, silently.
2. Diagnostic evidence payloads kept raw worker text (`final_text`, `agent_text`). A worker that
   echoed a registered secret wrote it into the `evidence` table — a durable sink the charter
   covers explicitly. Found by running `diag` + `task run` through the CLI with a registered
   secret and scanning every file under `home` for the value.
3. Onboarded agent profiles stored `diagnostics: report.to_dict()` unredacted, and the generated
   `GUIDANCE.md` was written from agent-reported text unredacted.

## What changed

| File | Change |
|------|--------|
| `agents/base.py` | `apply_env_allow()` — adapter env, then allow-listed host names via `setdefault`, so the sandbox's `HOME`/`PATH`/XDG always win |
| `agents/mock.py`, `agents/opencode.py` | call `apply_env_allow()` when building the plan |
| `evidence.py` | `EvidenceRegistry(store, redactor=...)`; `record()` redacts the payload |
| `orchestration.py` | passes its redactor to the evidence registry |
| `store.py` | `put_agent()` redacts the profile payload |
| `onboarding.py` | redacts the guidance text and the embedded diagnostics report |
| `cli.py` | redacts `diag` and `onboard` output |

## Evidence

- `python3 -m pytest -o addopts="" -q` → **194 passed** (156s).
- CLI end-to-end with `secrets_env: ["MOCK_SECRET"]` and a mock agent that echoes it:
  `diag`, `onboard`, `task run` → the secret appears in **no** file under the data home, and the
  `evidence` and `agents` rows carry `[REDACTED]`.
- Real opencode task re-run after the change: `succeeded`, 83.5s, 15950/513 tokens, cost 0.0,
  isolation `iso-348361adb4612396` verified, exactly one `worker.finished` event. The patch was
  approved (`apr_...`) and applied; `pytest` in the target repo passed afterwards.
- `release-check` → `READY WITH EXPLICIT LIMITATIONS`; `security.network` is the conditional gate
  (R3, documented).

## New regression tests

- `test_worker_environment_is_the_allow_list_only` — a host variable reaches a worker only when
  allow-listed.
- `test_allow_listed_home_cannot_replace_the_sandbox_home` — `HOME` cannot be redirected back to
  the operator's home.
- `test_diagnostics_do_not_retain_a_secret_the_agent_echoes` — evidence payloads are redacted,
  and the registry must be handed the orchestrator's redactor.
- `test_secret_is_redacted_from_artifacts` strengthened: the worker now really receives and echoes
  the secret, and the artifacts must contain `[REDACTED]` rather than merely lacking the value.

## Next

Remaining known limits are unchanged and listed in `docs/release/phase-8-release-readiness.md` §7.
The one open product decision is whether to pursue per-worker read confidentiality (R1); it needs
a kernel feature this host does not offer (unprivileged user namespaces are disabled:
`unshare: write failed /proc/self/uid_map: Operation not permitted`).
