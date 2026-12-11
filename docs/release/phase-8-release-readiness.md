# Phase 8 — release readiness

Assessed: 2026-12-09, re-verified 2026-12-11 after the hardening pass. Method: run the product
against the charter, the threat model abuse cases and the definition of a usable system, then
record what was measured. The 2026-12-11 re-verification (live mock and opencode journeys,
178-test suite) is recorded in `docs/evidence/opencode-e2e-validation-2026-12-11.md`.

**Verdict: READY WITH EXPLICIT LIMITATIONS.** Core configuration is safe and usable; several
agents and platforms remain unsupported or unverified and are marked as such. No P0 defect is open.

---

## 1. Verified environment

| Item | Value | How measured |
|------|-------|--------------|
| Platform | `Linux-6.8.0-1055-gke-x86_64-with-glibc2.41` | `delegate doctor` |
| Kernel | 6.8.0-1055-gke | `platform.release()` |
| Python | 3.13.15 | `platform.python_version()` |
| User | `openhands`, `is_root: false` | `os.geteuid()` |
| Isolation backend | `landlock`, ABI **4**, `backend_available: true` | `landlock_create_ruleset` |
| Canaries | workspace_writable ✔, outside_read_denied ✔, outside_write_denied ✔, system_readable ✔, probe_port_connect ✘ (as intended) | `delegate doctor` |
| Container primitives | `unshare -U` rc=0; `unshare -Ur` rc=1 (`/proc/self/uid_map: Operation not permitted`); `bwrap` present but `bwrap --ro-bind / / true` rc=1 (`setting up uid map: Permission denied`); no Docker daemon | `delegate doctor` |
| Agent (real) | `opencode` 1.19.6, resolved `/home/openhands/.local/lib/node_modules/opencode-ai/bin/opencode.exe`, model `opencode/nemotron-3.5-lightning-free`, **no authentication used** | `delegate agents` |
| Agent executable handling | resolved to an absolute path at plan time; its directory is granted read/execute inside the envelope | `agents/base.py::resolve_executable`, `agent_read_paths` |
| Agent (deterministic) | built-in mock adapter, 8 scenarios | `agents/mock.py` |
| Fingerprints | `opencode-free` `e7f2a93ebb01643b` (live run, 2026-12-11), `mock-ok` `6ae8ce5bc6a0e080` | `delegate agents` / task JSON |

## 2. Gate assessment

| Gate | Status | Evidence |
|------|--------|----------|
| Functional acceptance | **PASS** | `python3 -m pytest -q` → **194 passed, exit 0** (2026-12-09); two live opencode tasks `succeeded`, one patch approved and applied, the applied patch verified with `pytest` in the target repo |
| Security / isolation | **PASS** | All 12 abuse cases in the threat model have a passing named test; canaries run before every dispatch; fail-closed launcher verified |
| Reliability / recovery | **PASS** | Timeout, cancel, orphan reaping, malformed output, crash recovery (`recover` → `unknown`) tested |
| Performance / resource bounds | **PASS WITH LIMITS** | Bounded output and concurrency verified; no cgroup accounting (R2) |
| Supply chain / licensing | **PASS** | No third-party runtime dependency and no vendored code; DeleGATE is Apache-2.0. `opencode` is installed separately by the operator and invoked as an external process, never bundled or redistributed, so DeleGATE creates no redistribution obligation for it. Its own licence was **not** reviewed here and is the operator's responsibility. |
| Data lifecycle / privacy | **PASS WITH LIMITS** | Redaction covers every durable sink: events, events mirror, attempts, audit, artifacts, evidence records, agent profiles, guidance, CLI output and review packets. Verified end to end by running `diag`, `onboard` and `task run` against a mock agent that echoes a registered secret: no sink retained the value. State is local; retention is operator-controlled (`~/.delegate`) |
| Packaging / install / rollback | **PASS** | `pip install -e .` verified; console script works; upgrade = reinstall + re-diagnose; uninstall documented |
| Observability / operator docs | **PASS** | `doctor`, events, attempts, usage, audit, artifacts, runbook |
| Usability / first run | **PASS WITH LIMITS** | Mock quickstart runs with no model; real agent needs an authenticated CLI |

## 3. Definition-of-complete checklist

| # | Requirement | Status |
|---|-------------|--------|
| 1 | Documented clean install and safe configuration | PASS |
| 2 | Agents represented through adapters, no vendor semantics in the core | PASS |
| 3 | Agent / model / runtime / workspace / isolation kept distinct | PASS |
| 4 | Deterministic policy refuses unsafe dispatch | PASS |
| 5 | Mock worker and one real agent run through the controlled path | PASS |
| 6 | Two workers concurrently, incl. two instances of the same agent | PASS (`test_two_instances_of_the_same_agent_run_independently`, plus the concurrency regression test) |
| 7 | Structured output, adjudication, timeout/cancel, reaping | PASS |
| 8 | Fingerprinted profiles with provenance, freshness, invalidation | PASS |
| 9 | Manual pinning and explainable rule-based selection without a model | PASS |
| 10 | Intake → stages → dispatch → progress → artifacts → checks → human accept | PASS |
| 11 | Reproducible comparison with limitations and uncertainty | PASS (harness + Wilson intervals); small suites only |
| 12 | Any model selector optional, default-off, cannot bypass policy | PASS (deferred entirely) |
| 13 | Onboarding and guidance-proposal process | PASS |
| 14 | Install/config/usage/troubleshooting/recovery/upgrade/rollback/uninstall docs | PASS |
| 15 | Critical security, data-integrity, reliability tests pass | PASS |
| 16 | Limitations explicit | PASS (this document, README, risk register) |

## 4. Tests actually executed

```
$ python3 -m pytest -q
194 passed, exit 0                       (2026-12-09)

$ delegate --config examples/delegate.opencode.json doctor
landlock_abi 4, verification.ok true, 2 agents resolved

$ delegate --config examples/delegate.opencode.json task run examples/tasks/fix-calc-opencode.json
task_1m9dt7zzfpqdx9r  [fix] opencode-free wrk_1m9dt7zzta7be4q -> succeeded (90.839s)
sentinel: patch_files ["calc.py"], checks [pytest passed], usage 16967 in / 639 out, $0.00,
isolation {"ok": true, "abi": 4}, policy {"rule": "allow"}
```

Not executed: any test against a real credential, a paid model, an external system, or a hostile
third party. No such test would be safe or authorized here.

## 5. Defects found and fixed during verification

| Defect | Symptom | Fix |
|--------|---------|-----|
| Concurrent isolation verification race | two workers of the same agent intermittently `blocked` with `isolation.failed` (canary script vanished) | per-agent verification lock + unique scratch dir + unique canary filename; regression test `test_concurrent_isolation_verification_of_the_same_agent` |
| Guidance not byte-stable | `onboard` reported `guidance_changed: true` on every call because the timestamp was in the body | timestamp moved to the profile; idempotency now deterministic |
| `release-check` had no way to name the repo root | docs referenced `--repo-root` that did not exist | option added and wired |
| `doctor` reported a sysctl instead of a capability | `userns_available: true` while bwrap could not map uids | replaced with measured `container_primitives` (unshare, uid map, bwrap probe) |
| Launcher-in-`preexec_fn` deadlock hazard | observed hang during development | dedicated exec launcher (ADR-0002) |
| `RLIMIT_NPROC` broke unrelated processes | `EAGAIN` on spawn | NPROC only applied when explicitly configured |
| Version probe captured a crash banner | spurious fingerprint drift | semver-strict parse, `package.json` fallback, crash-marker rejection |
| Idempotency claim re-read the row it had just inserted | the first claimant was told it lost the race, so every keyed task was refused | winner decided by `INSERT OR IGNORE` rowcount |
| Agent binary passed as a bare name into an allowlisted `PATH` | `opencode` exited 127 although installed | absolute path resolved at plan time; missing binary raises `AdapterError` |
| Agent binary directory not readable inside the envelope | `execve` failed with `Permission denied` under Landlock | `agent_read_paths()` grants read/execute on the resolved binary's directory |
| Dispatch canary probed a reserved port with no listener | every `model_egress` agent was `blocked` as `isolation.failed` | probe listener binds the worker's reserved port |
| A blocked task could not be re-dispatched | one bad run made the task id unusable | `task run --retry` appends a new attempt, history preserved |
| Signal-terminated workers looked like clean exits | abnormal exits invisible to the operator | `WorkerResult.warnings` + CLI warning line; `process_completed` absent from the chain |
| UDP residual risk existed only in prose | not visible in results | `policy.constraints.udp_egress` recorded on every dispatch |

## 6. Supported matrix

| Agent | Adapter | Status | Evidence |
|-------|---------|--------|----------|
| `opencode` 1.19.6 | `opencode` | **Supported** (Linux, Landlock ABI ≥ 4, `model_egress` with task approval) | fingerprint `e7f2a93ebb01643b`; live run succeeded, patch approved and applied; all diagnostics `verified` except `agent.model_identity` (`unknown`) |
| built-in mock | `mock` | **Supported** (test/demo only) | deterministic scenarios |
| Codex CLI, Claude Code, `agy`, Copilot CLI, Pi, Qoder, Kilo, Qwen Code, Mimo, Vibe, Devin | none | **Unsupported / unknown** | not installed; no adapter; no claim |

| Platform | Status |
|----------|--------|
| Linux with Landlock ABI ≥ 1 (ABI ≥ 4 for TCP scoping) | Supported for dispatch (verified at ABI 4) |
| Linux without Landlock | Starts and diagnoses; **dispatch refused** (`blocked`) |
| WSL2 | Unverified |
| macOS, native Windows | Unsupported for dispatch |

## 7. Known limitations carried into the release

1. Read confidentiality is not provided (R1): the worker can read world-readable host files.
   Redaction protects what the worker *reports*, not what it can read.
2. Allowed ports are reachable on any host (R3); no egress proxy.
3. A worker can weaken tests other than the restored fixture files (R4).
4. No per-worker CPU accounting (R2); rlimits + bounded concurrency only.
5. No model-based selector (deliberate, D8).
6. One real agent validated; the adapter contract for others is unexercised.
7. Benchmark coverage is thin: a mock suite plus one real task.

## 8. Required manual steps before first real use

1. Confirm `delegate doctor` shows a passing Landlock suite on the target host.
2. Install the agent CLI. For opencode's free model no authentication is required:
   `npm install -g --prefix ~/.local --allow-scripts=opencode-ai opencode-ai`.
   Any other agent must be authenticated outside DeleGATE; DeleGATE never handles tokens.
3. Add the agent to configuration, run `delegate diag <agent>`, then `delegate onboard <agent>`.
4. For an agent that needs model egress, the task must set `approve_shared_network: true` and list
   `network_egress` in `approved_effects`; otherwise policy refuses the dispatch by design.
4. Decide deliberately whether to set `policy.allow_unattended` and a cost ceiling.
5. Commit the repository. DeleGATE never stages, commits or pushes on its own; the operator
   does that explicitly.

## 9. Artifact and repository state

- No commit, tag, push or publish was performed.
- `docs/release/risk-register.md` carries the residual risks; `docs/execution/task-ledger.md`
  carries the task statuses and the deferred items with reasons.
