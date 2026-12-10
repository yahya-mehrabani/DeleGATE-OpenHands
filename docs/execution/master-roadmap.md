# Master roadmap and execution control

Status: maintained during execution. Source of truth for phase gates and remaining work.
Last updated: 2026-12-09.

## 0. Starting state (verified)

| Item | Finding |
|------|---------|
| Repository | `/workspace/project/DeleGATE-OpenHands`, git repo, shallow clone |
| Contents at start | `LICENSE` (Apache-2.0) and a 16-byte `README.md`; no `docs/`, no source |
| Environment | Linux 6.8.0-1055-gke, Python 3.13.15, non-root (`openhands`), Landlock ABI 4, user namespaces blocked, no Docker |
| Research corpus | absent (0 of 33 expected reports) → see `docs/evidence/phase-1-research-audit.md` |
| Agents available | `opencode` 1.19.6 installed; no other agent CLI installed |

Implication: this was a greenfield build with a hostile-to-containment host (no userns, no
Docker), which forced the Landlock + exec-launcher design.

## 1. Phase plan and gate status

| Phase | Deliverable | Gate | Status |
|-------|-------------|------|--------|
| 0 | Environment discovery, durable execution artefacts | repository known, user work preserved | PASS |
| 1 | Research audit, Track A/B/C evidence, gap register | claims sourced or marked unknown | CONDITIONAL PASS — corpus absent; primary-source + operational evidence recorded, no invented reports |
| 2 | Architecture, threat model, domain model, contracts, ADRs | implementable without guessing | PASS |
| 3 | Execution baseline: supervisor, workspace, isolation, canaries | secure path tested | PASS (Landlock ABI 4 verified; fail-closed launcher) |
| 4 | Diagnostics, capability profiles, evidence registry | operator sees not-tested vs unsupported vs failed vs expired | PASS |
| 5 | Delegation MVP: stages, workers, artifacts, validation, acceptance | one-worker and multi-worker workflows work | PASS |
| 6 | Comparison, benchmarks, optional decision models | reproducible, failure-aware, uncertainty reported | PASS with explicit limitation: model selector deferred (no evidence of benefit) |
| 7 | Onboarding, guidance proposal, drift detection | mock + one real agent onboarded safely | PASS (mock + opencode) |
| 8 | End-to-end verification, packaging, release readiness | gates assessed | PASS WITH EXPLICIT LIMITATIONS — see `docs/release/phase-8-release-readiness.md` |

## 2. Workstreams and ownership

| Workstream | Files | Status |
|------------|-------|--------|
| Configuration | `config.py` | done |
| Task model / DAG | `tasks.py` | done |
| Policy | `policy.py` | done |
| Evidence | `evidence.py` | done |
| Runtime supervisor | `runtime/process.py` | done |
| Isolation | `isolation/base.py`, `isolation/enter.py` | done |
| Adapters | `agents/*` | done (mock, opencode) |
| Workspace | `workspace.py` | done |
| Diagnostics | `diagnostics.py` | done |
| Orchestration | `orchestration.py` | done |
| Selection | `selection.py` | done |
| Benchmark | `benchmark.py` | done |
| Onboarding | `onboarding.py` | done |
| Release | `release.py` | done |
| CLI | `cli.py` | done |
| Tests | `tests/` (131 tests) | done |
| Docs | `docs/`, `README.md`, `AGENTS.md` | done |

## 3. Dependencies between phases

Phase 3 depends on 2 (profile/contracts). Phase 4 depends on 3 (diagnostics need a working
enforcement path to prove boundaries). Phase 5 depends on 3+4 (policy needs evidence; workers need
isolation). Phase 6 depends on 5 (needs artifacts and adjudication). Phase 7 depends on 4+6
(profiles and quality). Phase 8 depends on all.

## 4. Verification commands

```
delegate doctor
delegate config init --path delegate.json --home ~/.delegate
delegate --config delegate.json diag opencode-free
delegate --config examples/delegate.opencode.json task run examples/tasks/fix-calc-opencode.json
python3 -m pytest            # 131 tests
delegate --config examples/delegate.opencode.json release-check --repo-root .
```

## 5. Risks and controls

| Risk | Control |
|------|---------|
| Kernel lacks Landlock | `blocked`, never bare-host execution (tested) |
| Agent binary changes silently | fingerprint + drift invalidation (tested) |
| Agent lies about success | objective adjudication (tested) |
| Secret leaks into artifacts | redaction over all artifact classes (tested) |
| Runaway worker | timeout + process-group kill + rlimits (tested) |
| Cost blowout | per-task budget + bounded concurrency (policy tested) |
| Patch applied by accident | `accept --apply` is explicit and re-checks (tested) |

## 6. Continuation protocol

State lives in `docs/execution/task-ledger.md`, `docs/execution/checkpoints/`, this roadmap and the
phase reports. On resuming a session: read these, run `git status`, re-run `python3 -m pytest`, and
continue from the first non-`PASSED` ledger row. Do not trust a plan over a test result.
