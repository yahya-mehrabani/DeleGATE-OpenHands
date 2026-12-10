# Task ledger

Statuses: `NOT_STARTED`, `READY`, `IN_PROGRESS`, `BLOCKED`, `FAILED`, `PASSED`, `DEFERRED_WITH_REASON`.

| ID | Phase | Task | Owner | Depends on | Output | Acceptance evidence | Status |
|----|-------|------|-------|-----------|--------|--------------------|--------|
| T0.1 | 0 | Probe host and record environment | agent | — | `docs/release/phase-8-release-readiness.md` §1 | `delegate doctor` output | PASSED |
| T0.2 | 0 | Inventory repository and preserve state | agent | — | this ledger | starting contents recorded (LICENSE + README) | PASSED |
| T0.3 | 0 | Durable execution artefacts | agent | T0.1 | `docs/execution/*` | files exist and are current | PASSED |
| T1.1 | 1 | Audit research corpus | agent | T0.2 | `docs/evidence/phase-1-research-audit.md` §1 | 0/33 reports found, stated explicitly | PASSED |
| T1.2 | 1 | Track A: agents, runtimes, isolation primitives | agent | T1.1 | research audit §3 | Landlock ABI 4, userns denial, opencode 1.19.6 verified operationally | PASSED |
| T1.3 | 1 | Track B: project landscape and due diligence | agent | T1.1 | research audit §4 | four projects identified with sources; none adopted | PASSED |
| T1.4 | 1 | Track C: diagnostics/benchmark/selector methodology | agent | T1.1 | `docs/evaluation/benchmark-methodology.md` | methodology + Wilson intervals implemented | PASSED |
| T2.1 | 2 | Architecture, domain model, state machines | agent | T1.* | `docs/architecture/*.md` | contracts precise enough to implement; ADRs recorded | PASSED |
| T2.2 | 2 | Threat model with abuse cases → tests | agent | T2.1 | `security-and-threat-model.md` | every abuse case maps to a named test | PASSED |
| T3.1 | 3 | Process supervisor with bounded output/timeout/cancel/reaping | agent | T2.* | `runtime/process.py` | `tests/test_process.py` (9 tests) | PASSED |
| T3.2 | 3 | Landlock isolation via exec launcher | agent | T2.* | `isolation/*` | `tests/test_isolation.py` (8 tests), ABI 4 | PASSED |
| T3.3 | 3 | Workspace provisioning and patch capture | agent | T3.1 | `workspace.py` | `tests/test_workspace.py` (7 tests) | PASSED |
| T3.4 | 3 | Bug: `preexec_fn` deadlock risk | agent | T3.2 | ADR-0002 | replaced with launcher; live run works | PASSED |
| T3.5 | 3 | Bug: `RLIMIT_NPROC` breaks unrelated processes | agent | T3.1 | D11 | `EAGAIN` reproduced, limit removed by default | PASSED |
| T4.1 | 4 | Evidence registry with levels, TTL, drift | agent | T3.* | `evidence.py` | `tests/test_evidence.py` (12 tests) | PASSED |
| T4.2 | 4 | Diagnostics suite + canaries | agent | T4.1 | `diagnostics.py` | `tests/test_diagnostics.py` (6 tests) | PASSED |
| T4.3 | 4 | Bug: version probe captured a crash banner as the version | agent | T4.2 | `orchestration._extract_version` | semver-strict parsing + package.json source; live drift resolved | PASSED |
| T5.1 | 5 | Orchestrator: stages, workers, adjudication, artifacts | agent | T3.*, T4.* | `orchestration.py` | `tests/test_orchestration.py` (17 tests) | PASSED |
| T5.2 | 5 | Policy engine (pure) | agent | T4.1 | `policy.py` | `tests/test_policy.py` (12 tests) | PASSED |
| T5.3 | 5 | Multi-worker: same agent twice, dependency ordering | agent | T5.1 | — | `test_two_instances_of_the_same_agent_run_independently`, `test_stage_dependency_ordering` | PASSED |
| T5.4 | 5 | Real agent end-to-end (opencode) | agent | T5.1 | live run output | two consecutive runs patched `calc.py`, pytest passed | PASSED |
| T5.5 | 5 | Crash recovery | agent | T5.1 | `Orchestrator.recover` | `test_recovery_marks_orphaned_attempts_unknown` | PASSED |
| T6.1 | 6 | Benchmark harness with trials and intervals | agent | T5.* | `benchmark.py` | `tests/test_benchmark.py` (4 tests) | PASSED |
| T6.2 | 6 | Rule-based selection + pin precedence | agent | T4.* | `selection.py` | `tests/test_selection.py` (8 tests) | PASSED |
| T6.3 | 6 | Model selector evaluation | agent | T6.1 | D8 | no held-out evidence of benefit → deferred, default off | DEFERRED_WITH_REASON |
| T7.1 | 7 | Onboarding, guidance proposal, drift | agent | T4.*, T6.* | `onboarding.py` | `tests/test_onboarding.py` (5 tests) | PASSED |
| T7.2 | 7 | Bug: guidance not byte-stable (timestamp in body) | agent | T7.1 | — | idempotency test repeated 3× | PASSED |
| T8.1 | 8 | Full test suite | agent | all | `tests/` | 131 passed; three consecutive full runs exit 0 | PASSED |
| T8.2 | 8 | Release gates from real state | agent | T8.1 | `release.py` | `tests/test_release.py` (4 tests) + CLI run | PASSED |
| T8.3 | 8 | Documentation set | agent | all | `docs/`, `README.md`, `AGENTS.md` | present and referenced by the release gate | PASSED |
| T8.4 | 8 | Adapters for other agents (Codex, Claude Code, agy, …) | — | T7.1 | — | not installed here; no adapter, no claim | NOT_STARTED |
| T8.5 | 8 | Host-level egress filtering (risk R3) | — | — | — | needs a proxy or firewall outside this sandbox | DEFERRED_WITH_REASON |
| T8.6 | 8 | Per-worker cgroup accounting (risk R2) | — | — | — | cgroup delegation unavailable here | DEFERRED_WITH_REASON |
| T8.7 | 8 | Bug: concurrent isolation verification race (shared canary scratch dir) | agent | T3.2 | `orchestration.verify_isolation` | reproduced 2/3 suite runs, fixed, regression test, 3 clean runs | PASSED |
