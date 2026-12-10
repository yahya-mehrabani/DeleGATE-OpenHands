# Phase-1 research audit (reconstructed)

Audit date: 2026-12-09. Research window: the same day.

## 1. Input inventory

The roadmap expected 33 external reports under
`docs/research/phase-1/external/{track-a-agent-runtime,track-b-project-landscape,track-c-diagnostics-decision}/`
(eleven each) plus three track syntheses. **None of them exist in this repository.** The
repository started with `LICENSE` and a 16-byte `README.md`; there is no `docs/`, no charter and
no decision register on disk.

| Expected input | Actual |
|----------------|--------|
| 33 external reports | 0 present — not reconstructed, not invented |
| 3 track syntheses | 0 present |
| `docs/charter.md`, `docs/decision-register.md` | absent; authored now from the principles supplied in the execution brief |

Consequences:

- No claim below is derived from a prior report. Every claim is either a primary-source check
  performed during this session or is marked `Unknown`/`Inferred`.
- The prior Track-A observation ("ten inputs instead of eleven, could not read the charter") is
  consistent with this repository having no research corpus at all. It is treated as `Corroborated`
  by absence, not as evidence of anything else.
- The charter and decision register in this repository are therefore **new** documents. They are
  written to be compatible with the principles in the brief, not to ratify a prior synthesis.

## 2. Evidence levels used

`Verified` (reproduced here), `Observed` (seen once or in a live run), `Declared` (vendor/author
statement), `Inferred`, `Unknown`, `Contradicted`.

## 3. Track A — agent and runtime ecosystem

### A1. Host capabilities that decide the whole design

| Claim | Level | Evidence |
|-------|-------|----------|
| Kernel 6.8.0-1055-gke, x86_64, Python 3.13.15, non-root (`openhands`), not WSL | Verified | `delegate doctor` output, recorded in the release report |
| Landlock is present and reports ABI 4 | Verified | `landlock_create_ruleset` via ctypes returns 4; `doctor` prints `landlock_abi: 4` |
| Landlock ABI 4 supports TCP connect/bind scoping (`ACCESS_NET`) | Verified | canary: with no allowed ports, `connect()` to a local listener raises `PermissionError`; with the port allowed, it succeeds (`tests/test_isolation.py`) |
| Plain user namespaces work (`unshare -U`) but uid mapping does not (`unshare -Ur`) | Verified | `doctor` → `unshare_user: rc=0`, `unshare_user_root_map: rc=1 "write failed /proc/self/uid_map: Operation not permitted"` |
| `bwrap` is installed but cannot sandbox here | Verified | `bwrap --ro-bind / / true` → rc=1, `"bwrap: setting up uid map: Permission denied"`; a sysctl saying namespaces exist is not the same capability |
| Docker is unavailable | Verified | no daemon socket; `docker` not usable |
| `preexec_fn` for Landlock is unsafe in this supervisor | Inferred + Observed | Threaded supervisor; Python between `fork()` and `exec()` can deadlock. Replaced by an exec launcher (ADR-0002); one observed hang during development motivated the change |

### A2. opencode (the agent used for real end-to-end validation)

| Claim | Level | Evidence |
|-------|-------|----------|
| Installed at `/usr/local/lib/node_modules/opencode-ai/bin/opencode.exe`, version 1.19.6, sha256 `b19037225c45807a510c063f53413e33` | Verified | Resolved from PATH, digest recomputed, version read from `package.json` next to the binary |
| Headless run with JSON event stream: `opencode run --format json` | Verified | `opencode run --help` on the installed binary lists `--format: default (formatted) or json (raw JSON events)` |
| `--pure` disables external plugins; `--dir`, `-m/--model`, `-s/--session`, `--fork` exist | Verified | Same `--help` output |
| Inline config via `OPENCODE_CONFIG_CONTENT` is honoured | Verified | The adapter sets it; a live run produced a patch with the requested model and no interactive prompts |
| Permission rules in config are **not** an isolation boundary: managed/system settings load last and override the inline document | Verified (source-level) | `packages/core/src/config.ts` (cloned upstream, commit `e2e421ce`, 2026-12-09): managed sources "load last so they override everything" |
| The binary is a Bun standalone and can crash on start under a restricted environment | Observed | Probe runs produced `panic(main thread): abort() called` / "Bun has crashed" with a crash dump containing version-like numbers; unrelated real task runs succeeded in the same profile. Mitigated by reading the version from `package.json` and refusing crash output in `_extract_version` |
| Free model `opencode/nemotron-3.5-lightning-free` completes a real coding task headlessly | Verified | Two consecutive live runs: patched `calc.py`, pytest passed, 6.9k–27k input tokens, `cost_usd: 0.0` |
| The agent's own reported model can be empty | Observed | `model_observed` is `""` for opencode; recorded as `unknown`, not as the requested model |

### A3. Other candidates in the brief

Claude Code, Codex CLI, `agy`, Copilot CLI, Pi, Qoder, Kilo, Qwen Code, Mimo, Vibe, Devin: **not
installed** in this environment and therefore **not tested**. Their adapter support status is
`Unknown` — no adapter is shipped and none is claimed. The `agents/registry.py` design allows an
adapter to be added without touching the core, and onboarding (Phase 7) is the procedure for that.

### A4. Supervision surfaces

| Claim | Level | Evidence |
|-------|-------|----------|
| A terminal multiplexer (tmux/herdr-style) coordinates agents but is not a security boundary | Corroborated | herdr is described by its own ecosystem as a layer over tmux that manages agent panes; nothing in that model constrains filesystem or network access |
| Direct subprocess + kernel policy is sufficient here | Verified | This repository: workers run as plain subprocesses under Landlock with canary verification; no multiplexer is involved |

## 4. Track B — existing projects and architecture

Landscape checked by search on 2026-12-09 (sources are repository pages; no code was copied).

| Project | What it is | Reusable idea adopted | Licence status |
|---------|-----------|----------------------|----------------|
| `wywwzjj/adversarial-peers` | Peer-agent skills wrapping `codex exec`, `claude -p`, `agy --print` for adversarial review; lists verified CLI versions | Adapter-per-CLI with explicit per-version verification; "adversarial peer" framing for review stages | Declared Apache-2.0 on the repository page — **not** inspected file-by-file; nothing copied |
| `awslabs/cli-agent-orchestrator` | Supervisor delegating to specialist CLIs inside isolated tmux sessions | Stage/specialist delegation model; parallel workers | Not adopted; tmux is not a boundary here |
| `Sentry01/AgentCouncil` | Collaborative/adversarial multi-model council with an orchestrator verdict | Adjudication vocabulary (survived/modified/overturned) informs the review-stage design | Not adopted |
| herdr | Terminal multiplexer for agent panes (workspaces, tabs, panes) | Confirms the "supervision surface ≠ security boundary" split | Not adopted |
| OpenHands / SWE-agent / Aider | Agent frameworks with sandboxed execution | Objective test-based adjudication, artifact capture | Not adopted |

Conclusion for Track B: no dependency is justified. The useful parts are architectural patterns
(adapter isolation, stage delegation, objective adjudication), which are cheaper to implement
directly than to inherit with their product assumptions. No third-party code is vendored, so no
attribution obligation arises; this is recorded rather than assumed.

## 5. Track C — diagnostics, evaluation and decision models

| Claim | Level | Evidence |
|-------|-------|----------|
| Operational capability and task quality must be measured separately | Accepted design | A capable-but-unproven agent is `eligible` for nothing until diagnostics pass; quality only orders agents that are already eligible |
| Small-sample success rates need an interval, not a point | Verified in code | `benchmark.wilson_interval` with tests for the 0/n, n/n and n=0 cases |
| A model-based selector cannot be shown to beat rules with the data available here | Unknown → deferred | No held-out comparison exists; the selector defaults to rules (D8) |
| Agent self-report is not a quality signal | Verified | `mock-lie` scenario: exit 0 + "all tests pass" + unchanged repo → `failed` |

## 6. What this establishes and what remains open

Established: the boundary mechanism (Landlock ABI 4 via an exec launcher) works on this host and
is canary-verified; one real agent (opencode 1.19.6) runs headless end-to-end under it and its
patches pass objective tests; the evidence model detects drift; deny-by-default network and
secret redaction are exercised by tests.

Open: adapter support for every other agent in the brief; behaviour on kernels without Landlock or
in WSL2; per-worker CPU accounting; protection of test files against agent tampering; host-level
egress filtering; a statistically defensible selector comparison.
