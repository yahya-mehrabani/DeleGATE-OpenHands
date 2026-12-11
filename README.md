<div align="center">

# DeleGATE

### Discover · Evaluate · Leverage · Execute

**The right agent. The right task. The best outcome.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

A capability-driven platform for discovering, evaluating, and orchestrating AI coding agents.

</div>

---

## 🚀 What is DeleGATE?

DeleGATE aims to make multi-agent software engineering **measurable, reliable, and repeatable**. It helps developers understand what each AI coding agent can do, select the right agent for each task, coordinate parallel work, and verify the results.

Instead of assigning permanent roles to specific tools, DeleGATE uses **observed capabilities and task requirements** to guide delegation.

## 🧭 Core principles

- **Evidence over assumptions** — distinguish advertised features from capabilities demonstrated in practice.
- **Task-based selection** — choose agents for the task, not by fixed role or reputation.
- **Bounded autonomy** — give agents the permissions they need, limited to an explicit scope.
- **Isolated execution** — keep concurrent work separated and review changes before integration.
- **Independent verification** — use tests, builds, and review as quality gates.
- **Traceability** — preserve configurations, decisions, and outcomes for reproducible evaluations.

## 🧩 Planned capabilities

| Area | Goal |
|---|---|
| 🔎 **Discovery & onboarding** | Detect agent CLIs, versions, models, tools, and constraints; maintain agent-specific Skills. |
| 🧪 **Diagnostics** | Evaluate agents across implementation, debugging, testing, architecture, review, and other tasks. |
| 🧠 **Capability profiles** | Build versioned profiles from repeatable results, not assumptions. |
| 🎯 **Smart delegation** | Match tasks to suitable agents and support parallel or competitive execution. |
| 🛡️ **Execution controls** | Apply scoped permissions, workspace isolation, and explicit quality gates. |
| 📊 **Run history** | Track context, configurations, validation results, and available cost or timing data. |

## 🏗️ Initial direction

The first iteration focused on:

- **Claude Code** — initial orchestrator and reference baseline.
- **OpenAI Codex CLI** — an independently selectable worker.
- **Google Antigravity CLI** — an independently selectable worker.
- **Herdr** — a candidate execution and session-management backend.

These are initial integration targets, not fixed role assignments or permanent dependencies.

## 🗺️ Roadmap

0. **Charter**: vision, scope, architecture boundaries, and principles.
1. **Research**: agent CLIs, runtimes, decision models, and existing delegation approaches.
2. **Architecture & contracts**: agent profiles, capability evidence, task specifications, policies, and execution records.
3. **Execution baseline**: discovery, bounded and isolated execution, and smoke checks for the initial agents.
4. **Diagnostics & profiles**: repeatable diagnostics and evidence-based capability profiles.
5. **Delegation MVP**: end-to-end delegation with isolated workers and independent verification.
6. **Comparison & decision models**: parallel comparisons, adjudication, and optional model-based routing.
7. **Onboarding & learning**: automated onboarding of new agents and history-informed suggestions.
8. **Public release readiness**.

All nine phases are implemented; the verification evidence and the remaining limits are in
`docs/release/phase-8-release-readiness.md`.

Phase objectives and exit criteria are defined in the [Project Charter](docs/charter.md). Proposed defaults, assumptions, open questions, and risks are tracked in the [Decision Register](docs/decision-register.md).

## 🧭 What it guarantees

- **Isolation is real and verified.** Workers run under Landlock (filesystem write boundary,
  network port policy) applied by a dedicated fail-closed exec launcher, and a canary proves the
  boundary before every dispatch. If isolation is missing or fails, the worker is `blocked` —
  DeleGATE never falls back to running on the bare host.
- **Agent claims are not evidence.** A worker succeeds only if the process finished cleanly, the
  adapter saw a completion signal, and every objective check passed. A lying agent is reported
  `failed`.
- **Evidence is fingerprinted.** Dispatch requires current `verified` evidence for an exact
  configuration (binary digest, version, model, permission mode, isolation profile, kernel).
  "Not tested" is `unknown`, never "supported".
- **Policy cannot be talked out of a denial.** The policy engine is a pure function; selectors,
  workers and models cannot change permissions, budgets or isolation.
- **Secrets stay out of logs.** Redaction covers event records, stdout/stderr artifacts, patches
  and results.

## 📌 Project status

**Phases 0–8 are delivered for one verified configuration.** The capabilities described above are
implemented and tested; the limits are listed under *Limitations* and in the release report.

| Item | Value |
|------|-------|
| Platform | Linux 6.8.0-1055-gke, x86_64, non-root |
| Isolation | Landlock ABI 4, canary-verified before every dispatch |
| Real agent validated | `opencode` 1.19.6 (headless, `--format json`) |
| Mock agent | deterministic scenarios in `agents/mock.py` |
| Tests | 131 passing (`python3 -m pytest`) |
| Release status | READY WITH EXPLICIT LIMITATIONS — see `docs/release/phase-8-release-readiness.md` |

Unsupported or unverified: every agent CLI that is not installed here (Codex, Claude Code, agy,
Copilot CLI, …), native Windows, macOS, WSL2, and kernels without Landlock (dispatch is refused
there, not degraded).

## Install

```bash
python3 -m pip install -e .          # provides the `delegate` console script
delegate doctor                      # environment, isolation canaries, agent inventory
```

Python ≥ 3.11. No third-party runtime dependency. Linux, or WSL2 where Landlock is exposed.

With a user install the script lands in `~/.local/bin`; add it to `PATH` if `delegate` is not found.
`python3 -m pip install -e ".[dev]"` adds pytest for the test suite.

## Quickstart (no model calls)

```bash
delegate config init --path delegate.json --home ~/.delegate
delegate --config delegate.json doctor
delegate --config delegate.json diag mock-ok          # record capability evidence
delegate --config delegate.json task run examples/tasks/fix-calc-mock.json
delegate --config delegate.json accept <task_id> <worker_id>          # inspect + validate
delegate --config delegate.json accept <task_id> <worker_id> --apply  # explicit human apply
```

`examples/tasks/fix-calc-mock-lying-agent.json` shows the adjudication working against an agent
that claims success without doing the work.

## Quickstart (real agent)

`examples/delegate.opencode.json` configures `opencode-free`. It needs the `opencode` CLI and an
authenticated free model; no other agent CLI is installed in this environment.

```bash
delegate --config examples/delegate.opencode.json agents
delegate --config examples/delegate.opencode.json diag opencode-free
delegate --config examples/delegate.opencode.json task run examples/tasks/fix-calc-opencode.json
```

The task runs in a per-worker copy of the fixture tree, under Landlock, with `model_egress`
allowed only because the task approves the `network_egress` effect. Artifacts land in
`~/.delegate/artifacts/<task>/<worker>/`.

## Safety model in one page

1. **Workspace isolation is not sandboxing.** Each worker gets its own directory; that protects
   against accidental interference, not against a hostile agent. The kernel boundary does that.
2. **The boundary covers writes and network.** Reads are allow-listed to the workspace plus
   interpreter and system paths, so keep secrets out of files a worker can read. See
   `docs/architecture/security-and-threat-model.md` — Residual risks.
3. **Network is deny-by-default.** An agent that needs its provider must have
   `network = model_egress` *and* the task must approve the `network_egress` effect. Only the
   configured ports are allowed, on any host (residual risk R3).
4. **Unattended mode is off.** `policy.allow_unattended` defaults to `false`; enabling it is an
   operator decision made with the isolation evidence in hand.
5. **Nothing is applied automatically.** `accept --apply` re-checks the patch and audits who did it.
6. **Secrets are scrubbed, not inherited.** List the variables to protect in
   `secrets_env`; their values are registered with the redactor and never handed to a worker.
   Key-shaped strings are scrubbed even without registration. See
   `docs/operations/configuration.md`.

## Command surface

| Command | Purpose |
|---------|---------|
| `doctor` | environment, isolation canaries, resolved agents, policy snapshot |
| `config init` | write a safe default configuration |
| `agents` | per-agent fingerprint and evidence status (`verified` / `stale` / `not tested`) |
| `diag <agent>` | run capability diagnostics and record evidence |
| `task validate <file>` | parse a task, check the DAG, print the stage order |
| `task run <file>` | execute a task (`--json`, `--auto-diagnose`, `--select-rule`, `--keep-workspaces`, `--retry`) |
| `task list` / `task show` | inventory and per-task attempts and usage |
| `events <task>` | structured events for a task |
| `accept <task> <worker>` | validate (add `--apply`) a worker patch — human step |
| `bench run <suite>` / `bench report` | reproducible trials, Wilson intervals, stored reports |
| `bench blind <task>` | shuffled, redacted review packet for cross-agent comparison |
| `onboard <agent>` | diagnose, write a guidance proposal, detect drift later |
| `recover` | orphaned attempts become `unknown`, stale workspaces removed |
| `release-check` | release gates computed from live state |

## Repository layout

```
src/delegate/
  config.py tasks.py policy.py evidence.py orchestration.py validation.py
  runtime/process.py isolation/{base.py,enter.py}
  agents/{base,mock,mock_worker,opencode,registry}.py
  workspace.py diagnostics.py selection.py benchmark.py onboarding.py release.py
  store.py events.py redact.py cli.py
tests/           194 tests (unit, contract, integration, adversarial)
examples/        configurations and tasks
docs/
  charter.md decision-register.md
  architecture/   overview, component and domain model, lifecycle, security, reliability,
                  deployment, ADRs
  contracts/      versioned shapes for task, adapter, spawn, profile, policy, evidence, artifacts
  evidence/       phase-1 research audit (verified, observed, unknown)
  evaluation/     benchmark methodology
  execution/      roadmap, task ledger, assumptions and blockers, checkpoints
  implementation/ phase 3–7 report
  release/        release readiness, risk register
  operations/     operator runbook, configuration reference
```

## Limitations (explicit)

- Only `opencode` and the built-in mock agent have adapters. Other agents are `unknown`, not
  supported.
- No cgroup-level CPU accounting; rlimits and bounded concurrency only.
- Allowed ports are reachable on any host; there is no egress proxy or host allow-list.
- A worker can weaken test files it is allowed to edit; fixture files are restored before
  validation, but arbitrary test edits are not detected.
- No model-based selector: rules and pins only (deliberate; see ADR-0007).
- DeleGATE itself never commits, pushes, publishes or deploys; those remain operator actions.

## 📄 License


DeleGATE is released under the [Apache License 2.0](LICENSE).

