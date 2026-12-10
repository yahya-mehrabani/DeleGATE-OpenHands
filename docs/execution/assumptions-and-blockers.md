# Assumptions, decisions and blockers

## Working assumptions (reversible, recorded)

| ID | Assumption | Why | Revisit trigger |
|----|-----------|-----|-----------------|
| A1 | Single user, single host, Linux | The verification host; the product statement targets local delegation | Multi-user or remote execution requirement |
| A2 | SQLite is sufficient for task/attempt/evidence volume | Tens of tasks/day; no measurement suggests otherwise | >10⁶ event rows or concurrent writers |
| A3 | Landlock is the isolation backend on any supported host | Only unprivileged kernel mechanism available here | A host where Landlock is absent → documented as unsupported for dispatch |
| A4 | `cost_usd` from the adapter is authoritative when present | Providers report what they report; estimating is worse | Adapter reports cost that disagrees with billing |
| A5 | Default task effects are `read_repo`, `write_workspace`, `run_tests` | Least privilege that still allows real work | A task legitimately needs more (must be listed explicitly) |
| A6 | `max_total_cost_usd = 0` means "no ceiling" | DeleGATE cannot know a user's budget; 0 as "unset" is the least surprising | An operator expects 0 to mean "spend nothing" |
| A7 | A git repository's worktrees are the right isolation unit for code changes | Cheap, exact, reversible | Non-git inputs (handled via fixture trees) |

## Non-negotiable decisions

Recorded in `docs/decision-register.md` (D1–D16) and `docs/architecture/decisions/ADR-0001..0007`.

## Blockers

| ID | Blocker | Impact | What is still possible | Minimum action to close |
|----|---------|--------|------------------------|-------------------------|
| B1 | No multi-agent CLI installed (Codex, Claude Code, agy, Copilot, …) | Cannot validate adapters for those agents | The adapter contract, mock adapter, onboarding procedure and one real agent (opencode) are validated | Install the CLI, run `delegate onboard <agent>`, add an adapter if the protocol differs |
| B2 | uid mapping and Docker unavailable (`bwrap` fails on uid map; no Docker daemon) | Cannot offer bwrap/container isolation | Landlock path fully works and is verified | Provide a host where uid mapping works or a container runtime |
| B3 | No cgroup delegation | No per-worker CPU accounting | rlimits + bounded concurrency | Run on a host with cgroup v2 delegation |
| B4 | No egress proxy available | Allowed ports reachable on any host (R3) | Two-key approval + port allow-list | Add an egress proxy or `nftables` rule outside DeleGATE |
| B5 | No commit/push authorization | Repository remains uncommitted | Everything else is complete | Operator authorizes a commit |

## Deferred work with reasons

| Item | Reason |
|------|--------|
| Model-based selector (T6.3) | No held-out comparison showing it beats rules; shipping it by default would be an unproven claim (D8) |
| Auto-retry of `unknown` attempts (D13) | Idempotency cannot be proven for arbitrary agents; duplicate side effects are worse than a manual re-run |
| Subjective/blind review tooling | Objective checks cover the supported task classes; a judge adds cost and bias without evidence of value here |
| Additional agent adapters (T8.4) | The binaries are not installed, so any claim would be untested |
