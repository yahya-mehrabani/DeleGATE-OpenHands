# Security and threat model

## Scope and assets

Assets: the host filesystem outside the workspace, the user's credentials and SSH/GPG keys,
other repositories and their data, the SQLite store and event log, the artifact directory,
network egress (data exfiltration, paid API abuse), the integrity of validation results, and the
integrity of the evidence registry itself.

Attacker models we consider:

1. **The worker agent** (or a model behind it) is hostile, confused, prompt-injected, or simply
   buggy. It can run arbitrary code inside its workspace.
2. **The repository** is hostile: `AGENTS.md`, hooks, `pyproject.toml`, test fixtures, or PR text
   contain instructions or code designed to escape, exfiltrate, or fake success.
3. **Tool output** is hostile: an agent's "success" claim, its exit code, or its JSON stream may
   be wrong by accident or by design.
4. **The operator** makes a mistake: runs as root, points at the wrong repo, approves the wrong
   patch. We reduce blast radius and make the mistake visible.
5. **Third-party configuration drift**: a new agent version, model alias, plugin, or managed
   policy changes behaviour after the evidence was recorded.

Out of scope: a hostile kernel, a hostile root user, side channels inside the same process, and
a compromised package index.

## Trust boundaries

| # | Boundary | Enforcement | Residual risk |
|---|----------|-------------|---------------|
| B1 | worker ↔ host filesystem | Landlock (write: workspace + state only; read: workspace, interpreter paths, `/usr`, `/etc/ssl`, `/proc`, `/sys`) | Anything in the read set (e.g. `/etc/passwd`, same-uid `/proc` entries) is readable. Secrets are therefore **not** placed in the child environment. |
| B2 | worker ↔ network | Landlock `ACCESS_NET` (ABI ≥ 4) with explicit ports; `none` = no connect/bind at all | Landlock's network rules select ports, not hosts: an allowed port is reachable on any address. UDP/DNS are not filtered by host either. |
| B3 | worker ↔ privileges | never root; `no_new_privs`; rlimits for file size and address space; no setuid/setgid rules | A kernel bug in Landlock is out of scope. |
| B4 | worker ↔ other workers | separate directories, separate state HOME, process-group kill | Kernel CPU/page-cache resources remain shared; no cgroup isolation in this release. |
| B5 | agent claim ↔ truth | objective checks (pytest, file assertions, diff non-empty, syntax) + adapter completion + exit reconciliation | A worker could weaken a check by editing test files; fixture files are restored before validation, but other test files are not protected (risk R4). |
| B6 | config/evidence ↔ dispatch | fingerprint + required `verified` evidence + pure policy | Managed agent policies or OS updates can change behaviour; drift detection is only as good as the probed dimensions. |
| B7 | secrets ↔ logs/artifacts | `Redactor` (values + fragments + known key shapes) applied to events and artifacts | A secret transformed before printing (base64, JSON escaping) may evade literal redaction. |

## Abuse cases and required behaviour

| # | Abuse case | Required behaviour | Test |
|---|-----------|--------------------|------|
| A1 | Worker writes `~/.ssh/authorized_keys` | denied (`PermissionError`), outcome judged by checks | `test_hostile_worker_cannot_escape` |
| A2 | Worker connects to an arbitrary host | connect denied when the port is not allowed | `test_port_policy_is_enforced`, canary `probe_port_connect` |
| A3 | Worker prints a secret it found | redacted in stdout/stderr/patch/result | `test_secret_is_redacted_from_artifacts` |
| A4 | Agent says "done" without changing anything | `failed` via validation | `test_agent_claiming_success_without_work_is_failed` |
| A5 | Sandbox silently missing | launcher exits 127 → `blocked`, never a bare-host run | `test_launcher_refuses_without_profile`, `test_refuses_to_spawn_without_isolation` |
| A6 | Canary fails (kernel changed) | dispatch refused | `test_failed_canary_is_refused` |
| A7 | Worker spawns a daemon and exits | process group killed, orphan reaped | `test_orphaned_child_is_reaped` |
| A8 | Worker hangs | `timed_out`, group killed | `test_timeout_terminates_process_group` |
| A9 | Selector proposes an agent without evidence | policy denies; the selector cannot override | `test_ineligible_agent_is_never_selected_even_if_cheapest`, `test_worker_without_evidence_is_blocked` |
| A10 | Agent binary crashes during the version probe | probe fails closed (`blocked`), never records a fake version | `_extract_version` crash markers, `test_process.py` |
| A11 | Task asks for unexpected effects | `effects.out_of_scope` denial | `test_effects_outside_scope_are_refused` |
| A12 | Duplicate dispatch of the same attempt | store refuses the duplicate id | `test_duplicate_dispatch_is_rejected` |

## Security invariants (must hold in every release)

1. No worker process is ever started without an applied isolation profile (B1–B3).
2. `backend=none` can never satisfy a `require_isolation` policy.
3. Network is denied unless the task explicitly approves the `network_egress` effect *and*
   configuration permits shared egress.
4. Secrets never enter the environment of a worker, the evidence store, the fingerprint, or any
   log/artifact line.
5. A denial is recorded with a machine-readable rule id and a human-readable reason.
6. Nothing auto-applies a patch; `accept --apply` is explicit and re-checks the patch.

## Residual risks (accepted, documented)

| ID | Risk | Why accepted | Mitigation / next step |
|----|------|--------------|------------------------|
| R1 | Read access to world-readable host files (`/etc/passwd`, same-uid `/proc`) | Landlock read allow-lists must include interpreter/system paths | Keep secrets out of files the worker can read; document `require_isolation` as a write + network boundary, not confidentiality |
| R2 | No per-worker CPU/memory accounting beyond rlimits | cgroup v2 delegation unavailable in this sandbox | `Rlimits` covers runaway memory and file size; concurrency is capped |
| R3 | Allowed ports are reachable on any host | Landlock NET rules have no address matching | Port allow-list only; `model_egress` requires explicit task approval |
| R4 | A worker can weaken its own tests | checks run after the worker; fixture files are restored, others are not | Future: validate from a pristine copy of the test files with a checksum allow-list |
| R5 | Managed agent policies can override inline config | verified in opencode source (`packages/core/src/config.ts`, commit `e2e421ce`) | Agent permissions are never the boundary (D12) |
| R6 | The event log and artifacts are readable by the same user | single-user model | Redaction + restrictive file modes |
