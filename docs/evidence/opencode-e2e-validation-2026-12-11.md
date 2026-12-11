# Live end-to-end validation — mock and opencode under Landlock

Measured: 2026-12-11 (UTC), inside the project sandbox. Method: run the real product against
disposable fixture repositories, then record the artefacts it produced. Nothing here is a
desk claim: every row is a command that was executed and an output that was read.

Purpose: prove that the hardened dispatch path (per-attempt isolation probe → evidence → policy)
works for the deterministic mock worker and for a real, unauthenticated agent CLI, and that a
human can then approve and apply the resulting patch.

---

## 1. Environment

| Item | Value | Source |
|------|-------|--------|
| Platform | `Linux-6.8.0-1055-gke-x86_64-with-glibc2.41` | `delegate doctor` |
| Kernel | 6.8.0-1055-gke | `delegate doctor` |
| Python | 3.13.15 | `delegate doctor` |
| User | `openhands`, `is_root: false` | `delegate doctor` |
| Isolation | `landlock`, ABI 4, `backend_available: true` | `delegate doctor` |
| Doctor canaries | workspace_writable ✔, outside_read_denied ✔, outside_write_denied ✔, system_readable ✔, probe_port_connect ✘, udp_socket_created ✘ (both as intended for `network: none`) | `delegate doctor` |
| User namespaces | `unshare -U` rc=0; `unshare -Ur` rc=1 (`/proc/self/uid_map: Operation not permitted`); `bwrap` absent | `delegate doctor` |
| Agent (real) | `opencode` **1.19.6**, resolved `/home/openhands/.local/lib/node_modules/opencode-ai/bin/opencode.exe`, model `opencode/nemotron-3.5-lightning-free`, **no authentication used** | `delegate agents` |
| Agent fingerprint | `opencode-free` → `e7f2a93ebb01643b` | `delegate agents` |
| Agent (deterministic) | built-in mock adapter, model `mock/ok` | `examples/tasks/fix-calc-mock.json` |

### How opencode was installed

```bash
npm install -g --prefix /home/openhands/.local --allow-scripts=opencode-ai opencode-ai
```

The npm global prefix `/usr/local/lib/node_modules` is not writable by this user (`EACCES`), and
npm blocks package install scripts by default, which skips opencode's postinstall binary fetch.
Both had to be addressed explicitly. opencode was **not** authenticated: the free model
`opencode/nemotron-3.5-lightning-free` served every request in this validation, at `cost_usd: 0.0`
as reported by the adapter.

---

## 2. Mock worker — full journey

Fixture `/tmp/e2e`: `calc.py` with `return a - b`, `test_calc.py` asserting `add(2, 3) == 5`.

```bash
delegate --config /tmp/e2e-home/delegate.json diag mock-ok
delegate --config /tmp/e2e-home/delegate.json task run /tmp/e2e-task.json
delegate --config /tmp/e2e-home/delegate.json approve e2e-mock-1 wrk_1m9j7vfybkkv6f1 --by alice --ttl 600
delegate --config /tmp/e2e-home/delegate.json accept e2e-mock-1 wrk_1m9j7vfybkkv6f1 --apply --approval apr_1m9j7vtbpdwnedr --actor alice
```

| Observation | Value |
|-------------|-------|
| Worker outcome | `succeeded` |
| Completion chain | `process_started, process_completed, output_parsed, objective_checks_passed, artifact_integrity_ok` |
| Checks | `pytest` ✔, `syntax` ✔ |
| Isolation | `ok: true`, instance `iso_1m9j7vfynnqvmav`, fingerprint `iso-e0fa1395f161501e`, canaries all as expected (`probe_port_connect: false`, `udp_socket_created: false`) |
| Policy | `pol-de7fb9690afa3df5`, `udp_egress: denied` |

Approval refusal path, exercised in the same run:

| Attempt | Result |
|---------|--------|
| `accept --apply` with no receipt | exit 3, `refusing to apply without an approval receipt` |
| `accept --apply --approval <id>` (first use) | `applied: true` |
| Same receipt, second use | exit 3, `APPROVAL_ALREADY_CONSUMED` |
| `policy.require_verified_approval = true`, unsigned receipt | exit 3, `APPROVAL_IDENTITY_UNVERIFIED` |
| Same policy, receipt signed with `DELEGATE_APPROVAL_KEY` | gate passed (`identity_verified: true`), patch application attempted |

---

## 3. opencode — full journey

Fixture `/tmp/oc`: same bug. Task JSON additionally sets
`approve_shared_network: true` and `approved_effects: [..., "network_egress"]`, because the agent
needs model egress and the policy refuses shared egress that the task did not explicitly approve.

```bash
delegate --config examples/delegate.opencode.json diag opencode-free
delegate --config examples/delegate.opencode.json task run /tmp/oc-task.json
delegate --config examples/delegate.opencode.json approve e2e-opencode-1 wrk_1m9j84xt142g1b0 --by alice
delegate --config examples/delegate.opencode.json accept e2e-opencode-1 wrk_1m9j84xt142g1b0 --apply --approval apr_1m9j8jrxhgescpc --actor alice
```

### Diagnostics (`delegate diag opencode-free`)

| Check | Level | Detail |
|-------|-------|--------|
| `isolation.canary` | verified | all canaries behaved as expected |
| `agent.headless` | verified | — |
| `agent.structured_output` | verified | JSONL events parsed |
| `agent.model_identity` | unknown | adapter does not report the resolved model |
| `agent.permission_enforcement` | verified | one write vector |
| `agent.network_policy` | verified | — |
| `agent.plugin_containment` | verified | `--pure`; extension inventory empty |

### Task run

| Observation | Value |
|-------------|-------|
| Worker outcome | `succeeded` (52.23 s) |
| Completion chain | `process_started, output_parsed, objective_checks_passed, artifact_integrity_ok` |
| Checks | `pytest` ✔, `syntax` ✔ |
| Isolation | `ok: true`, instance `iso_1m9j84xts0620zt`, fingerprint `iso-27080b695f4087f1`, `probe_port_connect: true` (port reserved for the agent's own server), `udp_socket_created: true` |
| Policy | `pol-1f6eb42c9d8059cd`, `network: model_egress`, `udp_egress: unmediated` |
| Usage | 8 596 in / 306 out tokens, `cost_usd: 0.0` |
| Process | `signal: 11`, `exit_code: null` |
| Artifacts | `~/.delegate/artifacts/e2e-opencode-1/wrk_1m9j84xt142g1b0` (`patch.diff`, `result.json`, `stdout.log`, `stderr.log`) |

The worker exited by **SIGSEGV during shutdown** after writing a correct patch and passing both
objective checks. This is exactly the case the charter's "exit code is not evidence" rule exists
for: the verdict follows the checks, `process_completed` is therefore absent from the chain, and
the run carries the warning

> worker terminated by signal 11 after producing verified artifacts; the exit status is not evidence of success

### Acceptance

`accept --apply` with a receipt applied the patch to the host repository (`calc.py` now returns
`a + b`, `git status` shows ` M calc.py`). The host repository stays untouched until that explicit
human step: the worker only ever edits its own worktree.

---

## 4. Defects found by running it, and the fixes

| # | Defect | Impact | Fix |
|---|--------|--------|-----|
| 1 | `Store.claim_idempotency` re-read the row after inserting, so the *first* claimant was told it had lost the race | Every keyed task was refused as a duplicate | Winning is now decided by `INSERT OR IGNORE` rowcount |
| 2 | Agent executable was passed as a bare name while the worker `PATH` excludes user bin dirs | `opencode` died with exit 127 although installed | `resolve_executable()` resolves to an absolute path at plan time; a missing binary is a clear `AdapterError` |
| 3 | The agent's own binary directory was not in the envelope's read-only roots | Landlock refused `execve`: `Permission denied` | `agent_read_paths()` adds the resolved executable's directory (minimum grant) |
| 4 | Dispatch canary probed a reserved-but-unlistened port | Isolation was reported as failed for every `model_egress` agent | The probe listener binds the worker's reserved port, so the canary exercises the same rule the worker will use |
| 5 | A blocked/failed task could not be re-dispatched | One bad run made the task id unusable | `task run --retry` reuses the task row and appends a new attempt; history is preserved |
| 6 | A worker dying by signal was indistinguishable from a clean exit | Abnormal exits were invisible | `WorkerResult.warnings` records the signal; the CLI prints it |
| 7 | UDP residual risk lived only in prose | Operators could not see it in results | `policy.constraints.udp_egress` (`denied` / `unmediated`) is recorded on every dispatch |

---

## 5. Residual risks observed in this validation

1. **UDP egress is unmediated for `model_egress`.** Landlock ABI 4 mediates TCP connect by port
   only, and seccomp can filter `socket()` by type but not by destination. An agent that needs DNS
   therefore keeps a UDP path. Recorded as `udp_egress: unmediated` on every such dispatch.
2. **opencode segfaults on shutdown** (signal 11) with the free model. The work is verifiable and
   the verdict is correct, but the crash is a reliability signal, not a clean run.
3. **`agent.model_identity` is `unknown`.** opencode does not report the model that served the
   request; the requested model is not proof.
4. **A receipt is consumed before the patch is applied.** If `git apply` then fails, the operator
   must approve again. This is deliberate: consuming first is what makes double-apply impossible.
5. **Permission enforcement evidence covers one write vector**, not complete mediation.

---

## 6. Test suite

`python3 -m pytest -q` → **178 passed, exit 0** (2026-12-11). New coverage added in this session:

- `test_crash_after_correct_work_succeeds_with_warning` — verdict follows checks, signal surfaced.
- `test_retry_requires_an_existing_task`, `test_retry_appends_attempts_and_keeps_history`.
- `mock-crash` scenario (`crash-after-fix`) added to the deterministic mock adapter.

The deterministic mock workers keep the suite independent of any live provider; the opencode runs
above are recorded evidence, not part of the automated suite.
