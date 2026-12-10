# Deployment and platform model

## Supported deployment

- Local, single-user, Linux (native or WSL2). Non-root. Python ≥ 3.11, standard library only.
- Installed as a Python package (`pip install -e .`) exposing the console script `delegate`.
- State under `--home` (default `~/.delegate`): `delegate.db` (SQLite, WAL), `logs/`,
  `artifacts/`, `workspaces/`, `probe-cache.json`, agent profiles and guidance.

## Isolation backends

| Backend | Requirement | Status on the verification host |
|---------|-------------|--------------------------------|
| `landlock` | Linux ≥ 5.13, `landlock_create_ruleset`, ABI ≥ 1 (ABI ≥ 4 for TCP scoping) | available, ABI 4, canary-verified |
| `none` | — | usable only with `policy.require_isolation=false`; refused otherwise |

Backend selection is by syscall availability, never by platform name. `delegate doctor` reports
the ABI and the canary results. On a kernel without Landlock, DeleGATE still starts, lists
agents and validates tasks, but refuses worker dispatch — it does not fall back to a bare host.

Alternatives evaluated and rejected on this host (each was actually run, not assumed):

| Option | Result |
|--------|--------|
| `bwrap` / `unshare -Ur` user namespaces | `bwrap` is installed (`/usr/bin/bwrap`) but `bwrap --ro-bind / / true` fails with `setting up uid map: Permission denied`; `unshare -U` works while `unshare -Ur` cannot write `/proc/self/uid_map` |
| Docker | no daemon socket available |
| gVisor / microVM | not installed, requires root |
| `preexec_fn` Landlock | rejected: fork-safety in a threaded supervisor (ADR-0002) |

## WSL2 / native Windows / macOS

- WSL2: expected to work where the WSL kernel exposes Landlock; **unverified** in this
  environment.
- Native Windows / macOS: **unsupported for worker dispatch** (no Landlock). `doctor`, `config`,
  `task validate`, diagnostics and evidence inspection still work; dispatch returns `blocked`.

## Upgrade, rollback, uninstall

- Upgrade: install the new version, run `delegate doctor` and `delegate diag <agent>`. Fingerprints
  change, evidence is re-recorded, historical rows are kept.
- Rollback: reinstall the previous version; the store keeps historical evidence.
- Uninstall: `pip uninstall delegate`, then remove the state directory if the artifacts and audit
  trail are no longer needed.
