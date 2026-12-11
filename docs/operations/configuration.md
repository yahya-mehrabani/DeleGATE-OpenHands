# Configuration reference

One JSON file, validated strictly: an unknown key is a load-time error, not a warning. A
silently ignored `allow_shared_network` typo would be a security regression, so the loader
fails instead of guessing.

Resolution order for the path: `--config`, `$DELEGATE_CONFIG`, `./delegate.json`,
`$DELEGATE_HOME/config.json`. `delegate config init --path delegate.json` writes the default
shown at the end of this page.

## Top level

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `version` | int | `1` | Schema version. Only `1` is accepted. |
| `home` | string | `""` | Data root for the store, workspaces, artifacts and logs. Empty means `$DELEGATE_HOME`, then `~/.delegate`. |
| `store` | string | `""` | SQLite file. Relative paths resolve under `home`. Empty means `home/delegate.db`. |
| `log_level` | string | `"INFO"` | Logging threshold for the CLI. |
| `secrets_env` | array of strings | `[]` | Names of environment variables whose values are registered with the redactor at startup. Names only — see below. |
| `policy` | object | see below | Deterministic authorization. Nothing can override it. |
| `isolation` | object | see below | The kernel-enforced envelope. |
| `agents` | array | see below | Agent definitions. |

### `secrets_env`

The redactor scrubs known secret values from events, attempt records, audit rows, artifacts,
CLI output and review packets, plus a set of key-shaped patterns (`sk-`, `ghp_`, AWS keys,
`Bearer` tokens and similar) that need no registration.

Registration is the only way to scrub a value that does not look like a key, so list the
variables here:

```json
"secrets_env": ["GITHUB_TOKEN", "ANTHROPIC_API_KEY"]
```

Rules enforced at load time:

- Every entry must be an environment-variable name (`[A-Za-z_][A-Za-z0-9_]*`). A literal
  secret pasted into this list is rejected, because a config file is the wrong place for one.
- Duplicates are rejected.
- DeleGATE reads the *values* only to hand them to the redactor. It never stores, prints,
  fingerprints or derives anything from them, and an unset or empty variable is skipped
  rather than registered as the empty string.
- Worker processes never inherit these variables: the worker environment is what the adapter
  sets plus the names in `agents[].env_allow`. Allow-listing a secret variable is therefore an
  explicit decision to hand that value to the worker; the redactor still scrubs it from
  everything the worker echoes back.

## `policy`

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `require_isolation` | bool | `true` | Refuse dispatch unless the isolation envelope is verified for that exact attempt. |
| `allow_shared_network` | bool | `false` | Allow agents with `network: model_egress`. Port-restricted, host-unrestricted egress is a residual risk (R3), so this is an operator decision. |
| `allow_unattended` | bool | `false` | Allow tasks with `unattended: true`. |
| `require_fresh_evidence` | bool | `true` | Refuse dispatch when required evidence is missing, expired, invalidated or for a different fingerprint. |
| `require_verified_approval` | bool | `false` | Require a receipt signed with `DELEGATE_APPROVAL_KEY` before `accept --apply` will apply a patch. |
| `evidence_ttl_hours` | int | `168` | Evidence older than this is stale. |
| `max_concurrency` | int | `4` | Upper bound on simultaneously running workers in one stage. |
| `max_attempts` | int | `2` | Upper bound on attempts per stage/agent pair, including retries. |
| `allowed_permission_modes` | array | `["read_only","workspace_write"]` | Modes a task or agent may request. |
| `budget` | object | see below | Admission limits. |

### `policy.budget`

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `max_total_cost_usd` | number | `0.0` | Ceiling on recorded cost per task. `0.0` means no ceiling. |
| `max_workers` | int | `32` | Ceiling on workers started for a task. |
| `max_wall_clock_s` | int | `3600` | Ceiling on task wall-clock time. |

## `isolation`

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `backend` | string | `"landlock"` | Enforced by the kernel. No other backend is accepted today. |
| `read_only_paths` | array | system paths | Read-only mounts for the worker: interpreters, libraries, CA store, resolver config. |
| `max_file_size_mb` | int | `256` | `RLIMIT_FSIZE`. |
| `max_processes` | int | `0` | `RLIMIT_NPROC`. `0` leaves the limit unset. |
| `cpu_seconds` | int | `1800` | `RLIMIT_CPU`. |
| `memory_mb` | int | `4096` | `RLIMIT_AS`. |
| `network_allowed_ports` | array of ints | `[443]` | TCP ports the envelope permits when the task approves `network_egress`. No port is reachable unless an agent's `network` is `model_egress`, the task approves the effect, and `policy.allow_shared_network` is on. |

Reads are allow-listed rather than denied, which is the documented residual risk: a secret
sitting in a path the worker can read is readable by the worker. Keep credentials out of
those paths and use `secrets_env` so that anything echoed back is scrubbed.

## `agents[]`

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `id` | string | required | Unique id used in tasks, events and evidence. |
| `adapter` | string | required | `opencode` or `mock`. |
| `executable` | string | required | Binary name or absolute path. Resolved and fingerprinted at dispatch. |
| `model` | string | required | Requested model. Observed model is recorded separately and never assumed equal. |
| `permission_mode` | string | `"read_only"` | `read_only` or `workspace_write`. |
| `network` | string | `"none"` | `none` or `model_egress`. |
| `timeout_s` | int | `300` | Wall-clock limit for one worker. |
| `env_allow` | array | `PATH`, `LANG`, `LC_ALL`, `TERM`, `TZ`, `SSL_CERT_FILE`, `SSL_CERT_DIR` | Names of operator environment variables copied into the worker's environment. The adapter always sets the sandbox's own `HOME`, `PATH` and XDG directories, and those win over an allow-listed name of the same variable. Nothing else from the host environment reaches the worker. |
| `extra_args` | array | `[]` | Extra argv entries, appended as separate arguments. Never a shell string. |
| `enabled` | bool | `true` | Disabled agents stay configured but are never selected. |

## Default configuration

`delegate config init` writes this, with `home` and `store` empty:

```json
{
  "version": 1,
  "home": "",
  "store": "",
  "log_level": "INFO",
  "secrets_env": [],
  "policy": {
    "require_isolation": true,
    "allow_shared_network": false,
    "allow_unattended": false,
    "require_fresh_evidence": true,
    "require_verified_approval": false,
    "evidence_ttl_hours": 168,
    "max_concurrency": 4,
    "max_attempts": 2,
    "allowed_permission_modes": ["read_only", "workspace_write"],
    "budget": {"max_total_cost_usd": 0.0, "max_workers": 32, "max_wall_clock_s": 3600}
  },
  "isolation": {
    "backend": "landlock",
    "read_only_paths": ["/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ssl",
                        "/etc/ca-certificates", "/etc/resolv.conf", "/etc/hosts",
                        "/etc/nsswitch.conf", "/etc/passwd", "/etc/group",
                        "/etc/localtime", "/etc/ld.so.cache"],
    "max_file_size_mb": 256,
    "max_processes": 0,
    "cpu_seconds": 1800,
    "memory_mb": 4096,
    "network_allowed_ports": [443]
  },
  "agents": [
    {"id": "mock-ok", "adapter": "mock", "executable": "mock", "model": "mock/deterministic", "network": "none"},
    {"id": "opencode-free", "adapter": "opencode", "executable": "opencode",
     "model": "opencode/nemotron-3.5-lightning-free", "permission_mode": "workspace_write",
     "network": "model_egress"}
  ]
}
```
