# Risk register

| ID | Risk | Likelihood | Impact | Level | Mitigation | Residual status |
|----|------|-----------|--------|-------|-----------|-----------------|
| R1 | Host files readable by a worker leak data to it (read allow-list includes `/etc`, `/usr`, `/proc`) | Medium | Medium | Medium | Secrets never placed in the worker environment; documentation states the boundary is write+network, not confidentiality | Open, accepted for single-user scope |
| R2 | A worker exhausts CPU/memory beyond rlimits and degrades the host | Low | Medium | Low | `memory_mb`, `file_size_mb`, `cpu_seconds` rlimits; bounded concurrency | Partially mitigated (no cgroups in this sandbox) |
| R3 | Network port allow-list has no host filter, so an injected worker can reach any host on the allowed port | Medium | High | High | Two-key approval (`network = model_egress` **and** task approves `network_egress`), minimal port set (443), canary proves the port policy is live | Open; needs a host-level egress proxy to close |
| R4 | A worker weakens the tests it must pass | Medium | High | High | Fixture files restored before validation; `diff_nonempty`; hidden checks possible; validation in a separate process after the worker exits | Partially mitigated; checksum allow-list is future work |
| R5 | Agent-managed configuration silently overrides DeleGATE's permission config | High (verified in opencode) | Low | Low | DeleGATE never relies on agent permissions for the boundary (D12); the kernel enforces what matters | Mitigated by design |
| R6 | Agent binary is replaced (supply chain) and behaves differently | Low | High | Medium | Fingerprint includes executable digest; drift invalidates evidence; dispatch refused until re-diagnosed | Mitigated |
| R7 | Diagnostics contradict each other (e.g. headless verified, then fails) | Low | Medium | Low | `contradicted` always blocks; provenance kept; re-diagnosis required | Mitigated |
| R8 | Crash leaves orphaned attempts and stale workspaces | Medium | Low | Low | `delegate recover` → `unknown`, workspace cleanup; process-group kill + orphan sweep | Mitigated |
| R9 | Secret appears in output in a transformed form the redactor does not match | Medium | Medium | Medium | Literal + fragment + known-shape redaction across all artifact classes | Open, documented (R6 of the threat model) |
| R10 | Token/cost blowout on a paid model | Medium | Medium | Medium | Per-task budget, bounded concurrency, usage recording; cost ceiling optional | Partially mitigated (free model used here) |
| R11 | DeleGATE's own store grows without bound (artifacts, in-memory turn buffer) | Low | Low | Low | Artifacts per task directory, prunable; in-memory turns are prunable but not persisted (dependency-free SQLite) | Accepted, documented |
| R12 | Unsupported platform is assumed to work | Low | High | Medium | `doctor` reports ABI; dispatch `blocked` where Landlock is missing; support matrix states unverified platforms | Mitigated by refusal |

## Security findings summary

All P0 abuse cases in `docs/architecture/security-and-threat-model.md` have a passing test in the
release run. No P0 defect is open. Of the residual risks, R3 and R4 are the two that a future
release should close first (egress proxy, protected test harness).
