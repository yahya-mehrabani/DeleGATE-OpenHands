# DeleGATE charter

These principles govern every design and code decision in this repository. A change that
weakens one of them is a regression, not a feature. Each principle is referenced by ID
from the decision register, ADRs, tests and release gates.

| ID | Principle |
|----|-----------|
| C1  | The orchestrator is a **role**, not a product. Any agent family may orchestrate; the current CLI is one implementation. |
| C2  | Agent adapters (protocol, session, permissions, output parsing) and runtime adapters (process lifecycle, PTY, timeout, reaping) are **distinct** responsibilities. |
| C3  | Workspace/repository isolation is **not** execution sandboxing. A git worktree, a working directory, a prompt instruction or a terminal pane is not a security boundary. |
| C4  | Unattended execution requires an **enforced and verified** boundary. Detection and monitoring are supplementary controls, never the control itself. |
| C5  | If the required isolation is unavailable, cannot be verified, silently falls back, or fails a canary, the dispatch is **refused** (`blocked`), not downgraded. |
| C6  | Deterministic policy outranks every LLM proposal, worker claim, benchmark result and selector output. Policy is a pure function; nothing can talk it out of a denial. |
| C7  | Missing evidence is **Unknown** — never "supported" and never "unsupported". |
| C8  | Evidence levels are distinct: `declared` < `observed` < `corroborated` < `verified`, plus `unknown` and `contradicted`. Only `verified` (or `corroborated` where policy allows) satisfies a dispatch gate. |
| C9  | Selection is conditional on task, stage and measured evidence. A user pin always wins. |
| C10 | A worker's output is **untrusted data**. Exit code 0, a "done" message or an idle terminal never proves success; only objective checks do. |
| C11 | Nothing outside the pre-authorized scope is auto-approved. Applying a patch, changing policy or enabling a new agent requires a human. |
| C12 | Secrets are never logged, never fingerprinted and never stored in evidence. Redaction covers values and fragments; audit records carry no secret-derived content. |
| C13 | No staging, committing, pushing, publishing, releasing or deploying without explicit authorization. DeleGATE prepares artifacts; it never ships them on its own. |

## Non-goals

- DeleGATE is not a sandbox implementation. It **uses** kernel primitives (Landlock, rlimits)
  and refuses to run when they are absent.
- DeleGATE does not rank agents by reputation, stars or vendor marketing. Only measured,
  fingerprinted evidence counts.
- DeleGATE does not promise universal agent support. A configuration is supported only when
  its acceptance tests pass on that exact configuration.
