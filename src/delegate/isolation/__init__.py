"""Isolation envelope.

Charter rule 3: a git worktree, working directory, prompt, skill, or terminal pane is
*not* a security boundary. The envelope is what actually confines a worker, and it must
be verified before dispatch (rule 5) — no silent fallback (rule 5), fail closed.

The default backend is Landlock (Linux >= 5.13, unprivileged): kernel-enforced
filesystem access control plus, on ABI >= 4, TCP bind/connect port rules. It is
combined with ``no_new_privs``, a seccomp syscall deny-list, and rlimits.

Honest scope limits (see docs/architecture/security-and-threat-model.md):
  * Landlock restricts TCP by *port*, not by host. It does not restrict UDP, so DNS
    still resolves. Host-level egress allowlisting is therefore NOT enforced by this
    backend; the ``model_egress`` profile is a documented, explicitly authorised
    downgrade, never a default.
  * Landlock does not mediate ptrace/Unix sockets; the seccomp deny-list and the
    per-worker uid-free process boundary are the supplementary controls.
"""

from .base import (
    ISOLATION_CANARY_ENV,
    IsolationProfile,
    IsolationVerification,
    Rlimits,
    backend_available,
    enforce_in_child,
    verify_profile,
)

__all__ = [
    "ISOLATION_CANARY_ENV",
    "IsolationProfile",
    "IsolationVerification",
    "Rlimits",
    "backend_available",
    "enforce_in_child",
    "verify_profile",
]
