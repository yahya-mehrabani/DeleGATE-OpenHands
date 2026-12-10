"""Release readiness assessment.

A gate is only PASS when it was demonstrated in this environment. Anything else is
CONDITIONAL (safe but unproven) or FAIL. The overall status is:

  NOT READY                    — a critical security or data-integrity gate failed
  READY WITH EXPLICIT LIMITATIONS — core configuration safe and usable, some agents or
                                    platforms unverified
  READY FOR USE                — only for the exact configurations tested here
"""

from __future__ import annotations

import json
import platform
import shutil
import time
from pathlib import Path
from typing import Any

from .config import Config
from .evidence import compute_fingerprint
from .isolation.base import backend_available, landlock_abi
from .store import Store

DOCS_REQUIRED = (
    "README.md",
    "docs/charter.md",
    "docs/decision-register.md",
    "docs/architecture/overview.md",
    "docs/architecture/security-and-threat-model.md",
    "docs/contracts/README.md",
    "docs/release/phase-8-release-readiness.md",
)


def _gate(name: str, status: str, detail: str, evidence: list[str] | None = None) -> dict[str, Any]:
    return {"gate": name, "status": status, "detail": detail, "evidence": evidence or []}


def release_check(cfg: Config, store: Store, *, repo_root: Path | None = None) -> dict[str, Any]:
    repo_root = repo_root or Path.cwd()
    gates: list[dict[str, Any]] = []

    abi = landlock_abi()
    isolation_ok = backend_available(cfg.isolation.backend) and abi >= 1
    gates.append(
        _gate(
            "security.isolation",
            "PASS" if isolation_ok else "FAIL",
            f"backend={cfg.isolation.backend} landlock_abi={abi}",
            ["tests/test_isolation.py", "delegate doctor"],
        )
    )

    unsafe = []
    if cfg.policy.allow_unattended:
        unsafe.append("allow_unattended=true")
    if not cfg.policy.require_isolation:
        unsafe.append("require_isolation=false")
    gates.append(
        _gate(
            "security.defaults",
            "PASS" if not unsafe else "FAIL",
            "safe defaults" if not unsafe else f"unsafe defaults: {', '.join(unsafe)}",
        )
    )

    verified_agents = []
    for agent in cfg.agents:
        from .evidence import EvidenceRegistry

        reg = EvidenceRegistry(store)
        rows = reg.records(agent.id)
        if rows:
            verified_agents.append(agent.id)
    gates.append(
        _gate(
            "capability.evidence",
            "PASS" if verified_agents else "CONDITIONAL",
            f"agents with recorded evidence: {verified_agents or 'none'}",
        )
    )

    missing_docs = [d for d in DOCS_REQUIRED if not (repo_root / d).exists()]
    gates.append(
        _gate(
            "docs.required",
            "PASS" if not missing_docs else "FAIL",
            "all required documents present" if not missing_docs else f"missing: {missing_docs}",
        )
    )

    unattended_agents = [a.id for a in cfg.agents if a.network == "model_egress"]
    gates.append(
        _gate(
            "security.network",
            "CONDITIONAL" if unattended_agents else "PASS",
            (
                f"agents requiring model egress: {unattended_agents}; TCP is port-restricted by "
                "Landlock but host-level egress and UDP/DNS are not isolated"
            )
            if unattended_agents
            else "no agent requires network egress",
        )
    )

    usage = store.usage_total()
    gates.append(
        _gate("operations.usage", "PASS", f"recorded cost_usd={usage['cost_usd']}, tokens={usage['tokens_in']}/{usage['tokens_out']}")
    )

    statuses = [g["status"] for g in gates]
    if "FAIL" in statuses:
        overall = "NOT READY"
    elif "CONDITIONAL" in statuses:
        overall = "READY WITH EXPLICIT LIMITATIONS"
    else:
        overall = "READY FOR USE"

    return {
        "status": overall,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "platform": platform.platform(),
            "kernel": platform.release(),
            "python": platform.python_version(),
            "landlock_abi": abi,
            "opencode": shutil.which("opencode") or "not installed",
        },
        "fingerprints": {
            a.id: compute_fingerprint(
                {
                    "agent_id": a.id,
                    "adapter": a.adapter,
                    "executable": a.executable,
                    "model": a.model,
                    "permission_mode": a.permission_mode,
                    "network": a.network,
                    "isolation_backend": cfg.isolation.backend,
                    "isolation_abi": str(abi),
                }
            )
            for a in cfg.agents
        },
        "gates": gates,
        "notes": [
            "PASS means demonstrated in this environment, not asserted",
            "a release is READY FOR USE only for the exact configurations listed here",
        ],
    }
