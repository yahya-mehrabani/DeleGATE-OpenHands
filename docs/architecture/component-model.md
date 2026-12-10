# Component model

```mermaid
flowchart TB
  subgraph Operator
    CLI[delegate CLI]
  end
  subgraph Core
    ORC[Orchestrator]
    SCH[Stage scheduler<br/>DAG + bounded pool]
    POL[PolicyEngine<br/>pure function]
    SEL[Selector<br/>pin > rules > model(off)]
    REG[EvidenceRegistry]
    ADJ[Adjudicator<br/>validation + outcome]
    STORE[(SQLite<br/>tasks/attempts/evidence/events/usage/audit/kv)]
  end
  subgraph Execution
    WS[WorkspaceProvisioner<br/>worktree | fixtures]
    SUP[ProcessSupervisor<br/>streams, timeout, cancel, reaping]
    LCH[enter launcher<br/>landlock + rlimits]
    AGENT[agent process<br/>opencode | mock]
  end
  subgraph Observation
    EV[EventLog JSONL]
    ART[Artifacts<br/>patch/logs/result.json]
  end
  CLI --> ORC --> SCH --> SEL --> ADJ
  SCH --> POL
  SCH --> WS --> SUP --> LCH --> AGENT
  SUP --> ADJ
  REG --> POL
  ADJ --> STORE
  SUP --> EV
  ADJ --> ART
  ORC --> REG
```

## Responsibilities and contracts

| Component | Owns | Must never |
|-----------|------|-----------|
| Orchestrator | task lifecycle, stage ordering, worker fan-out, recovery | decide permissions |
| PolicyEngine | authorization decisions | perform I/O or consult an LLM |
| Selector | ranking **eligible** candidates | change eligibility or permissions |
| EvidenceRegistry | per-check status for a fingerprint | treat "not tested" as supported |
| WorkspaceProvisioner | per-worker copies, patch capture/apply | share mutable state between workers |
| ProcessSupervisor | process group, streams, limits, teardown | rely on shell string interpolation |
| Isolation launcher | Landlock ruleset, rlimits, `execve` | continue if enforcement fails |
| Adapters | argv/env/parsing/session semantics | claim success or bypass policy |
| Adjudicator | objective checks and terminal outcome | trust agent self-report |

## Dependency direction

`cli → orchestration → {policy, selection, evidence, workspace, runtime, validation, store}`.
`runtime → isolation`. `agents → base` only. No module imports `cli`, and `policy` imports
neither `orchestration` nor `agents`, which keeps it unit-testable and unbypassable.
