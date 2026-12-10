# ADR-0001: Modular monolith, standard library only

Status: ACCEPTED (D1)

## Context
DeleGATE coordinates a handful of local worker processes for one user. Expected volume is tens
of tasks per day and tens of thousands of event rows at most.

## Decision
One Python package with explicit module boundaries, SQLite for persistence, threads for
concurrency, no third-party runtime dependency.

## Consequences
- Installation is `pip install -e .`; no broker, no server, no migration tool.
- Concurrency is limited by the GIL for parsing but not for subprocess I/O, and the real
  bottleneck is the agents themselves.
- If multi-user or multi-host becomes a requirement, `store.py` and the scheduler in
  `orchestration.py` are the seams to replace.
