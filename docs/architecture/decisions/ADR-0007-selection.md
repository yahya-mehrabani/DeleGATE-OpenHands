# ADR-0007: Rule-based selection first, model selector optional and subordinate

Status: ACCEPTED (D8)

## Context
Routing-quality claims are easy to make and hard to prove. The evidence gathered here does not
show that an LLM selector beats a deterministic rule on held-out tasks.

## Decision
Selection order: user pin, then `eligible` / `cheapest` / `fastest` over **operationally
eligible** candidates using measured metrics, then an optional `model` selector that is disabled
unless explicitly enabled and may only reorder eligible candidates. Policy runs after selection
and can deny the choice.

## Consequences
- The MVP needs no model dependency and no network access to decide anything.
- When enabled, a model selector is audited with rule, reason and evidence version.
