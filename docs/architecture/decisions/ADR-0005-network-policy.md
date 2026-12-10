# ADR-0005: Deny-by-default network with two-key approval for model egress

Status: ACCEPTED (D10)

## Context
A model-backed agent needs to reach its provider; a hostile agent would like to reach anything.
Landlock network rules select ports, not hosts.

## Decision
`isolation.network = none` by default (no connect and no bind at all). An agent configured with
`network = model_egress` runs only when the global policy allows shared egress *and* the task
lists `network_egress` in `approved_effects`. Only configured ports (default 443) are allowed.

## Consequences
- A prompt-injected worker can reach the provider's port on any host (residual risk R3). This is
  the strongest control available without an egress proxy.
- A canary proves the port policy is live on every dispatch.
