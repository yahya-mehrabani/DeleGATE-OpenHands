"""Adapter registry."""

from __future__ import annotations

from ..errors import ConfigError
from .base import AgentAdapter
from .mock import MockAdapter
from .opencode import OpencodeAdapter

_ADAPTERS: dict[str, AgentAdapter] = {
    "mock": MockAdapter(),
    "opencode": OpencodeAdapter(),
}


def get_adapter(adapter_id: str) -> AgentAdapter:
    try:
        return _ADAPTERS[adapter_id]
    except KeyError:
        raise ConfigError(
            f"no adapter registered for {adapter_id!r}; known: {sorted(_ADAPTERS)}"
        ) from None


def known_adapters() -> tuple[str, ...]:
    return tuple(sorted(_ADAPTERS))


__all__ = ["get_adapter", "known_adapters", "AgentAdapter"]
