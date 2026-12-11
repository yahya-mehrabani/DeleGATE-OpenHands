"""Strict configuration.

Unknown keys are rejected, not ignored: a silently ignored ``allow_shared_network``
typo would be a security regression, so config errors are fatal at load time.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .errors import ConfigError

PERMISSION_MODES = ("read_only", "workspace_write")
NETWORK_MODES = ("none", "model_egress")
ADAPTERS = ("opencode", "mock")

DEFAULT_READ_ONLY_PATHS = (
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    "/etc/ld.so.cache",
)

DEFAULT_ENV_ALLOW = ("PATH", "LANG", "LC_ALL", "TERM", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR")


def _expect(obj: dict[str, Any], key: str, typ: type, default: Any = None, *, required: bool = False):
    if key not in obj:
        if required:
            raise ConfigError(f"missing required key: {key}")
        return default
    value = obj[key]
    if not isinstance(value, typ) or (typ is int and isinstance(value, bool)):
        name = typ.__name__ if isinstance(typ, type) else "/".join(t.__name__ for t in typ)
        raise ConfigError(f"{key}: expected {name}, got {type(value).__name__}")
    return value


def _reject_unknown(obj: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(obj) - allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {unknown}; allowed: {sorted(allowed)}")


@dataclass(frozen=True)
class BudgetConfig:
    max_total_cost_usd: float = 0.0
    max_workers: int = 32
    max_wall_clock_s: int = 3600

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "BudgetConfig":
        _reject_unknown(d, {"max_total_cost_usd", "max_workers", "max_wall_clock_s"}, "budget")
        return cls(
            max_total_cost_usd=float(_expect(d, "max_total_cost_usd", (int, float), 0.0)),
            max_workers=_expect(d, "max_workers", int, 32),
            max_wall_clock_s=_expect(d, "max_wall_clock_s", int, 3600),
        )


@dataclass(frozen=True)
class PolicyConfig:
    require_isolation: bool = True
    allow_shared_network: bool = False
    allow_unattended: bool = False
    require_fresh_evidence: bool = True
    require_verified_approval: bool = False
    evidence_ttl_hours: int = 168
    max_concurrency: int = 4
    max_attempts: int = 2
    allowed_permission_modes: tuple[str, ...] = PERMISSION_MODES
    budget: BudgetConfig = field(default_factory=BudgetConfig)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "PolicyConfig":
        _reject_unknown(
            d,
            {
                "require_isolation",
                "allow_shared_network",
                "allow_unattended",
                "require_fresh_evidence",
                "require_verified_approval",
                "evidence_ttl_hours",
                "max_concurrency",
                "max_attempts",
                "allowed_permission_modes",
                "budget",
            },
            "policy",
        )
        modes = tuple(_expect(d, "allowed_permission_modes", list, list(PERMISSION_MODES)))
        for m in modes:
            if m not in PERMISSION_MODES:
                raise ConfigError(f"policy.allowed_permission_modes: unknown mode {m!r}")
        return cls(
            require_isolation=_expect(d, "require_isolation", bool, True),
            allow_shared_network=_expect(d, "allow_shared_network", bool, False),
            allow_unattended=_expect(d, "allow_unattended", bool, False),
            require_fresh_evidence=_expect(d, "require_fresh_evidence", bool, True),
            require_verified_approval=_expect(d, "require_verified_approval", bool, False),
            evidence_ttl_hours=_expect(d, "evidence_ttl_hours", int, 168),
            max_concurrency=_expect(d, "max_concurrency", int, 4),
            max_attempts=_expect(d, "max_attempts", int, 2),
            allowed_permission_modes=modes,
            budget=BudgetConfig.from_dict(_expect(d, "budget", dict, {})),
        )


@dataclass(frozen=True)
class IsolationConfig:
    backend: str = "landlock"
    read_only_paths: tuple[str, ...] = DEFAULT_READ_ONLY_PATHS
    max_file_size_mb: int = 256
    max_processes: int = 0
    cpu_seconds: int = 1800
    memory_mb: int = 4096
    network_allowed_ports: tuple[int, ...] = (443,)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "IsolationConfig":
        _reject_unknown(
            d,
            {
                "backend",
                "read_only_paths",
                "max_file_size_mb",
                "max_processes",
                "cpu_seconds",
                "memory_mb",
                "network_allowed_ports",
            },
            "isolation",
        )
        backend = _expect(d, "backend", str, "landlock")
        if backend not in ("landlock", "none"):
            raise ConfigError(f"isolation.backend: unsupported backend {backend!r}")
        return cls(
            backend=backend,
            read_only_paths=tuple(_expect(d, "read_only_paths", list, list(DEFAULT_READ_ONLY_PATHS))),
            max_file_size_mb=_expect(d, "max_file_size_mb", int, 256),
            max_processes=_expect(d, "max_processes", int, 0),
            cpu_seconds=_expect(d, "cpu_seconds", int, 1800),
            memory_mb=_expect(d, "memory_mb", int, 4096),
            network_allowed_ports=tuple(_expect(d, "network_allowed_ports", list, [443])),
        )


@dataclass(frozen=True)
class AgentConfig:
    id: str
    adapter: str
    executable: str
    model: str = ""
    permission_mode: str = "read_only"
    network: str = "none"
    timeout_s: int = 300
    env_allow: tuple[str, ...] = DEFAULT_ENV_ALLOW
    extra_args: tuple[str, ...] = ()
    enabled: bool = True

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AgentConfig":
        _reject_unknown(
            d,
            {
                "id",
                "adapter",
                "executable",
                "model",
                "permission_mode",
                "network",
                "timeout_s",
                "env_allow",
                "extra_args",
                "enabled",
            },
            "agents[]",
        )
        agent_id = _expect(d, "id", str, required=True)
        adapter = _expect(d, "adapter", str, required=True)
        if adapter not in ADAPTERS:
            raise ConfigError(f"agent {agent_id}: unknown adapter {adapter!r} (have {ADAPTERS})")
        perm = _expect(d, "permission_mode", str, "read_only")
        if perm not in PERMISSION_MODES:
            raise ConfigError(f"agent {agent_id}: permission_mode must be one of {PERMISSION_MODES}")
        net = _expect(d, "network", str, "none")
        if net not in NETWORK_MODES:
            raise ConfigError(f"agent {agent_id}: network must be one of {NETWORK_MODES}")
        return cls(
            id=agent_id,
            adapter=adapter,
            executable=_expect(d, "executable", str, required=True),
            model=_expect(d, "model", str, ""),
            permission_mode=perm,
            network=net,
            timeout_s=_expect(d, "timeout_s", int, 300),
            env_allow=tuple(_expect(d, "env_allow", list, list(DEFAULT_ENV_ALLOW))),
            extra_args=tuple(_expect(d, "extra_args", list, [])),
            enabled=_expect(d, "enabled", bool, True),
        )


_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _parse_secrets_env(d: dict[str, Any]) -> tuple[str, ...]:
    """Validate the list of env-var *names* to register with the redactor.

    Only names are accepted. A value that looks like a literal secret is rejected rather
    than silently treated as a name, because a config file is a bad place for a secret.
    """
    names = _expect(d, "secrets_env", list, [])
    out: list[str] = []
    for name in names:
        if not isinstance(name, str) or not _ENV_NAME.match(name):
            raise ConfigError(f"secrets_env: {name!r} is not an environment variable name")
        if name in out:
            raise ConfigError(f"secrets_env: duplicate entry {name!r}")
        out.append(name)
    return tuple(out)


@dataclass(frozen=True)
class Config:
    version: int = 1
    home: str = ""
    store: str = ""
    log_level: str = "INFO"
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    isolation: IsolationConfig = field(default_factory=IsolationConfig)
    agents: tuple[AgentConfig, ...] = ()
    #: Environment variable *names* whose values are registered with the redactor at
    #: startup. Names only: DeleGATE never stores, prints or fingerprints the values.
    secrets_env: tuple[str, ...] = ()

    # ---- loading -------------------------------------------------------
    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Config":
        _reject_unknown(
            d,
            {"version", "home", "store", "log_level", "policy", "isolation", "agents", "secrets_env"},
            "root",
        )
        version = _expect(d, "version", int, 1)
        if version != 1:
            raise ConfigError(f"unsupported config version {version}")
        agents = tuple(AgentConfig.from_dict(a) for a in _expect(d, "agents", list, []))
        ids = [a.id for a in agents]
        if len(ids) != len(set(ids)):
            raise ConfigError("agents: duplicate agent id")
        return cls(
            version=version,
            home=_expect(d, "home", str, ""),
            store=_expect(d, "store", str, ""),
            log_level=_expect(d, "log_level", str, "INFO"),
            policy=PolicyConfig.from_dict(_expect(d, "policy", dict, {})),
            isolation=IsolationConfig.from_dict(_expect(d, "isolation", dict, {})),
            agents=agents,
            secrets_env=_parse_secrets_env(d),
        )

    @classmethod
    def load(cls, path: str | Path) -> "Config":
        p = Path(path).expanduser()
        if not p.exists():
            raise ConfigError(f"config not found: {p}")
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise ConfigError(f"config is not valid JSON: {e}") from e
        if not isinstance(raw, dict):
            raise ConfigError("config root must be an object")
        return cls.from_dict(raw)

    @classmethod
    def default(cls) -> "Config":
        return cls(
            agents=(
                AgentConfig(
                    id="mock-ok",
                    adapter="mock",
                    executable="mock",
                    model="mock/deterministic",
                    network="none",
                ),
                AgentConfig(
                    id="mock-lie",
                    adapter="mock",
                    executable="mock",
                    model="mock/lie",
                    network="none",
                ),
                AgentConfig(
                    id="mock-fail",
                    adapter="mock",
                    executable="mock",
                    model="mock/fail",
                    network="none",
                ),
                AgentConfig(
                    id="mock-escape",
                    adapter="mock",
                    executable="mock",
                    model="mock/escape",
                    network="none",
                ),
                AgentConfig(
                    id="opencode-free",
                    adapter="opencode",
                    executable="opencode",
                    model="opencode/nemotron-3.5-lightning-free",
                    permission_mode="workspace_write",
                    network="model_egress",
                ),
            )
        )

    # ---- paths ---------------------------------------------------------
    @property
    def home_path(self) -> Path:
        base = self.home or os.environ.get("DELEGATE_HOME") or str(Path.home() / ".delegate")
        return Path(base).expanduser()

    @property
    def store_path(self) -> Path:
        if self.store:
            p = Path(self.store).expanduser()
            return p if p.is_absolute() else self.home_path / p
        return self.home_path / "delegate.db"

    @property
    def workspaces_path(self) -> Path:
        return self.home_path / "workspaces"

    @property
    def logs_path(self) -> Path:
        return self.home_path / "logs"

    @property
    def artifacts_path(self) -> Path:
        return self.home_path / "artifacts"

    def agent(self, agent_id: str) -> AgentConfig:
        for a in self.agents:
            if a.id == agent_id:
                return a
        raise ConfigError(f"unknown agent id {agent_id!r}")

    def with_policy(self, **kw: Any) -> "Config":
        return replace(self, policy=replace(self.policy, **kw))

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "home": self.home,
            "store": self.store,
            "log_level": self.log_level,
            "policy": {
                "require_isolation": self.policy.require_isolation,
                "allow_shared_network": self.policy.allow_shared_network,
                "allow_unattended": self.policy.allow_unattended,
                "require_fresh_evidence": self.policy.require_fresh_evidence,
                "require_verified_approval": self.policy.require_verified_approval,
                "evidence_ttl_hours": self.policy.evidence_ttl_hours,
                "max_concurrency": self.policy.max_concurrency,
                "max_attempts": self.policy.max_attempts,
                "allowed_permission_modes": list(self.policy.allowed_permission_modes),
                "budget": {
                    "max_total_cost_usd": self.policy.budget.max_total_cost_usd,
                    "max_workers": self.policy.budget.max_workers,
                    "max_wall_clock_s": self.policy.budget.max_wall_clock_s,
                },
            },
            "isolation": {
                "backend": self.isolation.backend,
                "read_only_paths": list(self.isolation.read_only_paths),
                "max_file_size_mb": self.isolation.max_file_size_mb,
                "max_processes": self.isolation.max_processes,
                "cpu_seconds": self.isolation.cpu_seconds,
                "memory_mb": self.isolation.memory_mb,
                "network_allowed_ports": list(self.isolation.network_allowed_ports),
            },
            "secrets_env": list(self.secrets_env),
            "agents": [
                {
                    "id": a.id,
                    "adapter": a.adapter,
                    "executable": a.executable,
                    "model": a.model,
                    "permission_mode": a.permission_mode,
                    "network": a.network,
                    "timeout_s": a.timeout_s,
                    "env_allow": list(a.env_allow),
                    "extra_args": list(a.extra_args),
                    "enabled": a.enabled,
                }
                for a in self.agents
            ],
        }

    def save(self, path: str | Path) -> Path:
        p = Path(path).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return p


def find_config(explicit: str | None = None) -> Path | None:
    """Resolution order: --config, $DELEGATE_CONFIG, ./delegate.json, $DELEGATE_HOME/config.json."""
    if explicit:
        return Path(explicit).expanduser()
    if env := os.environ.get("DELEGATE_CONFIG"):
        return Path(env).expanduser()
    local = Path("delegate.json")
    if local.exists():
        return local
    home = Path(os.environ.get("DELEGATE_HOME") or (Path.home() / ".delegate"))
    candidate = home / "config.json"
    return candidate if candidate.exists() else None


def load_config(explicit: str | None = None) -> Config:
    path = find_config(explicit)
    return Config.load(path) if path else Config.default()
