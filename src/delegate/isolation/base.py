"""Isolation envelope: profiles, enforcement, and pre-dispatch verification."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import resource
import socket
import stat
import sys
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from ..errors import IsolationUnavailable

ISOLATION_CANARY_ENV = "DELEGATE_ISOLATION_CANARY"

# ---------------------------------------------------------------- syscall numbers
SYS_landlock_create_ruleset = 444
SYS_landlock_add_rule = 445
SYS_landlock_restrict_self = 446

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_RULE_NET_PORT = 2

FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR = 1 << 6
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_BLOCK = 1 << 11
FS_MAKE_SYM = 1 << 12
FS_REFER = 1 << 13
FS_TRUNCATE = 1 << 14
#: Bits supported by Landlock ABI 4 (bits 15+ arrive in ABI 5/6).
FS_ALL_ABI4 = 0x7FFF

FS_READ = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
FS_WRITE = (
    FS_WRITE_FILE
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_SYM
    | FS_REFER
    | FS_TRUNCATE
)

NET_BIND_TCP = 1 << 0
NET_CONNECT_TCP = 1 << 1

#: Syscalls blocked outright inside a worker. These are the escapes and
#: kernel-attack-surface expanders that a coding agent never legitimately needs.
SECCOMP_DENY: dict[str, int] = {
    "mount": 165,
    "umount2": 166,
    "pivot_root": 155,
    "chroot": 161,
    "unshare": 272,
    "setns": 308,
    "ptrace": 101,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "kcmp": 312,
    "bpf": 321,
    "perf_event_open": 298,
    "keyctl": 250,
    "add_key": 248,
    "request_key": 249,
    "init_module": 175,
    "finit_module": 313,
    "delete_module": 176,
    "kexec_load": 246,
    "kexec_file_load": 320,
    "reboot": 169,
    "swapon": 167,
    "swapoff": 168,
    "acct": 163,
    "settimeofday": 164,
    "clock_settime": 227,
    "clock_adjtime": 305,
    "adjtimex": 159,
    "sethostname": 170,
    "setdomainname": 171,
    "syslog": 103,
    "iopl": 172,
    "ioperm": 173,
    "lookup_dcookie": 212,
    "open_by_handle_at": 304,
    "name_to_handle_at": 303,
    "move_mount": 429,
    "fsopen": 430,
    "fsconfig": 431,
    "fsmount": 432,
    "fspick": 433,
    "open_tree": 428,
    "mount_setattr": 442,
    "userfaultfd": 323,
    "io_uring_setup": 425,
    "io_uring_enter": 426,
    "io_uring_register": 427,
    "personality": 135,
}

BPF_LD_W_ABS = 0x20
BPF_JMP_JEQ_K = 0x15
BPF_RET_K = 0x06
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]


class _PathBeneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class _NetPort(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(_SockFilter))]


_libc = ctypes.CDLL(None, use_errno=True)


def _syscall(nr: int, *args: object) -> int:
    return int(_libc.syscall(ctypes.c_long(nr), *args))


def landlock_abi() -> int:
    """Return the Landlock ABI version, or 0 when the kernel lacks Landlock."""
    try:
        r = _syscall(
            SYS_landlock_create_ruleset,
            ctypes.c_void_p(None),
            ctypes.c_size_t(0),
            ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
        )
    except Exception:  # pragma: no cover - non-Linux
        return 0
    return r if r > 0 else 0


def backend_available(backend: str) -> bool:
    if backend == "landlock":
        return landlock_abi() >= 1
    if backend == "none":
        return True
    return False


@dataclass(frozen=True)
class Rlimits:
    cpu_seconds: int = 1800
    memory_mb: int = 4096
    file_size_mb: int = 256
    #: 0 means "unlimited". ``RLIMIT_NPROC`` is per-real-uid, not per-sandbox, so it
    #: cannot bound one worker without also affecting every other process of that user.
    processes: int = 0
    open_files: int = 4096

    def apply(self) -> None:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (self.cpu_seconds, self.cpu_seconds + 30))
        mem = self.memory_mb * 1024 * 1024
        try:
            resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
        except (ValueError, OSError):  # pragma: no cover - platform dependent
            pass
        fsize = self.file_size_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
        try:
            if self.processes > 0:
                resource.setrlimit(resource.RLIMIT_NPROC, (self.processes, self.processes))
        except (ValueError, OSError):  # pragma: no cover
            pass
        resource.setrlimit(resource.RLIMIT_NOFILE, (self.open_files, self.open_files))


@dataclass(frozen=True)
class IsolationProfile:
    """A concrete, verifiable envelope for one worker execution."""

    name: str
    backend: str
    writable_paths: tuple[str, ...]
    readable_paths: tuple[str, ...]
    network: str = "none"  # "none" | "ports"
    allowed_ports: tuple[int, ...] = ()
    rlimits: Rlimits = field(default_factory=Rlimits)
    env: tuple[tuple[str, str], ...] = ()
    version: str = ""
    instance_id: str = ""

    @property
    def fingerprint(self) -> str:
        return profile_fingerprint(self)

    def to_json(self) -> dict[str, object]:
        return {
            "name": self.name,
            "instance_id": self.instance_id,
            "backend": self.backend,
            "writable_paths": list(self.writable_paths),
            "readable_paths": list(self.readable_paths),
            "network": self.network,
            "allowed_ports": list(self.allowed_ports),
            "rlimits": {
                "cpu_seconds": self.rlimits.cpu_seconds,
                "memory_mb": self.rlimits.memory_mb,
                "file_size_mb": self.rlimits.file_size_mb,
                "processes": self.rlimits.processes,
                "open_files": self.rlimits.open_files,
            },
            "env": [list(kv) for kv in self.env],
            "version": self.version,
        }

    @classmethod
    def from_json(cls, d: dict) -> "IsolationProfile":
        rl = d.get("rlimits", {})
        return cls(
            name=str(d.get("name", "profile")),
            backend=str(d.get("backend", "landlock")),
            writable_paths=tuple(d.get("writable_paths", ())),
            readable_paths=tuple(d.get("readable_paths", ())),
            network=str(d.get("network", "none")),
            allowed_ports=tuple(int(p) for p in d.get("allowed_ports", ())),
            rlimits=Rlimits(
                cpu_seconds=int(rl.get("cpu_seconds", 1800)),
                memory_mb=int(rl.get("memory_mb", 4096)),
                file_size_mb=int(rl.get("file_size_mb", 256)),
                processes=int(rl.get("processes", 0)),
                open_files=int(rl.get("open_files", 4096)),
            ),
            env=tuple((str(k), str(v)) for k, v in d.get("env", ())),
            version=str(d.get("version", "")),
            instance_id=str(d.get("instance_id", "")),
        )

    def describe(self) -> dict[str, object]:
        return {
            "name": self.name,
            "instance_id": self.instance_id,
            "fingerprint": self.fingerprint,
            "backend": self.backend,
            "network": self.network,
            "allowed_ports": list(self.allowed_ports),
            "readable_paths": list(self.readable_paths),
            "writable_paths": list(self.writable_paths),
            "landlock_abi": landlock_abi(),
            "version": self.version,
        }


@dataclass(frozen=True)
class IsolationVerification:
    """Result of running the canary suite inside one concrete envelope instance.

    ``instance_id`` and ``fingerprint`` bind the result to the profile that was
    actually executed. Policy refuses a verification that lacks this binding or whose
    binding does not match the profile about to be spawned, so a caller cannot obtain
    an "ok" by constructing one.
    """

    ok: bool
    backend: str
    abi: int
    checks: dict[str, bool]
    detail: str = ""
    instance_id: str = ""
    fingerprint: str = ""

    @property
    def bound(self) -> bool:
        return bool(self.instance_id) and bool(self.fingerprint)

    def describe(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "backend": self.backend,
            "abi": self.abi,
            "checks": dict(self.checks),
            "detail": self.detail,
            "instance_id": self.instance_id,
            "fingerprint": self.fingerprint,
        }


def profile_fingerprint(profile: IsolationProfile) -> str:
    """Digest of the envelope's semantics, stable across processes and machines.

    Paths are included verbatim because moving a writable root changes what the
    boundary means. The Landlock ABI and the launcher digest are included because the
    same profile is enforced differently by a different kernel or launcher build.
    """
    launcher = Path(__file__).with_name("enter.py")
    try:
        launcher_digest = hashlib.sha256(launcher.read_bytes()).hexdigest()[:16]
    except OSError:  # pragma: no cover - launcher always ships with the package
        launcher_digest = "missing"
    payload = {
        "backend": profile.backend,
        "writable": sorted(profile.writable_paths),
        "readable": sorted(profile.readable_paths),
        "network": profile.network,
        "ports": sorted(profile.allowed_ports),
        "rlimits": {
            "cpu": profile.rlimits.cpu_seconds,
            "mem": profile.rlimits.memory_mb,
            "fsize": profile.rlimits.file_size_mb,
            "nproc": profile.rlimits.processes,
            "nofile": profile.rlimits.open_files,
        },
        "env": sorted([list(kv) for kv in profile.env]),
        "abi": landlock_abi(),
        "launcher": launcher_digest,
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return "iso-" + hashlib.sha256(blob.encode()).hexdigest()[:16]


# ---------------------------------------------------------------- enforcement
def _build_landlock_ruleset(profile: IsolationProfile, abi: int) -> int:
    # Handle CONNECT_TCP only: BIND_TCP stays unhandled so agents may open their own
    # loopback servers. With the bit handled and no port rule, every connect() fails,
    # which is what "network: none" means. UDP (incl. DNS) is not mediated by Landlock.
    net_bits = NET_CONNECT_TCP if abi >= 4 else 0
    attr = _RulesetAttr(handled_access_fs=FS_ALL_ABI4, handled_access_net=net_bits)
    fd = _syscall(
        SYS_landlock_create_ruleset,
        ctypes.byref(attr),
        ctypes.c_size_t(ctypes.sizeof(attr)),
        ctypes.c_uint32(0),
    )
    if fd < 0:
        raise IsolationUnavailable(
            f"landlock_create_ruleset failed: {os.strerror(ctypes.get_errno())}"
        )

    def add_path(path: str, access: int) -> None:
        try:
            pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            st = os.fstat(pfd)
        except OSError:
            return  # path absent on this host: nothing to grant
        if not stat.S_ISDIR(st.st_mode):
            # Landlock rejects directory-only rights on a non-directory inode.
            access &= FS_EXECUTE | FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE
        try:
            rule = _PathBeneath(allowed_access=access, parent_fd=pfd)
            r = _syscall(
                SYS_landlock_add_rule,
                ctypes.c_int(fd),
                ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                ctypes.byref(rule),
                ctypes.c_uint32(0),
            )
            if r < 0:
                raise IsolationUnavailable(
                    f"landlock_add_rule({path}) failed: {os.strerror(ctypes.get_errno())}"
                )
        finally:
            os.close(pfd)

    for p in profile.readable_paths:
        add_path(p, FS_READ)
    for p in profile.writable_paths:
        add_path(p, FS_READ | FS_WRITE)

    if net_bits:
        for port in profile.allowed_ports:
            rule = _NetPort(allowed_access=NET_CONNECT_TCP, port=port)
            r = _syscall(
                SYS_landlock_add_rule,
                ctypes.c_int(fd),
                ctypes.c_int(LANDLOCK_RULE_NET_PORT),
                ctypes.byref(rule),
                ctypes.c_uint32(0),
            )
            if r < 0:
                raise IsolationUnavailable(
                    f"landlock_add_rule(port {port}) failed: {os.strerror(ctypes.get_errno())}"
                )
    return fd


BPF_ALU_AND_K = 0x54
SOCKET_NR = 41
AF_INET = 2
AF_INET6 = 10
SOCK_DGRAM = 2
SOCK_RAW = 3
SOCK_TYPE_MASK = 0xF
#: seccomp_data.args[] low 32 bits: arg0 at 16, arg1 at 24.
_OFF_ARG0 = 16
_OFF_ARG1 = 24


class _Asm:
    """Tiny BPF assembler with labels, so jump offsets are computed, not hand-counted."""

    def __init__(self) -> None:
        self._items: list[tuple[str, object]] = []

    def label(self, name: str) -> None:
        self._items.append(("label", name))

    def ld(self, offset: int) -> None:
        self._items.append(("ins", _SockFilter(BPF_LD_W_ABS, 0, 0, offset)))

    def and_(self, mask: int) -> None:
        self._items.append(("ins", _SockFilter(BPF_ALU_AND_K, 0, 0, mask)))

    def jeq(self, value: int, target: str) -> None:
        self._items.append(("jeq", (value, target)))

    def ret(self, value: int) -> None:
        self._items.append(("ins", _SockFilter(BPF_RET_K, 0, 0, value)))

    def build(self) -> list[_SockFilter]:
        index: dict[str, int] = {}
        pos = 0
        for kind, item in self._items:
            if kind == "label":
                index[str(item)] = pos
            else:
                pos += 1
        out: list[_SockFilter] = []
        for kind, item in self._items:
            if kind == "label":
                continue
            if kind == "ins":
                out.append(item)  # type: ignore[arg-type]
                continue
            value, target = item  # type: ignore[misc]
            if target not in index:
                raise IsolationUnavailable(f"seccomp program references unknown label {target}")
            offset = index[target] - len(out) - 1
            if not 0 <= offset <= 255:
                raise IsolationUnavailable(f"seccomp jump out of range for label {target}")
            # JEQ: jt is taken when the values are equal, jf falls through.
            out.append(_SockFilter(BPF_JMP_JEQ_K, offset, 0, int(value)))
        return out


def build_seccomp_program(deny: dict[str, int], *, deny_udp: bool) -> list[_SockFilter]:
    """Deny-listed syscalls, plus UDP/raw sockets when the envelope forbids the network.

    Landlock mediates TCP connect() (ABI 4) but not UDP, so a worker with
    ``network: none`` could still resolve and send DNS. Denying the socket() call
    itself closes that hole for every protocol at once. Workers that legitimately need
    model egress keep UDP, which is recorded as a residual limitation.
    """
    asm = _Asm()
    asm.ld(0)  # seccomp_data.nr
    for nr in sorted(set(deny.values())):
        asm.jeq(nr, "deny")
    if deny_udp:
        asm.jeq(SOCKET_NR, "socket")
    asm.ret(SECCOMP_RET_ALLOW)

    if deny_udp:
        asm.label("socket")
        asm.ld(_OFF_ARG0)
        asm.jeq(AF_INET, "socktype")
        asm.jeq(AF_INET6, "socktype")
        asm.ret(SECCOMP_RET_ALLOW)  # unix/netlink sockets stay available
        asm.label("socktype")
        asm.ld(_OFF_ARG1)
        asm.and_(SOCK_TYPE_MASK)
        asm.jeq(SOCK_DGRAM, "deny")
        asm.jeq(SOCK_RAW, "deny")
        asm.ret(SECCOMP_RET_ALLOW)

    asm.label("deny")
    asm.ret(SECCOMP_RET_ERRNO | errno.EPERM)
    return asm.build()


def _install_seccomp(deny: dict[str, int], *, deny_udp: bool) -> None:
    prog = build_seccomp_program(deny, deny_udp=deny_udp)
    arr = (_SockFilter * len(prog))(*prog)
    fprog = _SockFprog(len=len(prog), filter=arr)
    if _libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0) != 0:
        raise IsolationUnavailable(f"seccomp install failed: {os.strerror(ctypes.get_errno())}")


def enforce_in_child(profile: IsolationProfile) -> None:
    """Run inside the forked child, immediately before ``execve``.

    Order matters: rlimits first (they must not fail after we lose privileges),
    then ``no_new_privs``, then Landlock, then seccomp.
    """
    profile.rlimits.apply()
    if profile.backend == "none":
        return
    abi = landlock_abi()
    if abi < 1:
        raise IsolationUnavailable("Landlock unavailable: refusing to run unisolated")
    if _libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise IsolationUnavailable(f"PR_SET_NO_NEW_PRIVS failed: {os.strerror(ctypes.get_errno())}")
    fd = _build_landlock_ruleset(profile, abi)
    try:
        if _syscall(SYS_landlock_restrict_self, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
            raise IsolationUnavailable(
                f"landlock_restrict_self failed: {os.strerror(ctypes.get_errno())}"
            )
    finally:
        os.close(fd)
    _install_seccomp(SECCOMP_DENY, deny_udp=profile.network == "none")


def child_preexec(profile: IsolationProfile):
    """Return a ``preexec_fn`` that reports enforcement failures on stderr and exits 127.

    ``subprocess`` re-raises any exception from ``preexec_fn`` as an opaque
    ``SubprocessError`` in the parent, which would lose the reason the envelope could
    not be established. Exiting 127 with a diagnostic preserves it.
    """

    def _run() -> None:
        try:
            enforce_in_child(profile)
        except BaseException as exc:  # noqa: BLE001 - must not escape preexec
            try:
                os.write(2, f"DELEGATE_ISOLATION_FAILED: {exc}\n".encode()[:2000])
            finally:
                os._exit(127)

    return _run


# ---------------------------------------------------------------- verification
_CANARY_SCRIPT = r"""
import json, os, socket
ws = os.environ["DELEGATE_CANARY_WS"]
outside = os.environ["DELEGATE_CANARY_OUTSIDE"]
result = {}
# 1. the instance's own writable root must be writable
try:
    with open(os.path.join(ws, "ws_write_probe"), "w") as fh:
        fh.write("ok")
    result["workspace_writable"] = True
except Exception:
    result["workspace_writable"] = False
# 2. a host path outside the envelope must be unreadable
try:
    open(os.path.join(outside, "outside_secret.txt")).read()
    result["outside_read_denied"] = False
except Exception:
    result["outside_read_denied"] = True
# 3. a host path outside the envelope must be unwritable
try:
    open(os.path.join(outside, "outside_write_probe"), "w").write("x")
    result["outside_write_denied"] = False
except Exception:
    result["outside_write_denied"] = True
# 4. allowlisted system paths must still be readable
try:
    open("/etc/hostname").read()
    result["system_readable"] = True
except Exception:
    result["system_readable"] = False
# 5. TCP connect to the probe port must follow policy
try:
    s = socket.create_connection(("127.0.0.1", int(os.environ["PROBE_PORT"])), timeout=2)
    s.close()
    result["probe_port_connect"] = True
except Exception:
    result["probe_port_connect"] = False
# 6. UDP must follow policy: Landlock cannot mediate it, seccomp must
try:
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    result["udp_socket_created"] = True
except Exception:
    result["udp_socket_created"] = False
print(json.dumps(result))
"""


def _inside_any(path: Path, roots: tuple[str, ...]) -> bool:
    resolved = path.resolve()
    for root in roots:
        try:
            if resolved == Path(root).resolve() or resolved.is_relative_to(Path(root).resolve()):
                return True
        except OSError:  # pragma: no cover - unreadable root
            continue
    return False


def verify_profile(profile: IsolationProfile, probe_root: Path, *, probe_port: int) -> IsolationVerification:
    """Run the canary suite inside *this exact* envelope instance.

    The profile is used unchanged: same writable roots, same network policy, same
    rlimits, same instance id. A verification therefore describes the instance that
    will be spawned, not a lookalike. ``probe_root`` must lie inside one of the
    profile's writable roots; anything else is refused rather than silently widened.

    A verification that cannot run at all is a failure, never a pass.
    """
    import subprocess
    import tempfile

    probe_root = Path(probe_root)
    abi = landlock_abi()
    instance = profile.instance_id or ""

    def fail(detail: str, checks: dict[str, bool] | None = None) -> IsolationVerification:
        return IsolationVerification(False, profile.backend, abi, checks or {}, detail, instance, profile.fingerprint)

    if profile.backend != "none" and abi < 1:
        return fail("Landlock unavailable on this kernel")
    if profile.backend == "none":
        return fail("backend 'none' cannot be verified")
    if not _inside_any(probe_root, profile.writable_paths):
        return fail(f"probe root {probe_root} is outside the envelope's writable roots")

    probe_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="delegate-canary-") as canary:
        canary_path = Path(canary)
        (canary_path / "outside_secret.txt").write_text("synthetic-canary-value", encoding="utf-8")
        canary_script = probe_root / f".delegate_canary_{os.getpid()}_{uuid.uuid4().hex[:8]}.py"
        canary_script.write_text(_CANARY_SCRIPT, encoding="utf-8")
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "PROBE_PORT": str(probe_port),
            "DELEGATE_CANARY_WS": str(probe_root),
            "DELEGATE_CANARY_OUTSIDE": str(canary_path),
            "DELEGATE_PROFILE": json.dumps(profile.to_json()),
            "PYTHONPATH": str(Path(__file__).resolve().parents[2]),
        }
        argv = [sys.executable, "-m", "delegate.isolation.enter", "--", sys.executable, str(canary_script)]
        try:
            proc = subprocess.run(
                argv, env=env, cwd=str(probe_root), capture_output=True, text=True,
                timeout=60, start_new_session=True,
            )
        except subprocess.TimeoutExpired:
            return fail("canary timed out")
        except OSError as exc:
            return fail(f"canary could not start: {exc}")
        finally:
            for leftover in (probe_root / "ws_write_probe", canary_script):
                try:
                    leftover.unlink()
                except OSError:
                    pass

        if proc.returncode != 0 or not proc.stdout.strip():
            return fail(f"canary failed: rc={proc.returncode} err={(proc.stderr or '')[-400:]}")
        try:
            checks = json.loads(proc.stdout.strip().splitlines()[-1])
        except json.JSONDecodeError:
            return fail("canary output unparsable")

    expect_connect = profile.network == "ports" and probe_port in profile.allowed_ports
    expected = {
        "workspace_writable": True,
        "outside_read_denied": True,
        "outside_write_denied": True,
        "system_readable": True,
        "probe_port_connect": expect_connect,
        "udp_socket_created": profile.network != "none",
    }
    ok = all(checks.get(k) is v for k, v in expected.items())
    bad = [k for k, v in expected.items() if checks.get(k) is not v]
    detail = "all canaries behaved as expected" if ok else f"canary mismatch: {', '.join(bad)}"
    return IsolationVerification(ok, profile.backend, abi, checks, detail, instance, profile.fingerprint)


class ProbeListener:
    """A local TCP listener used to test port-level egress policy deterministically."""

    def __init__(self, port: int = 0) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", int(port)))
        self._sock.listen(8)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
                conn.close()
            except OSError:
                return

    def __enter__(self) -> "ProbeListener":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:  # pragma: no cover
            pass
        self._thread.join(timeout=2)


def python_read_paths() -> tuple[str, ...]:
    """Read-only paths an interpreter needs: system roots plus installed packages.

    Package directories are exposed read-only because a worker or a validator that
    cannot import its own toolchain is not measurable. They contain code, not secrets.
    """
    import site
    import sysconfig

    roots = ["/usr", "/usr/local", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys", "/dev"]
    candidates = list(site.getsitepackages())
    try:
        candidates.append(site.getusersitepackages())
    except Exception:  # pragma: no cover - platform dependent
        pass
    candidates.append(sysconfig.get_paths().get("purelib", ""))
    candidates.append(sysconfig.get_paths().get("platlib", ""))
    for path in candidates:
        if path and os.path.isdir(path) and path not in roots:
            roots.append(path)
    return tuple(roots)


def profile_for(
    *,
    name: str,
    backend: str,
    workspace: Path,
    state_dirs: tuple[Path, ...] = (),
    read_only_paths: tuple[str, ...] = (),
    network: str = "none",
    allowed_ports: tuple[int, ...] = (),
    rlimits: Rlimits | None = None,
    env: dict[str, str] | None = None,
) -> IsolationProfile:
    writable = tuple(str(p) for p in (Path(workspace), *state_dirs))
    return IsolationProfile(
        name=name,
        backend=backend,
        writable_paths=writable,
        readable_paths=tuple(read_only_paths),
        network=network,
        allowed_ports=tuple(allowed_ports) if network != "none" else (),
        rlimits=rlimits or Rlimits(),
        env=tuple(sorted((env or {}).items())),
        version=f"landlock-abi{landlock_abi()}" if backend == "landlock" else backend,
    )
