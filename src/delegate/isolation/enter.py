"""Isolation entry point: apply the envelope, then exec the worker.

Why a launcher instead of ``subprocess`` ``preexec_fn``:

* ``preexec_fn`` runs arbitrary Python between ``fork`` and ``exec`` in a parent that
  may be multi-threaded. Allocator locks can be held by another thread at that moment,
  which deadlocks the child — a real failure observed under concurrent dispatch.
* A launcher is a normal, single-threaded process: it starts unrestricted, imports
  DeleGATE, applies rlimits/no_new_privs/Landlock/seccomp, and only then ``execve``s
  the worker. From that point the worker is confined and the launcher is gone.
* The profile travels in ``DELEGATE_PROFILE`` and is removed from the environment
  before exec, so the worker never sees it.
"""

from __future__ import annotations

import json
import os
import sys


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--":
        argv = argv[1:]
    raw = os.environ.pop("DELEGATE_PROFILE", "")
    if not argv:
        os.write(2, b"DELEGATE_ISOLATION_FAILED: no command supplied\n")
        return 127
    if not raw:
        # Fail closed: never exec a worker without an envelope.
        os.write(2, b"DELEGATE_ISOLATION_FAILED: no isolation profile supplied\n")
        return 127

    from .base import IsolationProfile, enforce_in_child

    try:
        profile = IsolationProfile.from_json(json.loads(raw))
        enforce_in_child(profile)
    except BaseException as exc:  # noqa: BLE001 - must not exec after a failed envelope
        try:
            os.write(2, f"DELEGATE_ISOLATION_FAILED: {exc}\n".encode()[:2000])
        finally:
            os._exit(127)

    try:
        os.execvpe(argv[0], argv, os.environ)
    except OSError as exc:
        os.write(2, f"DELEGATE_ISOLATION_FAILED: exec failed: {exc}\n".encode()[:2000])
        return 127


if __name__ == "__main__":
    sys.exit(main())
