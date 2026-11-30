"""Ensure managed children cannot outlive their application supervisor."""
from __future__ import annotations

import os
import signal


def bind_to_parent() -> None:
    if os.environ.get("MESH_ISOLATED") != "1":
        return
    expected = int(os.environ.get("MESH_PARENT_PID") or 0)
    if not expected or os.getppid() != expected:
        raise SystemExit("MESH supervisor is not available")
    # Linux workers receive SIGTERM from the kernel if the application dies.
    # Do it inside the child rather than a preexec_fn in a threaded HTTP server.
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0:  # PR_SET_PDEATHSIG
        raise SystemExit("Cannot bind MESH worker to supervisor")
    if os.getppid() != expected:  # Close the race between getppid and prctl.
        raise SystemExit("MESH supervisor exited")
