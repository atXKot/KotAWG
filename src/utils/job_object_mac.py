"""POSIX process-group guard guaranteeing child process cleanup on GUI shutdown (macOS)."""

from __future__ import annotations

import logging
import os
import signal
from typing import Optional

logger = logging.getLogger("netgate.job_object")


class ProcessJobObject:
    """Tracks child process group IDs on macOS so Mihomo is cleanly terminated on close."""

    def __init__(self) -> None:
        self._pids: list[int] = []

    def assign_process(self, pid_or_handle: int) -> bool:
        """Register a running child PID for guaranteed termination on close()."""
        if pid_or_handle and pid_or_handle > 0 and pid_or_handle not in self._pids:
            self._pids.append(int(pid_or_handle))
            return True
        return False

    def close(self) -> None:
        """Terminate any tracked child process groups cleanly (SIGTERM -> SIGKILL fallback)."""
        for pid in list(self._pids):
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    if hasattr(os, "killpg"):
                        os.killpg(pid, sig)
                    else:
                        os.kill(pid, sig)
                except ProcessLookupError:
                    break
                except (PermissionError, OSError):
                    try:
                        os.kill(pid, sig)
                    except (ProcessLookupError, PermissionError, OSError):
                        break
        self._pids.clear()
