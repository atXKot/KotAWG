"""Windows UAC privilege checks and single-instance mutex."""

from __future__ import annotations

import ctypes
import subprocess
import sys
from typing import Optional

ERROR_ALREADY_EXISTS = 183
ERROR_ACCESS_DENIED = 5


def is_admin() -> bool:
    """Return True if the current process has Windows Administrator privileges."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(extra_args: Optional[list[str]] = None) -> bool:
    """Request Windows UAC elevation and relaunch the current application."""
    if sys.platform != "win32":
        return False

    executable = sys.executable
    if getattr(sys, "frozen", False):
        args = list(sys.argv[1:])
    else:
        args = list(sys.argv)

    if extra_args:
        args.extend(extra_args)

    params = subprocess.list2cmdline(args)
    result = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        executable,
        params,
        None,
        1,  # SW_SHOWNORMAL
    )
    # ShellExecuteW returns > 32 on success
    return int(result) > 32


class SingleInstanceGuard:
    """Prevent launching multiple KotAWG instances concurrently on Windows."""

    def __init__(self, mutex_name: str = "Global\\KotAWGGatewaySingletonMutex") -> None:
        self._mutex_name = mutex_name
        self._handle: Optional[int] = None
        self._kernel32 = None
        self.already_running = False

    def acquire(self) -> bool:
        """Acquire named Win32 mutex. Returns True if this is the sole instance."""
        if sys.platform != "win32":
            return True

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool
        self._kernel32 = kernel32

        handle = kernel32.CreateMutexW(None, False, self._mutex_name)
        last_error = ctypes.get_last_error()
        if last_error in (ERROR_ALREADY_EXISTS, ERROR_ACCESS_DENIED):
            if handle:
                kernel32.CloseHandle(ctypes.c_void_p(handle))
            self.already_running = True
            return False
        self._handle = handle
        return bool(handle)

    def release(self) -> None:
        """Release mutex handle."""
        if sys.platform == "win32" and self._handle and self._kernel32 is not None:
            self._kernel32.CloseHandle(ctypes.c_void_p(self._handle))
            self._handle = None
