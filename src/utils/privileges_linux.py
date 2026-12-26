"""Linux privilege checks, pkexec fallback elevation, and POSIX single-instance lock."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import IO, Optional

try:
    import fcntl
except ImportError:  # Windows test environments
    fcntl = None  # type: ignore[assignment]

from utils.logger import get_app_data_dir


def is_admin() -> bool:
    """Return True if the current process has root privileges on Linux."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return False


def relaunch_as_admin(extra_args: Optional[list[str]] = None) -> bool:
    """Request Linux root elevation via pkexec and relaunch the current application."""
    if not sys.platform.startswith("linux"):
        return False
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return False

    executable = sys.executable
    if getattr(sys, "frozen", False):
        cmd_parts = [executable] + list(sys.argv[1:])
    else:
        cmd_parts = [executable] + list(sys.argv)
    if extra_args:
        cmd_parts.extend(extra_args)

    env_args = ["env", f"KOTAWG_DATA_DIR={get_app_data_dir()}"]
    for key in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR"):
        val = os.environ.get(key)
        if val:
            env_args.append(f"{key}={val}")

    try:
        proc = subprocess.Popen([pkexec, *env_args, *cmd_parts])
        time.sleep(0.25)
        rc = proc.poll()
        if rc is not None and rc != 0:
            return False
        return True
    except Exception:
        return False


def run_privileged_shell(shell_command: str, prompt: str = "") -> tuple[bool, str]:
    """Execute a shell command as root via pkexec (fallback when systemd helper daemon is absent)."""
    if is_admin():
        proc = subprocess.run(
            ["/bin/sh", "-c", shell_command],
            capture_output=True,
            text=True,
            timeout=120,
        )
        return proc.returncode == 0, (proc.stdout or proc.stderr or "").strip()

    pkexec = shutil.which("pkexec")
    if not pkexec:
        return False, "Не найдена утилита pkexec (PolicyKit). Установите KotAWG через .run установщик."
    try:
        proc = subprocess.run(
            [pkexec, "/bin/sh", "-c", shell_command],
            capture_output=True,
            text=True,
            timeout=180,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        if proc.returncode == 126:
            return False, "User canceled (отмена ввода пароля администратора)."
        return proc.returncode == 0, out
    except subprocess.TimeoutExpired:
        return False, "Превышено время ожидания подтверждения прав администратора."
    except Exception as exc:
        return False, str(exc)


class SingleInstanceGuard:
    """Prevent launching multiple KotAWG instances concurrently on Linux using POSIX flock."""

    def __init__(self, mutex_name: str = "kotawg.lock") -> None:
        self._lock_name = mutex_name.replace("\\", "_").replace("/", "_")
        if not self._lock_name.endswith(".lock"):
            self._lock_name = "kotawg.lock"
        self._lock_path: Path = get_app_data_dir() / self._lock_name
        self._fp: Optional[IO[str]] = None
        self.already_running = False

    def acquire(self) -> bool:
        """Acquire exclusive non-blocking file lock. Returns True if this is the sole instance."""
        if fcntl is None:
            return True
        try:
            self._lock_path.parent.mkdir(parents=True, exist_ok=True)
            fp = open(self._lock_path, "a+", encoding="utf-8")
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                fp.close()
                self.already_running = True
                return False
            fp.seek(0)
            fp.truncate()
            fp.write(str(os.getpid()))
            fp.flush()
            self._fp = fp
            return True
        except OSError:
            return True

    def release(self) -> None:
        """Release flock file descriptor."""
        if self._fp is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(self._fp.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                self._fp.close()
            except OSError:
                pass
            self._fp = None
