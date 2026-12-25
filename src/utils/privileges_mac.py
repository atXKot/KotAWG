"""macOS privilege checks, osascript elevation, and POSIX single-instance lock."""

from __future__ import annotations

import fcntl
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import IO, Optional

from utils.logger import get_app_data_dir


def is_admin() -> bool:
    """Return True if the current process has root (Administrator) privileges on macOS."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return False


def _escape_applescript_string(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def relaunch_as_admin(extra_args: Optional[list[str]] = None) -> bool:
    """Request macOS administrator privileges via native dialog and relaunch the application."""
    if sys.platform != "darwin":
        return False

    executable = sys.executable
    if getattr(sys, "frozen", False):
        cmd_parts = [executable] + list(sys.argv[1:])
    else:
        cmd_parts = [executable] + list(sys.argv)

    if extra_args:
        cmd_parts.extend(extra_args)

    data_dir = str(get_app_data_dir())
    shell_cmd = (
        f"KOTAWG_DATA_DIR={shlex.quote(data_dir)} "
        + " ".join(shlex.quote(p) for p in cmd_parts)
        + " >/dev/null 2>&1 &"
    )
    apple_script = (
        f'do shell script "{_escape_applescript_string(shell_cmd)}" '
        'with administrator privileges with prompt "KotAWG требует права администратора для управления виртуальным интерфейсом (utun) и маршрутами."'
    )
    try:
        proc = subprocess.run(
            ["/usr/bin/osascript", "-e", apple_script],
            capture_output=True,
            text=True,
            timeout=120,
        )
        return proc.returncode == 0
    except Exception:
        return False


def run_privileged_shell(shell_command: str, prompt: str = "") -> tuple[bool, str]:
    """Execute a shell command with macOS administrator privileges (Touch ID / password dialog)."""
    if is_admin():
        proc = subprocess.run(
            ["/bin/sh", "-c", shell_command],
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        return proc.returncode == 0, out

    prompt_txt = prompt or (
        "KotAWG требует права администратора для запуска ядра Mihomo, создания utun и настройки маршрутов."
    )
    apple_script = (
        f'do shell script "{_escape_applescript_string(shell_command)}" '
        f'with administrator privileges with prompt "{_escape_applescript_string(prompt_txt)}"'
    )
    try:
        proc = subprocess.run(
            ["/usr/bin/osascript", "-e", apple_script],
            capture_output=True,
            text=True,
            timeout=180,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        return proc.returncode == 0, out
    except subprocess.TimeoutExpired:
        return False, "Превышено время ожидания подтверждения прав администратора."
    except Exception as exc:
        return False, str(exc)


class SingleInstanceGuard:
    """Prevent launching multiple KotAWG instances concurrently on macOS using POSIX flock."""

    def __init__(self, mutex_name: str = "kotawg.lock") -> None:
        self._lock_name = mutex_name.replace("\\", "_").replace("/", "_")
        if not self._lock_name.endswith(".lock"):
            self._lock_name = "kotawg.lock"
        self._lock_path: Path = get_app_data_dir() / self._lock_name
        self._fp: Optional[IO[str]] = None
        self.already_running = False

    def acquire(self) -> bool:
        """Acquire exclusive non-blocking file lock. Returns True if this is the sole instance."""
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
        """Release POSIX file lock."""
        if self._fp is not None:
            try:
                fcntl.flock(self._fp.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                self._fp.close()
            except OSError:
                pass
            self._fp = None
