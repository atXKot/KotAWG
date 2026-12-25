"""Application logging configuration and secure directory resolution."""

from __future__ import annotations

from functools import lru_cache
import logging
from logging.handlers import RotatingFileHandler
import os
import sys
from pathlib import Path


def _is_writable_dir(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".write_probe.tmp"
        probe.write_bytes(b"1")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


@lru_cache(maxsize=1)
def get_app_data_dir() -> Path:
    """Return writable data directory for user settings, logs, and runtime state (cached)."""
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        # Any Inno Setup installation (whether under Program Files or a custom folder like D:\Apps\KotAWG)
        # has unins000.exe alongside the executable. Always keep user state in %LOCALAPPDATA%\KotAWG
        # so upgrades/uninstalls preserve user settings and non-admin launches never hit PermissionError.
        is_installed = (
            "program files" in str(exe_dir).lower()
            or (exe_dir / "unins000.exe").exists()
            or (exe_dir / "unins000.dat").exists()
        )
        if is_installed:
            local_app = os.environ.get("LOCALAPPDATA") or os.environ.get("PROGRAMDATA")
            base = Path(local_app) / "KotAWG" if local_app else exe_dir / "data"
        else:
            candidate = exe_dir / "data"
            if _is_writable_dir(candidate):
                return candidate
            local_app = os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP", ".")
            base = Path(local_app) / "KotAWG"
    else:
        base = Path(__file__).resolve().parent.parent / "data"
    base.mkdir(parents=True, exist_ok=True)
    return base


@lru_cache(maxsize=1)
def get_privileged_bin_dir() -> Path:
    """Return admin-protected binary directory for updated mihomo.exe (cached; prevents %LOCALAPPDATA% LPE)."""
    if sys.platform == "win32":
        prog_data = os.environ.get("PROGRAMDATA")
        if prog_data:
            candidate = Path(prog_data) / "KotAWG" / "bin"
            if _is_writable_dir(candidate):
                return candidate
    fallback = get_executable_dir() / "assets" / "bin"
    if _is_writable_dir(fallback):
        return fallback
    if getattr(sys, "frozen", False):
        # Never fall back to user-writable %LOCALAPPDATA% in elevated frozen builds (prevents LPE)
        return fallback
    return get_app_data_dir() / "bin"


def get_project_root() -> Path:
    """Return root directory of the application (supports PyInstaller bundle)."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parent.parent


def get_executable_dir() -> Path:
    """Return directory where the executable or main.py resides."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def setup_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure root logger for console and size-bounded rotating file output (max 3x5 MB)."""
    log_dir = get_app_data_dir() / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "kotawg.log"

    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    root_logger = logging.getLogger("netgate")
    root_logger.setLevel(level)

    if not root_logger.handlers:
        file_handler = RotatingFileHandler(
            log_file,
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)

        if sys.stdout is not None:
            stream_handler = logging.StreamHandler(sys.stdout)
            stream_handler.setFormatter(formatter)
            root_logger.addHandler(stream_handler)

    return root_logger
