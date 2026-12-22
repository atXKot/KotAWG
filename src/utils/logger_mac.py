"""Application logging configuration and secure directory resolution (macOS Apple Silicon)."""

from __future__ import annotations

from functools import lru_cache
import logging
from logging.handlers import RotatingFileHandler
import os
import pwd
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


def _resolve_real_user_home() -> Path:
    """Resolve the real logged-in user's home directory even when running under sudo/root."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except KeyError:
            pass
    return Path.home()


@lru_cache(maxsize=4)
def _resolve_app_data_dir_cached(override: str) -> Path:
    if override:
        base = Path(override)
        base.mkdir(parents=True, exist_ok=True)
        return base

    if getattr(sys, "frozen", False):
        if sys.platform == "darwin":
            base = _resolve_real_user_home() / "Library" / "Application Support" / "KotAWG"
        else:
            exe_dir = Path(sys.executable).resolve().parent
            local_app = os.environ.get("LOCALAPPDATA") or os.environ.get("TEMP", ".")
            base = Path(local_app) / "KotAWG" if local_app else exe_dir / "data"
    else:
        base = Path(__file__).resolve().parent.parent / "data"
    base.mkdir(parents=True, exist_ok=True)
    return base


def get_app_data_dir() -> Path:
    """Return writable data directory for user settings, logs, and runtime state (cached per env override)."""
    return _resolve_app_data_dir_cached(os.environ.get("CATAWG_DATA_DIR") or "")


@lru_cache(maxsize=1)
def get_privileged_bin_dir() -> Path:
    """Return binary directory for updated mihomo core (cached)."""
    if sys.platform == "darwin":
        if os.geteuid() == 0:
            candidate = Path("/Library/Application Support/KotAWG/bin")
            if _is_writable_dir(candidate):
                return candidate
        app_bin = get_app_data_dir() / "bin"
        if _is_writable_dir(app_bin):
            return app_bin
    fallback = get_executable_dir() / "assets" / "bin"
    if _is_writable_dir(fallback):
        return fallback
    return get_app_data_dir() / "bin"


def get_project_root() -> Path:
    """Return root directory of the application (supports PyInstaller .app bundle)."""
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass)
        exe_dir = Path(sys.executable).resolve().parent
        if sys.platform == "darwin" and exe_dir.name == "MacOS":
            res_dir = exe_dir.parent / "Resources"
            if res_dir.is_dir():
                return res_dir
        return exe_dir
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
