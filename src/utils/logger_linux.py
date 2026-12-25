"""Application logging configuration and secure directory resolution (Linux x86_64)."""

from __future__ import annotations

from functools import lru_cache
import logging
from logging.handlers import RotatingFileHandler
import os
import sys
from pathlib import Path

try:
    import pwd
except ImportError:  # Windows test environments
    pwd = None  # type: ignore[assignment]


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
    """Resolve the real logged-in user's home directory even when running under sudo/pkexec."""
    for env_key in ("SUDO_USER", "PKEXEC_UID"):
        val = os.environ.get(env_key)
        if not val or pwd is None:
            continue
        try:
            if env_key == "PKEXEC_UID":
                uid = int(val)
                if uid > 0:
                    return Path(pwd.getpwuid(uid).pw_dir)
            elif val != "root":
                return Path(pwd.getpwnam(val).pw_dir)
        except (KeyError, ValueError):
            pass
    return Path.home()


@lru_cache(maxsize=4)
def _resolve_app_data_dir_cached(override: str) -> Path:
    if override:
        base = Path(override)
        base.mkdir(parents=True, exist_ok=True)
        return base

    if getattr(sys, "frozen", False):
        xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
        if xdg_cfg and os.geteuid() != 0:
            base = Path(xdg_cfg) / "KotAWG"
        else:
            base = _resolve_real_user_home() / ".config" / "KotAWG"
    else:
        base = Path(__file__).resolve().parent.parent / "data"
    base.mkdir(parents=True, exist_ok=True)
    return base


def get_app_data_dir() -> Path:
    """Return writable data directory for user settings, logs, and runtime state (cached per env override)."""
    return _resolve_app_data_dir_cached(os.environ.get("KOTAWG_DATA_DIR") or "")


@lru_cache(maxsize=1)
def get_privileged_bin_dir() -> Path:
    """Return root-protected binary directory for updated mihomo core on Linux."""
    if sys.platform.startswith("linux"):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            candidate = Path("/var/lib/kotawg/bin")
            if _is_writable_dir(candidate):
                return candidate
        app_bin = get_app_data_dir() / "bin"
        if not getattr(sys, "frozen", False) and _is_writable_dir(app_bin):
            return app_bin
    fallback = get_executable_dir() / "assets" / "bin"
    if _is_writable_dir(fallback):
        return fallback
    return Path("/var/lib/kotawg/bin")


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
