"""Atomic, lock-protected JSON persistence for KotAWG routing rules and settings."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path

from config_builder.models import AppConfig, RoutingMode, StreamType
from utils.logger import get_app_data_dir

logger = logging.getLogger("netgate.state_store")


class StateStore:
    """Loads and saves AppConfig safely to kotawg_state.json with Windows file-lock retry."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or (get_app_data_dir() / "kotawg_state.json")
        self._lock = threading.RLock()

    def load(self) -> AppConfig:
        with self._lock:
            if not self.path.exists():
                cfg = self._create_initial_config()
                self.save(cfg)
                return cfg
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    raise ValueError("State JSON root must be an object")
                cfg = AppConfig.from_dict(raw)
                if raw.get("tun_mtu") != cfg.tun_mtu:
                    self.save(cfg)
                return cfg
            except Exception as exc:
                logger.error("Failed to load state from %s: %s", self.path, exc)
                try:
                    backup_path = self.path.with_suffix(".corrupt.bak")
                    backup_path.write_bytes(self.path.read_bytes())
                except OSError:
                    pass
                return self._create_initial_config()

    def save(self, config: AppConfig) -> None:
        with self._lock:
            tmp_path: Path | None = None
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                tmp_path = self.path.with_name(f"{self.path.name}.{os.getpid()}.tmp")
                payload = json.dumps(config.to_dict(), ensure_ascii=False, indent=2)
                with tmp_path.open("w", encoding="utf-8") as fp:
                    fp.write(payload)
                    fp.flush()
                    os.fsync(fp.fileno())
                for attempt in range(8):
                    try:
                        tmp_path.replace(self.path)
                        return
                    except PermissionError:
                        if attempt == 7:
                            tmp_path.unlink(missing_ok=True)
                            logger.warning(
                                "Could not atomically replace %s (file locked); preserving existing state file.",
                                self.path,
                            )
                            return
                        time.sleep(0.03 * (attempt + 1))
            except Exception as exc:
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)
                logger.warning("Failed to save state to %s: %s", self.path, exc)

    @staticmethod
    def _create_initial_config() -> AppConfig:
        """Create clean default configuration: Mode 1 (RU -> Direct, Foreign -> AmneziaVPN)."""
        return AppConfig(
            routing_mode=RoutingMode.SPLIT_RU_VPN,
            default_stream=StreamType.TUNNEL_1,
            ru_preset_enabled=True,
            intercept_external_vpn=True,
            auto_intercept_on_connect=False,
            rules=[],
        )
