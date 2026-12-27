"""Mihomo lifecycle controller with External VPN (AmneziaVPN) interception, Win32 Job Object & Transactional Rollback."""

from __future__ import annotations

import atexit
import logging
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from enum import Enum
from pathlib import Path
from typing import Callable, Optional

from config_builder.generator import (
    GeneratedConfigResult,
    TUN_DEVICE_NAME,
    _derive_tun_dns_ip,
    generate_mihomo_config,
)
from config_builder.models import AppConfig
from core.api_client import MihomoApiClient
from network.interface_detector import (
    NetworkAdapterInfo,
    detect_active_external_vpn,
    detect_active_physical_adapter,
    detect_external_vpn_host_routes,
    detect_vpn_process_endpoints,
    is_tun_adapter_present,
    list_external_vpn_adapters,
)
from network.mtu_helper import compute_auto_mtu
from network.route_guard import (
    apply_intercept_metrics,
    cleanup_stale_tun_routes,
    flush_windows_dns_cache,
    pre_apply_vpn_routes,
    remove_nrpt_dns_shield,
    restore_intercept_metrics,
    wait_for_tun_creation,
    wait_for_tun_removal,
)
from utils.job_object import ProcessJobObject
from utils.logger import (
    get_app_data_dir,
    get_executable_dir,
    get_privileged_bin_dir,
    get_project_root,
)
from utils.privileges import is_admin

logger = logging.getLogger("netgate.engine")


class GatewayState(str, Enum):
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"
    ERROR = "ERROR"


class _StartupCancelledError(Exception):
    """Raised internally when user clicks Stop while Start is still initializing."""


def _is_loopback_port_free(port: int, check_udp: bool = False) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", port))
        if check_udp:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False


def _pick_free_loopback_port(preferred: int, fallback_start: int, check_udp: bool = False) -> int:
    if _is_loopback_port_free(preferred, check_udp=check_udp):
        return preferred
    for candidate in range(fallback_start, fallback_start + 60):
        if _is_loopback_port_free(candidate, check_udp=check_udp):
            return candidate
    return preferred


class GatewayEngine:
    """Manages mihomo.exe, external VPN interception (AmneziaVPN), TUN metrics, rollback, and safe shutdown."""

    def __init__(
        self,
        log_callback: Optional[Callable[[str, str], None]] = None,
        crash_callback: Optional[Callable[[str], None]] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._process: Optional[subprocess.Popen[str]] = None
        self._job_object: Optional[ProcessJobObject] = None
        self._state = GatewayState.STOPPED
        self._log_cb = log_callback
        self._crash_cb = crash_callback

        self.api_secret: str = secrets.token_hex(16)
        self.active_api_port: int = 9090
        self.active_mixed_port: int = 7897
        self.active_dns_port: int = 1053
        self.api_client = MihomoApiClient(port=self.active_api_port, secret=self.api_secret)
        self.active_adapter: Optional[NetworkAdapterInfo] = None
        self.active_external_vpn: Optional[NetworkAdapterInfo] = None
        self.last_config_result: Optional[GeneratedConfigResult] = None
        self.last_error: str = ""
        self._last_vpn_endpoint_cidrs: list[str] = []
        self.active_mtu: int = 1500
        self._last_applied_route_key: Optional[tuple] = None
        self._log_recording: bool = False

        self._home_dir = get_app_data_dir() / "mihomo_home"
        self._home_dir.mkdir(parents=True, exist_ok=True)
        self._runtime_config_path = self._home_dir / "runtime_config.yaml"

        atexit.register(self._atexit_cleanup)

    @property
    def state(self) -> GatewayState:
        return self._state

    @property
    def runtime_config_path(self) -> Path:
        return self._runtime_config_path

    @property
    def home_dir(self) -> Path:
        return self._home_dir

    def set_log_recording(self, enabled: bool) -> None:
        self._log_recording = bool(enabled)

    def _emit_log(self, level: str, message: str) -> None:
        level_u = level.upper()
        if level_u == "ERROR":
            logger.error(message)
        elif level_u == "WARNING":
            logger.warning(message)
        else:
            logger.info(message)
        if self._log_cb:
            try:
                self._log_cb(level_u, message)
            except Exception:
                pass

    def find_mihomo_binary(self) -> Optional[Path]:
        """Locate mihomo.exe strictly from admin-protected / application directories (prevents %LOCALAPPDATA% LPE)."""
        candidates = [
            get_privileged_bin_dir() / "mihomo.exe",
            get_executable_dir() / "assets" / "bin" / "mihomo.exe",
            get_project_root() / "assets" / "bin" / "mihomo.exe",
            get_executable_dir() / "mihomo.exe",
            get_project_root() / "mihomo.exe",
        ]
        for path in candidates:
            if path.is_file():
                return path
        # Allow PATH lookup only in unprivileged non-frozen developer environments
        if not getattr(sys, "frozen", False) and not is_admin():
            which = shutil.which("mihomo") or shutil.which("mihomo.exe")
            return Path(which) if which else None
        return None

    def get_local_mihomo_version(self) -> tuple[str, Optional[Path]]:
        """Query installed mihomo.exe version synchronously (cached by binary path, mtime, and size)."""
        mihomo_bin = self.find_mihomo_binary()
        if not mihomo_bin:
            return "Не найден", None
        try:
            st = mihomo_bin.stat()
            cache_key = (str(mihomo_bin), st.st_mtime_ns, st.st_size)
            cached = getattr(self, "_version_cache", None)
            if cached is not None and cached[0] == cache_key:
                return cached[1], mihomo_bin
        except OSError:
            cache_key = None
        try:
            proc = subprocess.run(
                [str(mihomo_bin), "-v"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0,
            )
            out = (proc.stdout or proc.stderr or "").strip()
            m = re.search(r"v\d+\.\d+\.\d+[A-Za-z0-9._-]*", out)
            if m:
                ver = m.group(0)
            else:
                first_line = out.splitlines()[0] if out else "unknown"
                ver = first_line[:48]
            if cache_key is not None:
                self._version_cache = (cache_key, ver)
            return ver, mihomo_bin
        except Exception as exc:
            logger.warning("Failed to query mihomo version: %s", exc)
            return "Неизвестно", mihomo_bin

    def _resolve_trusted_wintun_dir(self, mihomo_bin: Path) -> Optional[Path]:
        """Return the protected directory containing wintun.dll (preferring mihomo_bin.parent to prevent DLL hijack)."""
        for d in (
            mihomo_bin.parent,
            get_executable_dir() / "assets" / "bin",
            get_project_root() / "assets" / "bin",
        ):
            if (d / "wintun.dll").is_file():
                return d
        return None

    @staticmethod
    def _write_text_atomic(path: Path, text: str) -> None:
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fp:
                fp.write(text)
                fp.flush()
                os.fsync(fp.fileno())
            tmp.replace(path)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise

    def _sync_runtime_assets(self, mihomo_bin: Path) -> bool:
        """Ensure geoip.dat/geosite.dat are placed in mihomo_home without planting wintun.dll in user-writable %LOCALAPPDATA%."""
        # Remove any legacy wintun.dll from user-writable mihomo_home if a trusted copy exists beside mihomo.exe
        if self._resolve_trusted_wintun_dir(mihomo_bin) is not None:
            legacy_wintun = self._home_dir / "wintun.dll"
            if legacy_wintun.exists():
                try:
                    legacy_wintun.unlink()
                except OSError:
                    pass

        geodata_dirs = [
            self._home_dir,
            get_executable_dir() / "assets" / "geodata",
            get_project_root() / "assets" / "geodata",
            mihomo_bin.parent,
        ]
        found_geo = {"geoip.dat": False, "geosite.dat": False}
        for filename in list(found_geo.keys()):
            dst = self._home_dir / filename
            if dst.is_file() and dst.stat().st_size > 10_000:
                found_geo[filename] = True
                continue
            for d in geodata_dirs:
                src = d / filename
                if src.is_file() and src.stat().st_size > 10_000:
                    try:
                        if src.resolve() != dst.resolve():
                            shutil.copy2(src, dst)
                        found_geo[filename] = True
                    except OSError as exc:
                        logger.warning("Could not copy %s: %s", filename, exc)
                    break

        return found_geo["geoip.dat"] and found_geo["geosite.dat"]

    def check_environment(
        self,
        app_config: Optional[AppConfig] = None,
        force_refresh: bool = False,
    ) -> dict[str, object]:
        """Return pre-flight diagnostics using a single cached adapter query (no UI stalls)."""
        from network.interface_detector import list_network_adapters

        mihomo = self.find_mihomo_binary()
        geodata_dirs = [
            get_executable_dir() / "assets" / "geodata",
            get_project_root() / "assets" / "geodata",
            self._home_dir,
        ]
        has_geoip = any((d / "geoip.dat").is_file() for d in geodata_dirs)
        has_geosite = any((d / "geosite.dat").is_file() for d in geodata_dirs)

        all_adapters = list_network_adapters(TUN_DEVICE_NAME, force_refresh=force_refresh)
        physical_adapters = [a for a in all_adapters if a.is_physical]

        pref_phys = app_config.selected_interface if app_config else "AUTO"
        pref_ext = app_config.external_vpn_adapter if app_config else "AUTO"
        adapter = detect_active_physical_adapter(pref_phys)
        external_vpns = list_external_vpn_adapters(TUN_DEVICE_NAME)
        active_ext_vpn = detect_active_external_vpn(pref_ext, TUN_DEVICE_NAME)

        return {
            "is_admin": is_admin(),
            "mihomo_path": str(mihomo) if mihomo else None,
            "has_geodata": has_geoip and has_geosite,
            "physical_adapter": adapter,
            "physical_adapters": physical_adapters,
            "external_vpns": external_vpns,
            "active_external_vpn": active_ext_vpn,
            "tun_present": is_tun_adapter_present(TUN_DEVICE_NAME),
        }

    def _build_runtime_config(self, app_config: AppConfig, has_geodata: bool) -> GeneratedConfigResult:
        from network.interface_detector import list_network_adapters

        list_network_adapters(TUN_DEVICE_NAME, force_refresh=True)
        adapter = detect_active_physical_adapter(app_config.selected_interface)
        self.active_adapter = adapter
        physical_name = adapter.name if adapter else ""
        physical_dns = adapter.dns_servers if adapter else []

        ext_vpn: Optional[NetworkAdapterInfo] = None
        ext_host_cidrs: list[str] = []
        if app_config.intercept_external_vpn:
            ext_vpn = detect_active_external_vpn(app_config.external_vpn_adapter, TUN_DEVICE_NAME)
            if adapter and adapter.interface_index >= 0:
                ext_host_cidrs = detect_external_vpn_host_routes(adapter.interface_index)
            for ep in detect_vpn_process_endpoints():
                if ep not in ext_host_cidrs:
                    ext_host_cidrs.append(ep)
        self.active_external_vpn = ext_vpn
        self._last_vpn_endpoint_cidrs = list(ext_host_cidrs)

        if app_config.auto_mtu:
            effective_mtu = compute_auto_mtu(
                routing_mode=app_config.routing_mode,
                physical_iface=physical_name,
                external_vpn_iface=ext_vpn.name if ext_vpn else "",
                external_vpn_desc=ext_vpn.description if ext_vpn else "",
            )
        else:
            effective_mtu = max(576, min(9000, int(app_config.tun_mtu)))
        self.active_mtu = effective_mtu

        if adapter:
            self._emit_log(
                "INFO",
                f"Физический адаптер (DIRECT/RU): {adapter.name} ({adapter.ipv4}, шлюз {adapter.gateway})",
            )
        if ext_vpn:
            dns_txt = ", ".join(ext_vpn.dns_servers) if ext_vpn.dns_servers else "1.1.1.1, 8.8.8.8 (fallback)"
            self._emit_log(
                "INFO",
                f"Перехват внешнего VPN (TUNNEL-1): {ext_vpn.name} ({ext_vpn.ipv4 or 'tunnel'}, "
                f"ifIndex={ext_vpn.interface_index}, метрика={ext_vpn.interface_metric}, DNS={dns_txt})",
            )
        if ext_host_cidrs:
            self._emit_log(
                "INFO",
                f"Обнаружены серверные /32 маршруты внешнего VPN (исключены от петли): {', '.join(ext_host_cidrs)}",
            )

        return generate_mihomo_config(
            app_config=app_config,
            physical_interface=physical_name,
            api_secret=self.api_secret,
            physical_dns=physical_dns,
            has_geodata=has_geodata,
            external_vpn_interface=ext_vpn.name if ext_vpn else "",
            external_vpn_host_cidrs=ext_host_cidrs,
            external_vpn_dns=ext_vpn.dns_servers if ext_vpn else [],
            physical_gateway=adapter.gateway if adapter else "",
            dns_listen_port=self.active_dns_port,
            api_port_override=self.active_api_port,
            mixed_port_override=self.active_mixed_port,
            tun_mtu_override=effective_mtu,
            log_level="info" if self._log_recording else "warning",
        )

    def _route_reload_signature(self, app_config: AppConfig) -> tuple:
        return (
            app_config.routing_mode.value,
            int(self.active_mtu),
            self.active_external_vpn.name if self.active_external_vpn else "",
            self.active_adapter.name if self.active_adapter else "",
            self.active_adapter.gateway if self.active_adapter else "",
            tuple(self.active_external_vpn.dns_servers) if self.active_external_vpn else (),
            tuple(sorted(self._last_vpn_endpoint_cidrs)),
            bool(app_config.use_split_slash1_routes),
            bool(app_config.smhnr_dns_shield),
            bool(app_config.enforce_strong_host),
            _derive_tun_dns_ip(app_config.fake_ip_range),
        )

    def start(self, app_config: AppConfig) -> tuple[bool, str]:
        """Start KotAWG dispatcher with automatic port-conflict avoidance and transactional route rollback."""
        with self._lock:
            if self._state in (GatewayState.RUNNING, GatewayState.STARTING):
                return True, "Шлюз уже запущен."
            self._stop_event.clear()

            self._state = GatewayState.STARTING
            self.last_error = ""

            if sys.platform == "win32" and not is_admin():
                self._state = GatewayState.ERROR
                msg = (
                    "Требуются права администратора Windows для создания виртуального "
                    "TUN-интерфейса (KotAWG) и разделения маршрутов."
                )
                self.last_error = msg
                self._emit_log("ERROR", msg)
                return False, msg

            mihomo_bin = self.find_mihomo_binary()
            if not mihomo_bin:
                self._state = GatewayState.ERROR
                msg = (
                    "Не найден исполняемый файл mihomo.exe. "
                    "Поместите mihomo.exe и wintun.dll в папку assets/bin/."
                )
                self.last_error = msg
                self._emit_log("ERROR", msg)
                return False, msg

            routes_modified = False
            try:
                if is_tun_adapter_present(TUN_DEVICE_NAME):
                    self._emit_log("WARNING", "Найден остаточный адаптер KotAWG — выполняю очистку маршрутов...")
                    cleanup_stale_tun_routes(TUN_DEVICE_NAME)

                has_geodata = self._sync_runtime_assets(mihomo_bin)

                # Pick collision-free local ports so another Clash/AdGuard instance never hijacks or blocks startup
                self.active_api_port = _pick_free_loopback_port(app_config.api_port, 19090, check_udp=False)
                self.active_mixed_port = _pick_free_loopback_port(app_config.mixed_port, 17897, check_udp=True)
                self.active_dns_port = _pick_free_loopback_port(1053, 11053, check_udp=True)
                if self.active_api_port != app_config.api_port:
                    self._emit_log(
                        "INFO",
                        f"Порт API {app_config.api_port} занят другим приложением — выбран свободный порт {self.active_api_port}.",
                    )

                self.api_secret = secrets.token_hex(24)
                self.api_client.configure(port=self.active_api_port, secret=self.api_secret)

                gen = self._build_runtime_config(app_config, has_geodata)
                self.last_config_result = gen

                for warn in gen.warnings:
                    self._emit_log("WARNING", warn)
                if gen.bypassed_endpoints:
                    self._emit_log("INFO", "Anti-Loop DIRECT bypass: " + ", ".join(gen.bypassed_endpoints))

                if self._stop_event.is_set():
                    raise _StartupCancelledError("Запуск отменён пользователем.")

                self._write_text_atomic(self._runtime_config_path, gen.yaml_text)
                self._emit_log("INFO", f"Сгенерирован runtime-конфиг: {self._runtime_config_path}")

                routes_modified = True
                pre_apply_vpn_routes(
                    external_vpn_name=self.active_external_vpn.name if self.active_external_vpn else "",
                    original_metric=(
                        self.active_external_vpn.interface_metric if self.active_external_vpn else None
                    ),
                    physical_adapter_name=self.active_adapter.name if self.active_adapter else "",
                    physical_gateway=self.active_adapter.gateway if self.active_adapter else "",
                    external_vpn_dns=self.active_external_vpn.dns_servers if self.active_external_vpn else [],
                    vpn_endpoint_cidrs=self._last_vpn_endpoint_cidrs,
                    use_split_slash1=app_config.use_split_slash1_routes,
                    enforce_strong_host=app_config.enforce_strong_host,
                )

                if self._stop_event.is_set():
                    raise _StartupCancelledError("Запуск отменён пользователем.")

                creation_flags = 0
                if sys.platform == "win32":
                    creation_flags = (
                        getattr(subprocess, "CREATE_NO_WINDOW", 0)
                        | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                    )

                trusted_wintun_dir = self._resolve_trusted_wintun_dir(mihomo_bin)
                proc_cwd = str(trusted_wintun_dir or mihomo_bin.parent)

                self._job_object = ProcessJobObject()
                proc = subprocess.Popen(
                    [
                        str(mihomo_bin),
                        "-d",
                        str(self._home_dir),
                        "-f",
                        str(self._runtime_config_path),
                    ],
                    cwd=proc_cwd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=creation_flags,
                )
                self._process = proc
                if sys.platform == "win32" and hasattr(proc, "_handle"):
                    self._job_object.assign_process(int(proc._handle))

                startup_output: list[str] = []
                reader_thread = threading.Thread(
                    target=self._drain_process_output,
                    args=(proc, startup_output),
                    daemon=True,
                )
                reader_thread.start()

                deadline = time.monotonic() + 8.0
                api_ready = False
                while time.monotonic() < deadline:
                    if self._stop_event.is_set():
                        raise _StartupCancelledError("Запуск отменён пользователем.")
                    if proc.poll() is not None:
                        break
                    if self.api_client.is_alive(timeout=0.45):
                        api_ready = True
                        break
                    time.sleep(0.2)

                if not api_ready:
                    rc = proc.poll()
                    tail = " | ".join(startup_output[-5:]) if startup_output else f"код выхода {rc}"
                    raise RuntimeError(f"Ядро Mihomo не смогло запуститься: {tail}")

                tun_ready = wait_for_tun_creation(
                    TUN_DEVICE_NAME,
                    timeout_sec=5.0,
                    cancel_event=self._stop_event,
                )
                if self._stop_event.is_set():
                    raise _StartupCancelledError("Запуск отменён пользователем.")
                if not tun_ready:
                    raise RuntimeError(
                        f"Виртуальный интерфейс {TUN_DEVICE_NAME} не создался (проверьте наличие wintun.dll и драйвера Wintun)."
                    )

                ok_m, msg_m = apply_intercept_metrics(
                    external_vpn_name=self.active_external_vpn.name if self.active_external_vpn else "",
                    original_metric=(
                        self.active_external_vpn.interface_metric if self.active_external_vpn else None
                    ),
                    physical_adapter_name=self.active_adapter.name if self.active_adapter else "",
                    physical_gateway=self.active_adapter.gateway if self.active_adapter else "",
                    tun_name=TUN_DEVICE_NAME,
                    external_vpn_dns=self.active_external_vpn.dns_servers if self.active_external_vpn else [],
                    vpn_endpoint_cidrs=self._last_vpn_endpoint_cidrs,
                    use_split_slash1=app_config.use_split_slash1_routes,
                    smhnr_dns_shield=app_config.smhnr_dns_shield,
                    enforce_strong_host=app_config.enforce_strong_host,
                    tun_dns_ip=_derive_tun_dns_ip(app_config.fake_ip_range),
                )
                if msg_m:
                    self._emit_log("INFO" if ok_m else "WARNING", msg_m)

                if self._stop_event.is_set():
                    raise _StartupCancelledError("Запуск отменён пользователем.")

                self._last_applied_route_key = self._route_reload_signature(app_config)
                self._state = GatewayState.RUNNING
                ver = self.api_client.get_version() or {}
                ver_str = ver.get("version", "unknown")
                ext_txt = (
                    f" • перехват {self.active_external_vpn.name}"
                    if self.active_external_vpn
                    else ""
                )
                self._emit_log(
                    "INFO",
                    f"Шлюз KotAWG запущен (Mihomo {ver_str}, TUN {TUN_DEVICE_NAME}{ext_txt}).",
                )
                return True, f"Шлюз запущен (Mihomo {ver_str})"

            except _StartupCancelledError as exc:
                self._force_terminate_process()
                if routes_modified:
                    restore_intercept_metrics(
                        fallback_vpn_name=self.active_external_vpn.name if self.active_external_vpn else "",
                        fallback_phys_name=self.active_adapter.name if self.active_adapter else "",
                        fallback_phys_gateway=self.active_adapter.gateway if self.active_adapter else "",
                    )
                self._state = GatewayState.STOPPED
                self._emit_log("INFO", str(exc))
                return False, str(exc)

            except Exception as exc:
                self._force_terminate_process()
                if routes_modified:
                    restore_intercept_metrics(
                        fallback_vpn_name=self.active_external_vpn.name if self.active_external_vpn else "",
                        fallback_phys_name=self.active_adapter.name if self.active_adapter else "",
                        fallback_phys_gateway=self.active_adapter.gateway if self.active_adapter else "",
                    )
                self._state = GatewayState.ERROR
                self.last_error = str(exc)
                self._emit_log("ERROR", self.last_error)
                return False, self.last_error

    def _drain_process_output(self, proc: subprocess.Popen[str], buffer: list[str]) -> None:
        if proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                cleaned = line.strip()
                if cleaned:
                    buffer.append(cleaned)
                    if len(buffer) > 50:
                        buffer.pop(0)
                    low = cleaned.lower()
                    if "level=error" in low or "level=fatal" in low or ("fatal" in low and "level=warning" not in low):
                        self._emit_log("ERROR", f"[mihomo] {cleaned}")
        except Exception:
            pass
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass
        if self._state == GatewayState.RUNNING and not self._stop_event.is_set() and self._process is proc:
            rc = proc.poll()
            threading.Thread(
                target=self._handle_unexpected_exit,
                args=(rc,),
                name="MihomoCrashRecovery",
                daemon=True,
            ).start()

    def _handle_unexpected_exit(self, rc: Optional[int]) -> None:
        msg = f"Ядро Mihomo неожиданно завершилось (код {rc}). Выполнен автоматический откат маршрутов и DNS."
        self._emit_log("ERROR", msg)
        try:
            self.stop()
        except Exception:
            pass
        if self._crash_cb:
            try:
                self._crash_cb(msg)
            except Exception:
                pass

    def hot_reload(self, app_config: AppConfig) -> tuple[bool, str]:
        """Regenerate runtime_config.yaml and hot-reload Mihomo safely (aborts if stop was requested)."""
        if self._stop_event.is_set():
            return False, "Операция отменена остановкой шлюза."
        with self._lock:
            if self._state != GatewayState.RUNNING or self._stop_event.is_set():
                return False, "Шлюз не запущен."

            has_geodata = (
                (self._home_dir / "geoip.dat").is_file()
                and (self._home_dir / "geosite.dat").is_file()
            )
            gen = self._build_runtime_config(app_config, has_geodata)
            self._write_text_atomic(self._runtime_config_path, gen.yaml_text)
            self.last_config_result = gen

            if self._stop_event.is_set():
                return False, "Операция отменена остановкой шлюза."

            new_sig = self._route_reload_signature(app_config)
            routes_unchanged = (
                self._last_applied_route_key is not None
                and new_sig == self._last_applied_route_key
            )
            if routes_unchanged:
                # Fast path: only rules/lists changed (same mode, adapters, endpoints & MTU).
                # Skip PowerShell route-guard and avoid dropping active calls/SSH/games!
                ok = self.api_client.reload_config(self._runtime_config_path)
                if self._stop_event.is_set():
                    return False, "Операция отменена остановкой шлюза."
                if ok:
                    self.api_client.flush_fakeip_cache()
                    self._emit_log("INFO", "Правила маршрутизации обновлены на лету без сброса активных соединений.")
                    return True, "Правила обновлены на лету."
                self._emit_log("ERROR", "Не удалось выполнить hot-reload конфигурации.")
                return False, "Ошибка hot-reload — перезапустите шлюз."

            pre_apply_vpn_routes(
                external_vpn_name=self.active_external_vpn.name if self.active_external_vpn else "",
                original_metric=(
                    self.active_external_vpn.interface_metric if self.active_external_vpn else None
                ),
                physical_adapter_name=self.active_adapter.name if self.active_adapter else "",
                physical_gateway=self.active_adapter.gateway if self.active_adapter else "",
                external_vpn_dns=self.active_external_vpn.dns_servers if self.active_external_vpn else [],
                vpn_endpoint_cidrs=self._last_vpn_endpoint_cidrs,
                use_split_slash1=app_config.use_split_slash1_routes,
                enforce_strong_host=app_config.enforce_strong_host,
            )

            ok = self.api_client.reload_config(self._runtime_config_path)
            if self._stop_event.is_set():
                return False, "Операция отменена остановкой шлюза."
            if ok:
                ok_m, msg_m = apply_intercept_metrics(
                    external_vpn_name=self.active_external_vpn.name if self.active_external_vpn else "",
                    original_metric=(
                        self.active_external_vpn.interface_metric if self.active_external_vpn else None
                    ),
                    physical_adapter_name=self.active_adapter.name if self.active_adapter else "",
                    physical_gateway=self.active_adapter.gateway if self.active_adapter else "",
                    tun_name=TUN_DEVICE_NAME,
                    external_vpn_dns=self.active_external_vpn.dns_servers if self.active_external_vpn else [],
                    vpn_endpoint_cidrs=self._last_vpn_endpoint_cidrs,
                    use_split_slash1=app_config.use_split_slash1_routes,
                    smhnr_dns_shield=app_config.smhnr_dns_shield,
                    enforce_strong_host=app_config.enforce_strong_host,
                    tun_dns_ip=_derive_tun_dns_ip(app_config.fake_ip_range),
                )
                self._last_applied_route_key = new_sig
                self.api_client.close_all_connections()
                if msg_m:
                    self._emit_log("INFO" if ok_m else "WARNING", msg_m)
                else:
                    flush_windows_dns_cache()

                self._emit_log("INFO", "Конфигурация и маршруты обновлены на лету (hot-reload + сброс DNS-кэша).")
                return True, "Конфигурация обновлена без разрыва TUN."

            self._emit_log("ERROR", "Не удалось выполнить hot-reload конфигурации.")
            return False, "Ошибка hot-reload — перезапустите шлюз."

    def stop(self) -> tuple[bool, str]:
        """Cancel any in-flight start/reload, Acquire engine lock properly, tear down KotAWG, and restore routes/DNS."""
        # Signal any running start()/hot_reload() loop to abort immediately so we acquire _lock fast and race-free!
        self._stop_event.set()
        with self._lock:
            if self._state == GatewayState.STOPPED and self._process is None and not is_tun_adapter_present(TUN_DEVICE_NAME):
                remove_nrpt_dns_shield()
                return True, "Шлюз уже остановлен."

            self._state = GatewayState.STOPPING
            self._emit_log("INFO", "Выполняется корректная остановка шлюза (Graceful Shutdown)...")

            # 1. Remove NRPT DNS shield FIRST so Windows Dnscache never queries a closing KotAWG
            remove_nrpt_dns_shield()

            # 2. Flush active connections and cleanly disable TUN inside Mihomo (native sing-tun Close!)
            proc = self._process
            proc_pid = proc.pid if proc is not None else None
            if proc is not None and proc.poll() is None:
                self.api_client.close_all_connections(timeout=0.35)
                if self.api_client.disable_tun(timeout=1.2):
                    wait_for_tun_removal(TUN_DEVICE_NAME, timeout_sec=1.5)

            # 3. Terminate our mihomo.exe child process cleanly and fast
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=0.9)
                except subprocess.TimeoutExpired:
                    self._force_terminate_process()
            else:
                self._force_terminate_process()

            self._process = None
            self._release_job()

            # 4. Guarantee no orphaned child mihomo.exe keeps KotAWG alive (never kill unrelated third-party Mihomo)
            if is_tun_adapter_present(TUN_DEVICE_NAME) and sys.platform == "win32":
                import psutil as _psutil

                killed_any = False
                if proc_pid:
                    try:
                        p = _psutil.Process(proc_pid)
                        if "mihomo" in p.name().lower():
                            p.kill()
                            killed_any = True
                    except Exception:
                        pass
                if not killed_any:
                    cfg_marker = str(self._runtime_config_path).lower()
                    for p in _psutil.process_iter(["pid", "name", "cmdline"]):
                        try:
                            if (p.info.get("name") or "").lower() == "mihomo.exe":
                                cmd_str = " ".join(p.info.get("cmdline") or ()).lower()
                                if cfg_marker in cmd_str or ("runtime_config.yaml" in cmd_str and "kotawg" in cmd_str):
                                    p.kill()
                        except Exception:
                            continue

            removed = wait_for_tun_removal(TUN_DEVICE_NAME, timeout_sec=2.0)
            if not removed:
                is_clean, msgs = cleanup_stale_tun_routes(TUN_DEVICE_NAME)
                for m in msgs:
                    self._emit_log("INFO" if is_clean else "WARNING", m)

            # 5. Restore original Windows metric on AmneziaVPN, remove temporary /1 routes, and verify NRPT clean
            fb_vpn = self.active_external_vpn.name if self.active_external_vpn else ""
            fb_phys = self.active_adapter.name if self.active_adapter else ""
            fb_gw = self.active_adapter.gateway if self.active_adapter else ""
            ok_r, msg_r = restore_intercept_metrics(
                fallback_vpn_name=fb_vpn,
                fallback_phys_name=fb_phys,
                fallback_phys_gateway=fb_gw,
            )
            if msg_r:
                self._emit_log("INFO" if ok_r else "WARNING", msg_r)

            self._last_applied_route_key = None
            self._state = GatewayState.STOPPED
            self._emit_log("INFO", "Шлюз остановлен. Сетевые маршруты Windows восстановлены.")
            return True, "Шлюз остановлен."

    def _force_terminate_process(self) -> None:
        proc = self._process
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except Exception:
                pass
        self._process = None
        self._release_job()

    def _release_job(self) -> None:
        if self._job_object is not None:
            self._job_object.close()
            self._job_object = None

    def _atexit_cleanup(self) -> None:
        if self._process is not None or self._state in (GatewayState.RUNNING, GatewayState.STARTING):
            try:
                self.stop()
            except Exception:
                self._force_terminate_process()
                restore_intercept_metrics()
