"""Mihomo lifecycle controller for macOS Apple Silicon with External VPN interception, Privileged Supervisor & Transactional Rollback."""

from __future__ import annotations

import atexit
import json
import logging
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional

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
    flush_macos_dns_cache,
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
from utils.privileges import is_admin, run_privileged_shell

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
    """Manages Mihomo (darwin arm64), external VPN interception, macOS utun routing, DNS shield & safe shutdown."""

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

        self._using_daemon: bool = False
        self._using_supervisor: bool = False
        self._supervisor_dir: Path = get_app_data_dir() / "mihomo_home" / "supervisor"
        self._cmd_seq: int = 0
        self._log_tail_stop = threading.Event()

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
        self._last_tun_routes: list[str] = []
        self._cached_ext_vpn_dns: dict[tuple[str, str], list[str]] = {}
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
        """Locate the macOS arm64 mihomo binary in trusted application or root-owned directories."""
        bin_name = "mihomo"
        candidates = [
            Path("/Library/Application Support/KotAWG/bin") / bin_name,
            get_executable_dir() / "assets" / "bin" / bin_name,
            get_project_root() / "assets" / "bin" / bin_name,
            get_executable_dir() / bin_name,
            get_project_root() / bin_name,
        ]
        if not getattr(sys, "frozen", False):
            candidates.insert(0, get_privileged_bin_dir() / bin_name)
        for path in candidates:
            if path.is_file():
                return path
        if not getattr(sys, "frozen", False) and not is_admin():
            which = shutil.which("mihomo")
            return Path(which) if which else None
        return None

    def get_local_mihomo_version(self) -> tuple[str, Optional[Path]]:
        """Query installed mihomo version synchronously (cached by binary path, mtime, and size)."""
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
        """Ensure geoip.dat and geosite.dat are available in mihomo_home."""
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
        """Return pre-flight diagnostics using a single cached adapter query."""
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
            # On macOS, GUI runs as normal user and elevates via native admin dialog on Start
            "is_admin": True if sys.platform == "darwin" else is_admin(),
            "mihomo_path": str(mihomo) if mihomo else None,
            "has_geodata": has_geoip and has_geosite,
            "physical_adapter": adapter,
            "physical_adapters": physical_adapters,
            "external_vpns": external_vpns,
            "active_external_vpn": active_ext_vpn,
            "tun_present": is_tun_adapter_present(TUN_DEVICE_NAME),
        }

    def _build_runtime_config(self, app_config: AppConfig, has_geodata: bool) -> GeneratedConfigResult:
        from network.interface_detector import _run_cmd, compute_non_colliding_tun_routes, list_network_adapters

        list_network_adapters(TUN_DEVICE_NAME, force_refresh=True)
        adapter = detect_active_physical_adapter(app_config.selected_interface)
        self.active_adapter = adapter
        physical_name = adapter.name if adapter else ""
        physical_dns = adapter.dns_servers if adapter else []

        netstat_out = _run_cmd(["/usr/sbin/netstat", "-rn", "-f", "inet"]) if sys.platform == "darwin" else None

        ext_vpn: Optional[NetworkAdapterInfo] = None
        ext_host_cidrs: list[str] = []
        if app_config.intercept_external_vpn:
            ext_vpn = detect_active_external_vpn(app_config.external_vpn_adapter, TUN_DEVICE_NAME)
            if ext_vpn is not None:
                cache_key = (ext_vpn.name, ext_vpn.ipv4)
                if ext_vpn.dns_servers:
                    if len(self._cached_ext_vpn_dns) >= 16:
                        self._cached_ext_vpn_dns.pop(next(iter(self._cached_ext_vpn_dns)))
                    self._cached_ext_vpn_dns[cache_key] = list(ext_vpn.dns_servers)
                elif cache_key in self._cached_ext_vpn_dns:
                    ext_vpn.dns_servers = list(self._cached_ext_vpn_dns[cache_key])
            if adapter and adapter.name:
                ext_host_cidrs = detect_external_vpn_host_routes(adapter.name, netstat_out=netstat_out)
            for ep in detect_vpn_process_endpoints():
                if ep not in ext_host_cidrs:
                    ext_host_cidrs.append(ep)
        self.active_external_vpn = ext_vpn
        self._last_vpn_endpoint_cidrs = list(ext_host_cidrs)

        tun_routes = (
            compute_non_colliding_tun_routes(TUN_DEVICE_NAME, netstat_out=netstat_out)
            if (sys.platform == "darwin" and app_config.intercept_external_vpn and app_config.use_split_slash1_routes)
            else None
        )
        self._last_tun_routes = list(tun_routes or [])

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
                f"ifIndex={ext_vpn.interface_index}, DNS={dns_txt})",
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
            tun_route_addresses=tun_routes,
            tun_mtu_override=effective_mtu,
            log_level="info" if self._log_recording else "warning",
        )

    def _route_reload_signature(self, app_config: AppConfig, rp: dict[str, Any]) -> tuple:
        return (
            app_config.routing_mode.value,
            int(self.active_mtu),
            str(rp.get("external_vpn_name") or ""),
            str(rp.get("physical_adapter_name") or ""),
            str(rp.get("physical_gateway") or ""),
            tuple(rp.get("external_vpn_dns") or ()),
            tuple(sorted(rp.get("vpn_endpoint_cidrs") or ())),
            bool(rp.get("use_split_slash1", True)),
            bool(rp.get("smhnr_dns_shield", True)),
            bool(rp.get("enforce_strong_host", True)),
            str(rp.get("tun_dns_ip") or ""),
            tuple(rp.get("tun_routes") or ()),
        )

    def _route_params_dict(self, app_config: AppConfig) -> dict[str, Any]:
        return {
            "external_vpn_name": self.active_external_vpn.name if self.active_external_vpn else "",
            "original_metric": (
                self.active_external_vpn.interface_metric if self.active_external_vpn else None
            ),
            "physical_adapter_name": self.active_adapter.name if self.active_adapter else "",
            "physical_gateway": self.active_adapter.gateway if self.active_adapter else "",
            "external_vpn_dns": self.active_external_vpn.dns_servers if self.active_external_vpn else [],
            "vpn_endpoint_cidrs": list(self._last_vpn_endpoint_cidrs),
            "use_split_slash1": bool(app_config.use_split_slash1_routes),
            "smhnr_dns_shield": bool(app_config.smhnr_dns_shield),
            "enforce_strong_host": bool(app_config.enforce_strong_host),
            "tun_dns_ip": _derive_tun_dns_ip(app_config.fake_ip_range),
            "tun_routes": list(self._last_tun_routes),
        }

    def _build_supervisor_command(self, session_dir: Path) -> str:
        if getattr(sys, "frozen", False):
            parts = [sys.executable, "--kotawg-supervisor", str(session_dir)]
        else:
            main_py = str(get_project_root() / "main.py")
            parts = [sys.executable, main_py, "--kotawg-supervisor", str(session_dir)]
        return " ".join(shlex.quote(p) for p in parts) + " >/dev/null 2>&1 &"

    def _tail_supervisor_log(self, log_path: Path, stop_evt: threading.Event) -> None:
        """Low-overhead log tail keeping a single open descriptor and checking file growth before reading."""
        fp = None
        last_ino = -1
        try:
            while not stop_evt.wait(30.0):
                try:
                    st = log_path.stat()
                except FileNotFoundError:
                    continue
                except OSError:
                    continue
                if fp is None or st.st_ino != last_ino:
                    if fp is not None:
                        try:
                            fp.close()
                        except OSError:
                            pass
                    try:
                        fp = log_path.open("r", encoding="utf-8", errors="replace")
                        last_ino = st.st_ino
                    except OSError:
                        fp = None
                        continue
                if st.st_size <= fp.tell():
                    continue
                for line in fp:
                    cleaned = line.strip()
                    if cleaned:
                        low = cleaned.lower()
                        if "level=error" in low or "level=fatal" in low or (
                            "fatal" in low and "level=warning" not in low
                        ):
                            self._emit_log("ERROR", f"[mihomo] {cleaned}")
        finally:
            if fp is not None:
                try:
                    fp.close()
                except OSError:
                    pass

    def _send_supervisor_cmd(self, action: str, extra: Optional[dict[str, Any]] = None) -> int:
        self._cmd_seq += 1
        payload: dict[str, Any] = {"action": action, "seq": self._cmd_seq, "ts": time.time()}
        if extra:
            payload.update(extra)
        cmd_file = self._supervisor_dir / "cmd.json"
        tmp = cmd_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, cmd_file)
        return self._cmd_seq

    def _read_supervisor_status(self) -> dict[str, Any]:
        status_file = self._supervisor_dir / "status.json"
        if not status_file.is_file():
            return {}
        try:
            return json.loads(status_file.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def start(self, app_config: AppConfig) -> tuple[bool, str]:
        """Start KotAWG dispatcher on macOS Apple Silicon (uses native privileged supervisor when non-root)."""
        with self._lock:
            if self._state in (GatewayState.RUNNING, GatewayState.STARTING):
                return True, "Шлюз уже запущен."
            self._stop_event.clear()

            self._state = GatewayState.STARTING
            self.last_error = ""

            mihomo_bin = self.find_mihomo_binary()
            if not mihomo_bin:
                self._state = GatewayState.ERROR
                msg = (
                    "Не найден исполняемый файл mihomo (macOS arm64). "
                    "Поместите бинарник mihomo в папку assets/bin/."
                )
                self.last_error = msg
                self._emit_log("ERROR", msg)
                return False, msg

            routes_modified = False
            try:
                has_geodata = self._sync_runtime_assets(mihomo_bin)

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

                rp = self._route_params_dict(app_config)

                if not is_admin() and sys.platform == "darwin":
                    from core.mac_privileged_supervisor import (
                        call_helper_daemon,
                        is_helper_daemon_available,
                    )

                    self._supervisor_dir.mkdir(parents=True, exist_ok=True)
                    mihomo_log_path = self._supervisor_dir / "mihomo.log"
                    session_payload = {
                        "parent_pid": os.getpid(),
                        "mihomo_bin": str(mihomo_bin),
                        "home_dir": str(self._home_dir),
                        "config_path": str(self._runtime_config_path),
                        "data_dir": str(get_app_data_dir()),
                        "log_file": str(mihomo_log_path),
                        "tun_device": TUN_DEVICE_NAME,
                        "api_port": self.active_api_port,
                        "api_secret": self.api_secret,
                        "route_params": rp,
                    }

                    if is_helper_daemon_available():
                        # Zero-password native macOS LaunchDaemon path!
                        self._using_daemon = True
                        self._using_supervisor = False
                        self._emit_log("INFO", "Запуск ядра Mihomo и utun через системную службу KotAWG (без запроса пароля)...")
                        resp = call_helper_daemon({"action": "START", "session": session_payload}, timeout=20.0)
                        if self._stop_event.is_set():
                            call_helper_daemon({"action": "STOP"}, timeout=10.0)
                            self._using_daemon = False
                            raise _StartupCancelledError("Запуск отменён пользователем.")
                        if not resp or not resp.get("ok"):
                            self._using_daemon = False
                            err_msg = (resp or {}).get("error") or "Системная служба KotAWG не ответила."
                            raise RuntimeError(str(err_msg))
                        route_msg = str(resp.get("route_msg") or "")
                        if route_msg:
                            self._emit_log("INFO" if resp.get("route_ok", True) else "WARNING", route_msg)
                        self._log_tail_stop.set()
                        tail_evt = threading.Event()
                        self._log_tail_stop = tail_evt
                        threading.Thread(
                            target=self._tail_supervisor_log,
                            args=(mihomo_log_path, tail_evt),
                            daemon=True,
                        ).start()
                    else:
                        # NEVER invoke osascript / AppleScript password prompts on macOS!
                        # Ask the user cleanly to enable KotAWG in macOS Login Items & Extensions.
                        self._using_daemon = False
                        self._using_supervisor = False
                        plist_installed = Path("/Library/LaunchDaemons/com.kotawg.helper.plist").is_file()
                        if plist_installed:
                            raise RuntimeError(
                                "MACOS_HELPER_DISABLED:Системная служба KotAWG отключена в настройках macOS.\n\n"
                                "Включите KotAWG в разделе «Системные настройки → Основные → "
                                "Объекты входа и расширения → Разрешить в фоновом режиме», "
                                "затем нажмите «Старт» ещё раз."
                            )
                        raise RuntimeError(
                            "MACOS_HELPER_DISABLED:Системная служба KotAWG не установлена.\n\n"
                            "Установите KotAWG через установщик (.pkg) и убедитесь, что KotAWG включён "
                            "в «Системные настройки → Основные → Объекты входа и расширения»."
                        )

                else:
                    # Already running as root — direct execution
                    self._using_supervisor = False
                    if is_tun_adapter_present(TUN_DEVICE_NAME):
                        self._emit_log("WARNING", f"Найден остаточный адаптер {TUN_DEVICE_NAME} — выполняю очистку маршрутов...")
                        cleanup_stale_tun_routes(TUN_DEVICE_NAME)

                    routes_modified = True
                    pre_apply_vpn_routes(
                        external_vpn_name=rp["external_vpn_name"],
                        original_metric=rp["original_metric"],
                        physical_adapter_name=rp["physical_adapter_name"],
                        physical_gateway=rp["physical_gateway"],
                        external_vpn_dns=rp["external_vpn_dns"],
                        vpn_endpoint_cidrs=rp["vpn_endpoint_cidrs"],
                        use_split_slash1=rp["use_split_slash1"],
                        enforce_strong_host=rp["enforce_strong_host"],
                    )

                    if self._stop_event.is_set():
                        raise _StartupCancelledError("Запуск отменён пользователем.")

                    self._job_object = ProcessJobObject()
                    proc = subprocess.Popen(
                        [
                            str(mihomo_bin),
                            "-d",
                            str(self._home_dir),
                            "-f",
                            str(self._runtime_config_path),
                        ],
                        cwd=str(self._home_dir),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        start_new_session=True,
                    )
                    self._process = proc
                    self._job_object.assign_process(proc.pid)

                    startup_output: list[str] = []
                    threading.Thread(
                        target=self._drain_process_output,
                        args=(proc, startup_output),
                        daemon=True,
                    ).start()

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
                        raise RuntimeError(f"Виртуальный интерфейс {TUN_DEVICE_NAME} не создался.")

                    ok_m, msg_m = apply_intercept_metrics(
                        external_vpn_name=rp["external_vpn_name"],
                        original_metric=rp["original_metric"],
                        physical_adapter_name=rp["physical_adapter_name"],
                        physical_gateway=rp["physical_gateway"],
                        tun_name=TUN_DEVICE_NAME,
                        external_vpn_dns=rp["external_vpn_dns"],
                        vpn_endpoint_cidrs=rp["vpn_endpoint_cidrs"],
                        use_split_slash1=rp["use_split_slash1"],
                        smhnr_dns_shield=rp["smhnr_dns_shield"],
                        enforce_strong_host=rp["enforce_strong_host"],
                        tun_dns_ip=rp["tun_dns_ip"],
                        tun_routes=rp["tun_routes"],
                    )
                    if msg_m:
                        self._emit_log("INFO" if ok_m else "WARNING", msg_m)

                self._last_applied_route_key = self._route_reload_signature(app_config, rp)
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
                self._using_supervisor = False
                self._using_daemon = False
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
                self._using_supervisor = False
                self._using_daemon = False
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
        self._handle_unexpected_exit(proc)

    def _handle_unexpected_exit(self, proc: subprocess.Popen[str]) -> None:
        """Detect unexpected mihomo crash while RUNNING and rollback routes/DNS immediately."""
        if self._stop_event.is_set():
            return
        rc = proc.poll()
        if rc is None:
            try:
                rc = proc.wait(timeout=1.0)
            except Exception:
                return
        with self._lock:
            if self._stop_event.is_set() or self._process is not proc or self._state != GatewayState.RUNNING:
                return
            self._state = GatewayState.ERROR
            self._process = None
            self._release_job()
            msg = f"Ядро Mihomo неожиданно завершилось (код выхода {rc}). Выполняется откат маршрутов и DNS..."
            self.last_error = msg
            self._emit_log("ERROR", msg)
            try:
                remove_nrpt_dns_shield()
            except Exception:
                pass
            try:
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
            except Exception as exc:
                self._emit_log("WARNING", f"Ошибка отката маршрутов после сбоя Mihomo: {exc}")
        if self._crash_cb:
            try:
                self._crash_cb(msg)
            except Exception:
                pass

    def hot_reload(self, app_config: AppConfig) -> tuple[bool, str]:
        """Regenerate runtime_config.yaml and hot-reload Mihomo safely without re-prompting for admin."""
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

            rp = self._route_params_dict(app_config)
            new_sig = self._route_reload_signature(app_config, rp)
            routes_unchanged = (
                self._last_applied_route_key is not None
                and new_sig == self._last_applied_route_key
            )
            if routes_unchanged:
                ok = self.api_client.reload_config(self._runtime_config_path)
                if ok and not self._stop_event.is_set():
                    self.api_client.flush_fakeip_cache()
                    self._emit_log("INFO", "Правила маршрутизации обновлены на лету без сброса активных соединений.")
                    return True, "Правила обновлены на лету."
                self._emit_log("ERROR", "Не удалось выполнить hot-reload конфигурации.")
                return False, "Ошибка hot-reload — перезапустите шлюз."

            if self._using_daemon:
                from core.mac_privileged_supervisor import call_helper_daemon

                ok = self.api_client.reload_config(self._runtime_config_path)
                if ok and not self._stop_event.is_set():
                    resp = call_helper_daemon({"action": "RELOAD_ROUTES", "route_params": rp}, timeout=10.0)
                    if resp and resp.get("route_msg"):
                        self._emit_log("INFO" if resp.get("route_ok", True) else "WARNING", str(resp["route_msg"]))
                    self._last_applied_route_key = new_sig
                    self.api_client.close_all_connections()
                    self._emit_log("INFO", "Конфигурация и маршруты обновлены на лету (hot-reload + сброс DNS-кэша).")
                    return True, "Конфигурация обновлена без разрыва TUN."
                self._emit_log("ERROR", "Не удалось выполнить hot-reload конфигурации.")
                return False, "Ошибка hot-reload — перезапустите шлюз."

            if self._using_supervisor:
                ok = self.api_client.reload_config(self._runtime_config_path)
                if ok and not self._stop_event.is_set():
                    seq = self._send_supervisor_cmd("RELOAD_ROUTES", {"route_params": rp})
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline and not self._stop_event.is_set():
                        st = self._read_supervisor_status()
                        if int(st.get("ack_seq") or 0) >= seq:
                            route_msg = str(st.get("route_msg") or "")
                            if route_msg:
                                self._emit_log("INFO" if st.get("route_ok", True) else "WARNING", route_msg)
                            break
                        time.sleep(0.15)
                    self._last_applied_route_key = new_sig
                    self.api_client.close_all_connections()
                    self._emit_log("INFO", "Конфигурация и маршруты обновлены на лету (hot-reload + сброс DNS-кэша).")
                    return True, "Конфигурация обновлена без разрыва TUN."
                self._emit_log("ERROR", "Не удалось выполнить hot-reload конфигурации.")
                return False, "Ошибка hot-reload — перезапустите шлюз."

            pre_apply_vpn_routes(
                external_vpn_name=rp["external_vpn_name"],
                original_metric=rp["original_metric"],
                physical_adapter_name=rp["physical_adapter_name"],
                physical_gateway=rp["physical_gateway"],
                external_vpn_dns=rp["external_vpn_dns"],
                vpn_endpoint_cidrs=rp["vpn_endpoint_cidrs"],
                use_split_slash1=rp["use_split_slash1"],
                enforce_strong_host=rp["enforce_strong_host"],
            )

            ok = self.api_client.reload_config(self._runtime_config_path)
            if ok and not self._stop_event.is_set():
                ok_m, msg_m = apply_intercept_metrics(
                    external_vpn_name=rp["external_vpn_name"],
                    original_metric=rp["original_metric"],
                    physical_adapter_name=rp["physical_adapter_name"],
                    physical_gateway=rp["physical_gateway"],
                    tun_name=TUN_DEVICE_NAME,
                    external_vpn_dns=rp["external_vpn_dns"],
                    vpn_endpoint_cidrs=rp["vpn_endpoint_cidrs"],
                    use_split_slash1=rp["use_split_slash1"],
                    smhnr_dns_shield=rp["smhnr_dns_shield"],
                    enforce_strong_host=rp["enforce_strong_host"],
                    tun_dns_ip=rp["tun_dns_ip"],
                    tun_routes=rp["tun_routes"],
                )
                self._last_applied_route_key = new_sig
                self.api_client.close_all_connections()
                if msg_m:
                    self._emit_log("INFO" if ok_m else "WARNING", msg_m)
                else:
                    flush_macos_dns_cache()

                self._emit_log("INFO", "Конфигурация и маршруты обновлены на лету (hot-reload + сброс DNS-кэша).")
                return True, "Конфигурация обновлена без разрыва TUN."

            self._emit_log("ERROR", "Не удалось выполнить hot-reload конфигурации.")
            return False, "Ошибка hot-reload — перезапустите шлюз."

    def stop(self) -> tuple[bool, str]:
        """Gracefully tear down utun, terminate Mihomo, and restore macOS routes & DNS."""
        self._stop_event.set()
        if self._state == GatewayState.STARTING:
            if self._using_daemon:
                try:
                    from core.mac_privileged_supervisor import call_helper_daemon

                    call_helper_daemon({"action": "STOP", "data_dir": str(get_app_data_dir())}, timeout=3.0)
                except Exception:
                    pass
            elif self._using_supervisor:
                try:
                    self._send_supervisor_cmd("STOP")
                except Exception:
                    pass
        with self._lock:
            if (
                self._state == GatewayState.STOPPED
                and self._process is None
                and not self._using_daemon
                and not self._using_supervisor
                and not is_tun_adapter_present(TUN_DEVICE_NAME)
            ):
                return True, "Шлюз уже остановлен."

            self._last_applied_route_key = None
            self._state = GatewayState.STOPPING
            self._emit_log("INFO", "Выполняется корректная остановка шлюза (Graceful Shutdown)...")

            if self._using_daemon:
                from core.mac_privileged_supervisor import call_helper_daemon

                self._log_tail_stop.set()
                try:
                    self.api_client.close_all_connections(timeout=0.35)
                except Exception:
                    pass
                stop_payload = {"action": "STOP", "data_dir": str(get_app_data_dir())}
                resp = call_helper_daemon(stop_payload, timeout=10.0)
                if not resp or not resp.get("ok"):
                    time.sleep(0.35)
                    resp = call_helper_daemon(stop_payload, timeout=10.0)
                self._using_daemon = False
                self._state = GatewayState.STOPPED
                if resp and resp.get("ok"):
                    self._emit_log("INFO", "Шлюз остановлен. Сетевые маршруты и DNS macOS восстановлены.")
                    return True, "Шлюз остановлен."
                self._emit_log(
                    "WARNING",
                    "Служба KotAWG не ответила при остановке — проверьте настройки DNS в macOS, если интернет не восстановился.",
                )
                return False, "Не удалось получить подтверждение остановки от службы KotAWG."

            if self._using_supervisor:
                self._log_tail_stop.set()
                try:
                    self.api_client.close_all_connections(timeout=0.35)
                except Exception:
                    pass
                self._send_supervisor_cmd("STOP")
                deadline = time.monotonic() + 6.0
                stopped_ok = False
                while time.monotonic() < deadline:
                    st = self._read_supervisor_status()
                    if str(st.get("state") or "") == "stopped":
                        stopped_ok = True
                        break
                    time.sleep(0.15)
                self._using_supervisor = False
                try:
                    (self._supervisor_dir / "session.json").unlink(missing_ok=True)
                except OSError:
                    pass
                self._state = GatewayState.STOPPED
                if stopped_ok:
                    self._emit_log("INFO", "Шлюз остановлен. Сетевые маршруты и DNS macOS восстановлены.")
                    return True, "Шлюз остановлен."
                self._emit_log(
                    "WARNING",
                    "Истекло время ожидания остановки супервизора macOS — проверьте маршруты и DNS.",
                )
                return False, "Не удалось подтвердить остановку супервизора macOS."

            remove_nrpt_dns_shield()

            proc = self._process
            if proc is not None and proc.poll() is None:
                self.api_client.close_all_connections(timeout=0.35)
                if self.api_client.disable_tun(timeout=1.2):
                    wait_for_tun_removal(TUN_DEVICE_NAME, timeout_sec=1.5)

            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=1.2)
                except subprocess.TimeoutExpired:
                    self._force_terminate_process()
            else:
                self._force_terminate_process()

            self._process = None
            self._release_job()

            removed = wait_for_tun_removal(TUN_DEVICE_NAME, timeout_sec=2.0)
            if not removed:
                is_clean, msgs = cleanup_stale_tun_routes(TUN_DEVICE_NAME)
                for m in msgs:
                    self._emit_log("INFO" if is_clean else "WARNING", m)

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

            self._state = GatewayState.STOPPED
            self._emit_log("INFO", "Шлюз остановлен. Сетевые маршруты и DNS macOS восстановлены.")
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
        if self._using_daemon or self._using_supervisor or self._process is not None or self._state in (
            GatewayState.RUNNING,
            GatewayState.STARTING,
        ):
            try:
                self.stop()
            except Exception:
                self._force_terminate_process()
                restore_intercept_metrics()
