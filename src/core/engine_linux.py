"""Mihomo lifecycle controller for Linux x86_64 with zero-password systemd helper daemon & safe shutdown."""

from __future__ import annotations

import atexit
import ipaddress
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
    flush_windows_dns_cache as flush_linux_dns_cache,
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
from version import APP_VERSION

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
    """Manages Mihomo (linux amd64), external VPN interception, Linux TUN routing, DNS shield & safe shutdown."""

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
        self._supervisor_dir: Path = get_app_data_dir() / "mihomo_home" / "supervisor"
        self._log_tail_stop: Optional[threading.Event] = None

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
        """Locate the Linux amd64 mihomo binary in trusted application or root-owned directories."""
        bin_name = "mihomo"
        candidates = [
            Path("/var/lib/kotawg/bin") / bin_name,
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
            ver = m.group(0) if m else (out.splitlines()[0][:48] if out else "unknown")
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
        from core.linux_privileged_supervisor import is_helper_daemon_available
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
            "is_admin": True if (is_admin() or is_helper_daemon_available()) else False,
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
            if ext_vpn is not None:
                cache_key = (ext_vpn.name, ext_vpn.ipv4)
                if ext_vpn.dns_servers:
                    if len(self._cached_ext_vpn_dns) >= 16:
                        self._cached_ext_vpn_dns.clear()
                    self._cached_ext_vpn_dns[cache_key] = list(ext_vpn.dns_servers)
                elif cache_key in self._cached_ext_vpn_dns:
                    ext_vpn.dns_servers = list(self._cached_ext_vpn_dns[cache_key])
            if adapter and adapter.name:
                ext_host_cidrs = detect_external_vpn_host_routes(adapter.name)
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
            dns_txt = ", ".join(ext_vpn.dns_servers) if ext_vpn.dns_servers else "1.1.1.1 (fallback)"
            self._emit_log(
                "INFO",
                f"Перехват внешнего VPN (TUNNEL-1): {ext_vpn.name} ({ext_vpn.ipv4 or 'tunnel'}, DNS={dns_txt})",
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
            str(rp.get("fake_ip_cidr") or ""),
        )

    @staticmethod
    def _derive_fake_ip_cidr(fake_ip_range: str) -> str:
        try:
            net = ipaddress.ip_network((fake_ip_range or "").strip(), strict=False)
            if net.version == 4:
                return str(net)
        except ValueError:
            pass
        return "198.19.0.0/16"

    def _route_params_dict(self, app_config: AppConfig) -> dict[str, Any]:
        return {
            "external_vpn_name": self.active_external_vpn.name if self.active_external_vpn else "",
            "original_metric": self.active_external_vpn.interface_metric if self.active_external_vpn else None,
            "physical_adapter_name": self.active_adapter.name if self.active_adapter else "",
            "physical_gateway": self.active_adapter.gateway if self.active_adapter else "",
            "external_vpn_dns": self.active_external_vpn.dns_servers if self.active_external_vpn else [],
            "vpn_endpoint_cidrs": list(self._last_vpn_endpoint_cidrs),
            "use_split_slash1": bool(app_config.use_split_slash1_routes),
            "smhnr_dns_shield": bool(app_config.smhnr_dns_shield),
            "enforce_strong_host": bool(app_config.enforce_strong_host),
            "tun_dns_ip": _derive_tun_dns_ip(app_config.fake_ip_range),
            "fake_ip_cidr": self._derive_fake_ip_cidr(app_config.fake_ip_range),
        }

    def _tail_supervisor_log(self, log_path: Path, stop_evt: threading.Event) -> None:
        fp = None
        last_ino = -1
        try:
            while not stop_evt.wait(30.0):
                try:
                    st = log_path.stat()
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
                    if cleaned and ("level=error" in cleaned.lower() or "level=fatal" in cleaned.lower()):
                        self._emit_log("ERROR", f"[mihomo] {cleaned}")
        finally:
            if fp is not None:
                try:
                    fp.close()
                except OSError:
                    pass

    def _drain_process_output(self, proc: subprocess.Popen[str], buffer: list[str]) -> None:
        """Continuously drain Mihomo stdout pipe to prevent 64 KB pipe buffer deadlock and detect crashes."""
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

    def start(self, app_config: AppConfig) -> tuple[bool, str]:
        with self._lock:
            if self._state in (GatewayState.RUNNING, GatewayState.STARTING):
                return True, "Шлюз уже запущен."
            self._stop_event.clear()
            self._state = GatewayState.STARTING
            self.last_error = ""

            mihomo_bin = self.find_mihomo_binary()
            if not mihomo_bin:
                self._state = GatewayState.ERROR
                msg = "Не найден исполняемый файл mihomo (Linux x64). Нажмите «Обновить ядро»."
                self.last_error = msg
                self._emit_log("ERROR", msg)
                return False, msg

            routes_modified = False
            try:
                has_geodata = self._sync_runtime_assets(mihomo_bin)
                self.active_api_port = _pick_free_loopback_port(app_config.api_port, 19090, check_udp=False)
                self.active_mixed_port = _pick_free_loopback_port(app_config.mixed_port, 17897, check_udp=True)
                self.active_dns_port = _pick_free_loopback_port(1053, 11053, check_udp=True)
                self.api_secret = secrets.token_hex(24)
                self.api_client.configure(port=self.active_api_port, secret=self.api_secret)

                gen = self._build_runtime_config(app_config, has_geodata)
                self.last_config_result = gen
                for warn in gen.warnings:
                    self._emit_log("WARNING", warn)

                if self._stop_event.is_set():
                    raise _StartupCancelledError("Запуск отменён пользователем.")

                self._write_text_atomic(self._runtime_config_path, gen.yaml_text)
                rp = self._route_params_dict(app_config)

                if not is_admin():
                    from core.linux_privileged_supervisor import call_helper_daemon, is_helper_daemon_available

                    if not is_helper_daemon_available():
                        raise RuntimeError(
                            "Служба kotawg-helper.service не запущена. "
                            f"Установите KotAWG через .run установщик (sudo ./KotAWG_{APP_VERSION}_Linux_x64.run) "
                            "или запустите приложение от root."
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
                    self._using_daemon = True
                    self._emit_log("INFO", "Запуск ядра Mihomo и TUN через службу kotawg-helper (без запроса пароля)...")
                    resp = call_helper_daemon({"action": "START", "session": session_payload}, timeout=20.0)
                    if self._stop_event.is_set():
                        call_helper_daemon({"action": "STOP", "data_dir": str(get_app_data_dir())}, timeout=10.0)
                        self._using_daemon = False
                        raise _StartupCancelledError("Запуск отменён пользователем.")
                    if not resp or not resp.get("ok"):
                        self._using_daemon = False
                        raise RuntimeError(str((resp or {}).get("error") or "Служба kotawg-helper не ответила."))
                    if resp.get("route_msg"):
                        self._emit_log("INFO" if resp.get("route_ok", True) else "WARNING", str(resp["route_msg"]))
                    if self._log_tail_stop is not None:
                        self._log_tail_stop.set()
                    tail_evt = threading.Event()
                    self._log_tail_stop = tail_evt
                    threading.Thread(target=self._tail_supervisor_log, args=(mihomo_log_path, tail_evt), daemon=True).start()
                else:
                    if is_tun_adapter_present(TUN_DEVICE_NAME):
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
                    self._job_object = ProcessJobObject()
                    proc = subprocess.Popen(
                        [str(mihomo_bin), "-d", str(self._home_dir), "-f", str(self._runtime_config_path)],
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
                        name="MihomoStdoutDrain",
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
                        tail = " | ".join(startup_output[-5:]) if startup_output else f"код выхода {proc.poll()}"
                        raise RuntimeError(f"Ядро Mihomo не смогло запуститься ({tail}).")
                    if not wait_for_tun_creation(TUN_DEVICE_NAME, timeout_sec=5.0, cancel_event=self._stop_event):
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
                        fake_ip_cidr=rp["fake_ip_cidr"],
                    )
                    if msg_m:
                        self._emit_log("INFO" if ok_m else "WARNING", msg_m)

                self._last_applied_route_key = self._route_reload_signature(app_config, rp)
                self._state = GatewayState.RUNNING
                ver = (self.api_client.get_version() or {}).get("version", "unknown")
                self._emit_log("INFO", f"Шлюз KotAWG запущен (Mihomo {ver}, TUN {TUN_DEVICE_NAME}).")
                return True, f"Шлюз запущен (Mihomo {ver})"
            except _StartupCancelledError as exc:
                self._force_terminate_process()
                self._using_daemon = False
                if routes_modified:
                    restore_intercept_metrics()
                self._state = GatewayState.STOPPED
                self._emit_log("INFO", str(exc))
                return False, str(exc)
            except Exception as exc:
                self._force_terminate_process()
                self._using_daemon = False
                if routes_modified:
                    restore_intercept_metrics()
                self._state = GatewayState.ERROR
                self.last_error = str(exc)
                self._emit_log("ERROR", self.last_error)
                return False, self.last_error

    def hot_reload(self, app_config: AppConfig) -> tuple[bool, str]:
        if self._stop_event.is_set():
            return False, "Операция отменена остановкой шлюза."
        with self._lock:
            if self._state != GatewayState.RUNNING or self._stop_event.is_set():
                return False, "Шлюз не запущен."
            has_geodata = (self._home_dir / "geoip.dat").is_file() and (self._home_dir / "geosite.dat").is_file()
            gen = self._build_runtime_config(app_config, has_geodata)
            self._write_text_atomic(self._runtime_config_path, gen.yaml_text)
            self.last_config_result = gen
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
                return False, "Ошибка hot-reload — перезапустите шлюз."

            if self._using_daemon:
                from core.linux_privileged_supervisor import call_helper_daemon

                ok = self.api_client.reload_config(self._runtime_config_path)
                if ok and not self._stop_event.is_set():
                    resp = call_helper_daemon({"action": "RELOAD_ROUTES", "route_params": rp}, timeout=10.0)
                    if resp and resp.get("route_msg"):
                        self._emit_log("INFO" if resp.get("route_ok", True) else "WARNING", str(resp["route_msg"]))
                    self._last_applied_route_key = new_sig
                    self.api_client.close_all_connections()
                    return True, "Конфигурация обновлена без разрыва TUN."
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
            if self.api_client.reload_config(self._runtime_config_path):
                apply_intercept_metrics(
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
                    fake_ip_cidr=rp["fake_ip_cidr"],
                )
                self._last_applied_route_key = new_sig
                self.api_client.close_all_connections()
                flush_linux_dns_cache()
                return True, "Конфигурация обновлена без разрыва TUN."
            return False, "Ошибка hot-reload — перезапустите шлюз."

    def stop(self) -> tuple[bool, str]:
        self._stop_event.set()
        # Out-of-band cancel: unblock an in-flight 20s daemon START before acquiring self._lock!
        if self._using_daemon and self._state == GatewayState.STARTING:
            try:
                from core.linux_privileged_supervisor import call_helper_daemon

                call_helper_daemon({"action": "STOP", "data_dir": str(get_app_data_dir())}, timeout=3.0)
            except Exception:
                pass
        with self._lock:
            if (
                self._state == GatewayState.STOPPED
                and self._process is None
                and not self._using_daemon
                and not is_tun_adapter_present(TUN_DEVICE_NAME)
            ):
                return True, "Шлюз уже остановлен."
            self._last_applied_route_key = None
            self._state = GatewayState.STOPPING

            if self._using_daemon:
                from core.linux_privileged_supervisor import call_helper_daemon

                if self._log_tail_stop is not None:
                    self._log_tail_stop.set()
                    self._log_tail_stop = None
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
                    self._emit_log("INFO", "Шлюз остановлен. Сетевые маршруты и DNS Linux восстановлены.")
                    return True, "Шлюз остановлен."
                return False, "Не удалось получить подтверждение остановки от службы kotawg-helper."

            remove_nrpt_dns_shield()
            proc = self._process
            if proc is not None and proc.poll() is None:
                self.api_client.close_all_connections(timeout=0.35)
                if self.api_client.disable_tun(timeout=1.2):
                    wait_for_tun_removal(TUN_DEVICE_NAME, timeout_sec=1.5)
                try:
                    proc.terminate()
                    proc.wait(timeout=1.2)
                except Exception:
                    self._force_terminate_process()
            self._process = None
            self._release_job()
            if not wait_for_tun_removal(TUN_DEVICE_NAME, timeout_sec=2.0):
                cleanup_stale_tun_routes(TUN_DEVICE_NAME)
            restore_intercept_metrics(
                fallback_vpn_name=self.active_external_vpn.name if self.active_external_vpn else "",
                fallback_phys_name=self.active_adapter.name if self.active_adapter else "",
                fallback_phys_gateway=self.active_adapter.gateway if self.active_adapter else "",
            )
            self._state = GatewayState.STOPPED
            self._emit_log("INFO", "Шлюз остановлен. Сетевые маршруты и DNS Linux восстановлены.")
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
        if self._using_daemon or self._process is not None or self._state in (
            GatewayState.RUNNING,
            GatewayState.STARTING,
        ):
            try:
                self.stop()
            except Exception:
                self._force_terminate_process()
                restore_intercept_metrics()
