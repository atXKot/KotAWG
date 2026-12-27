"""Privileged macOS daemon & supervisor for KotAWG: zero-prompt LaunchDaemon + crash-safe Mihomo/utun/DNS manager."""

from __future__ import annotations

try:
    import grp
except ImportError:  # Windows test environments
    grp = None  # type: ignore[assignment]
import json
import os
import re
import selectors
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional

HELPER_SOCKET_PATH = "/var/run/kotawg_helper.sock"
MAX_IPC_PAYLOAD_BYTES = 64 * 1024
_SAFE_TUN_RE = re.compile(r"^utun[0-9]{1,3}$")


def _allowed_binary_roots() -> tuple[Path, ...]:
    roots = [
        Path("/Applications/KotAWG.app").resolve(),
        Path("/Library/Application Support/KotAWG/bin").resolve(),
    ]
    if not getattr(sys, "frozen", False):
        roots.append(Path(__file__).resolve().parent.parent)
    return tuple(roots)


def _validate_trusted_mihomo_bin(raw_path: str) -> Path:
    candidate = Path(str(raw_path or "")).resolve(strict=True)
    if candidate.name != "mihomo" or not candidate.is_file():
        raise PermissionError("Разрешён запуск только доверенного бинарника mihomo.")
    allowed_roots = _allowed_binary_roots()
    if not any(root in candidate.parents for root in allowed_roots):
        raise PermissionError(f"Недоверенный путь к бинарнику mihomo: {candidate}")
    if getattr(sys, "frozen", False) and os.geteuid() == 0:
        st = candidate.stat()
        if st.st_uid != 0 or (st.st_mode & 0o022):
            raise PermissionError("Бинарник mihomo должен принадлежать root и быть защищён от записи.")
    return candidate


def _validate_safe_session_path(raw_path: str, expected_name: str, must_exist: bool = False) -> Path:
    p = Path(str(raw_path or ""))
    if not str(p).strip() or p.is_symlink():
        raise PermissionError(f"Некорректный или символьный путь: {raw_path}")
    resolved = p.resolve(strict=must_exist)
    if expected_name and resolved.name != expected_name:
        raise PermissionError(f"Ожидалось имя файла/каталога {expected_name}, получено {resolved.name}")
    # Prevent writing to system directories (resolve both sides so /etc -> /private/etc is matched on macOS)
    for forbidden in (
        "/etc",
        "/private/etc",
        "/var",
        "/private/var",
        "/System",
        "/usr",
        "/bin",
        "/sbin",
        "/Applications",
        "/Library",
        "/Volumes",
        "/cores",
    ):
        fp = Path(forbidden).resolve(strict=False)
        if resolved == fp or fp in resolved.parents:
            raise PermissionError(f"Запрещённый системный путь: {resolved}")
    return resolved


_FORBIDDEN_ROOT_YAML_KEYS = frozenset({
    "listeners",
    "redir-port",
    "tproxy-port",
    "port",
    "socks-port",
    "external-ui",
    "external-ui-url",
    "external-ui-name",
    "proxy-providers",
    "rule-providers",
    "script",
    "ebpf",
    "external-controller-unix",
    "external-controller-tls",
    "external-controller-pipe",
})


def _validate_runtime_yaml_for_root(config_path: Path, expected_tun: str, expected_api_port: int) -> None:
    """Validate runtime_config.yaml before launching Mihomo as root on macOS."""
    import yaml

    raw_bytes = config_path.read_bytes()
    if len(raw_bytes) > 512 * 1024:
        raise PermissionError("runtime_config.yaml превышает допустимый размер (512 КБ).")
    parsed = yaml.safe_load(raw_bytes.decode("utf-8", errors="strict"))
    if not isinstance(parsed, dict):
        raise PermissionError("runtime_config.yaml должен быть YAML-объектом.")
    for key in _FORBIDDEN_ROOT_YAML_KEYS:
        if key in parsed:
            raise PermissionError(f"Запрещённая директива в root-конфиге Mihomo: {key}")

    allow_lan = bool(parsed.get("allow-lan", False))
    bind_addr = str(parsed.get("bind-address", "127.0.0.1")).strip()
    if allow_lan:
        auth = parsed.get("authentication")
        if not isinstance(auth, list) or not any(isinstance(x, str) and ":" in x for x in auth):
            raise PermissionError("allow-lan требует непустую секцию authentication.")
    elif bind_addr not in ("127.0.0.1", "localhost"):
        raise PermissionError(f"Запрещённый bind-address в root-конфиге: {bind_addr}")

    mixed_port = parsed.get("mixed-port")
    if not isinstance(mixed_port, int) or not (1024 <= mixed_port <= 65535):
        raise PermissionError(f"Некорректный mixed-port: {mixed_port!r}")

    ext_ctrl = str(parsed.get("external-controller") or "").strip()
    if ext_ctrl != f"127.0.0.1:{expected_api_port}":
        raise PermissionError(f"Некорректный external-controller: {ext_ctrl!r}")

    secret = str(parsed.get("secret") or "").strip()
    if len(secret) < 16:
        raise PermissionError("Секрет API в runtime_config.yaml отсутствует или слишком короткий.")

    tun = parsed.get("tun")
    if isinstance(tun, dict):
        tun_dev = str(tun.get("device") or "").strip()
        if tun_dev and tun_dev != expected_tun:
            raise PermissionError(f"Несоответствие TUN device в YAML ({tun_dev}) и IPC ({expected_tun}).")

    dns = parsed.get("dns")
    if isinstance(dns, dict) and dns.get("listen"):
        listen_s = str(dns["listen"]).strip()
        if not listen_s.startswith("127.0.0.1:"):
            raise PermissionError(f"Запрещённый dns.listen: {listen_s}")
        try:
            dns_port = int(listen_s.rsplit(":", 1)[1])
        except ValueError as exc:
            raise PermissionError(f"Некорректный порт dns.listen: {listen_s}") from exc
        if not (1024 <= dns_port <= 65535):
            raise PermissionError(f"Порт dns.listen вне безопасного диапазона: {dns_port}")


def _open_log_nofollow(log_file: Path):
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(log_file), flags, 0o644)
    return os.fdopen(fd, "w", encoding="utf-8", buffering=1)


def _recv_json_line(sock: socket.socket) -> Optional[dict[str, Any]]:
    chunks: list[bytes] = []
    total = 0
    while True:
        data = sock.recv(16384)
        if not data:
            break
        total += len(data)
        if total > MAX_IPC_PAYLOAD_BYTES:
            raise ValueError("Превышен максимальный размер IPC-сообщения.")
        chunks.append(data)
        if b"\n" in data:
            break
    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    if not raw:
        return None
    parsed = json.loads(raw.splitlines()[0])
    return parsed if isinstance(parsed, dict) else None


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fp.write(json.dumps(payload, ensure_ascii=False, indent=2))
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _is_pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _read_mihomo_error_tail(log_file: Path) -> str:
    try:
        if not log_file.is_file():
            return ""
        lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
        errs = [
            ln.strip()
            for ln in lines
            if "level=error" in ln.lower() or "level=fatal" in ln.lower()
        ]
        if errs:
            return " | ".join(errs[-3:])
        return " | ".join(ln.strip() for ln in lines[-3:] if ln.strip())
    except Exception:
        return ""


class _ManagedMihomoSession:
    """Thread-safe controller for a single Mihomo + macOS route/DNS session (runs as root)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._log_fp: Optional[Any] = None
        self._log_file: Optional[Path] = None
        self._tun_device: str = "utun19"
        self._api_port: int = 9090
        self._api_secret: str = ""
        self._parent_pid: int = 0
        self._route_params: dict[str, Any] = {}
        self._routes_modified: bool = False
        self._watchdog_stop: Optional[threading.Event] = None
        self._watchdog_wake_w: Optional[socket.socket] = None
        self._cancel_start = threading.Event()

    def request_cancel_start(self) -> None:
        self._cancel_start.set()

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def start(self, session: dict[str, Any]) -> dict[str, Any]:
        self._cancel_start.clear()
        with self._lock:
            if self._proc is not None:
                self.stop()

            data_dir = str(session.get("data_dir") or "").strip()
            if data_dir:
                safe_data_dir = _validate_safe_session_path(data_dir, expected_name="")
                if safe_data_dir.name not in ("KotAWG", "data"):
                    raise PermissionError(f"Недоверенный каталог данных: {safe_data_dir}")
                os.environ["KOTAWG_DATA_DIR"] = str(safe_data_dir)

            from core.api_client import MihomoApiClient
            from network.interface_detector import is_tun_adapter_present
            from network.route_guard import (
                apply_intercept_metrics,
                cleanup_stale_tun_routes,
                pre_apply_vpn_routes,
                wait_for_tun_creation,
            )

            self._parent_pid = int(session.get("parent_pid") or 0)
            mihomo_bin = _validate_trusted_mihomo_bin(str(session.get("mihomo_bin") or ""))
            home_dir = _validate_safe_session_path(str(session.get("home_dir") or ""), expected_name="mihomo_home", must_exist=True)
            config_path = _validate_safe_session_path(str(session.get("config_path") or ""), expected_name="runtime_config.yaml", must_exist=True)
            if home_dir not in config_path.parents:
                raise PermissionError("runtime_config.yaml должен находиться внутри mihomo_home.")
            raw_log = str(session.get("log_file") or (home_dir / "supervisor" / "mihomo.log"))
            log_file = _validate_safe_session_path(raw_log, expected_name="mihomo.log", must_exist=False)
            if home_dir not in log_file.parents:
                raise PermissionError("mihomo.log должен находиться внутри mihomo_home.")
            log_file.parent.mkdir(parents=True, exist_ok=True)
            self._log_file = log_file

            raw_tun = str(session.get("tun_device") or "utun19").strip()
            if not _SAFE_TUN_RE.match(raw_tun):
                raise ValueError(f"Некорректное имя TUN-устройства: {raw_tun}")
            self._tun_device = raw_tun

            api_port = int(session.get("api_port") or 9090)
            if not (1024 <= api_port <= 65535):
                raise ValueError(f"Некорректный порт API: {api_port}")
            _validate_runtime_yaml_for_root(config_path, expected_tun=self._tun_device, expected_api_port=api_port)
            self._api_port = api_port
            self._api_secret = str(session.get("api_secret") or "")
            self._route_params = dict(session.get("route_params") or {})
            rp = self._route_params

            try:
                if is_tun_adapter_present(self._tun_device):
                    cleanup_stale_tun_routes(self._tun_device)

                self._routes_modified = True
                pre_apply_vpn_routes(
                    external_vpn_name=str(rp.get("external_vpn_name") or ""),
                    original_metric=rp.get("original_metric"),
                    physical_adapter_name=str(rp.get("physical_adapter_name") or ""),
                    physical_gateway=str(rp.get("physical_gateway") or ""),
                    external_vpn_dns=rp.get("external_vpn_dns") or [],
                    vpn_endpoint_cidrs=rp.get("vpn_endpoint_cidrs") or [],
                    use_split_slash1=bool(rp.get("use_split_slash1", True)),
                    enforce_strong_host=bool(rp.get("enforce_strong_host", True)),
                )

                self._log_fp = _open_log_nofollow(log_file)
                self._proc = subprocess.Popen(
                    [str(mihomo_bin), "-d", str(home_dir), "-f", str(config_path)],
                    cwd=str(home_dir),
                    stdout=self._log_fp,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    start_new_session=True,
                )

                api_client = MihomoApiClient(port=self._api_port, secret=self._api_secret)
                try:
                    deadline = time.monotonic() + 8.0
                    api_ready = False
                    while time.monotonic() < deadline and not self._cancel_start.is_set():
                        if self._proc.poll() is not None:
                            break
                        if api_client.is_alive(timeout=0.45):
                            api_ready = True
                            break
                        time.sleep(0.15)
                finally:
                    api_client.close()

                if self._cancel_start.is_set():
                    self.stop()
                    return {"ok": False, "error": "Запуск отменён."}

                if not api_ready:
                    tail = _read_mihomo_error_tail(log_file)
                    rc = self._proc.poll()
                    self.stop()
                    return {
                        "ok": False,
                        "error": f"Ядро Mihomo не смогло запуститься: {tail or f'код выхода {rc}'}",
                    }

                tun_ready = wait_for_tun_creation(
                    self._tun_device, timeout_sec=5.0, cancel_event=self._cancel_start
                )
                if not tun_ready:
                    tail = _read_mihomo_error_tail(log_file)
                    self.stop()
                    detail = f" ({tail})" if tail else ""
                    return {
                        "ok": False,
                        "error": f"Виртуальный интерфейс {self._tun_device} не создался{detail}.",
                    }

                ok_m, msg_m = apply_intercept_metrics(
                    external_vpn_name=str(rp.get("external_vpn_name") or ""),
                    original_metric=rp.get("original_metric"),
                    physical_adapter_name=str(rp.get("physical_adapter_name") or ""),
                    physical_gateway=str(rp.get("physical_gateway") or ""),
                    tun_name=self._tun_device,
                    external_vpn_dns=rp.get("external_vpn_dns") or [],
                    vpn_endpoint_cidrs=rp.get("vpn_endpoint_cidrs") or [],
                    use_split_slash1=bool(rp.get("use_split_slash1", True)),
                    smhnr_dns_shield=bool(rp.get("smhnr_dns_shield", True)),
                    enforce_strong_host=bool(rp.get("enforce_strong_host", True)),
                    tun_dns_ip=str(rp.get("tun_dns_ip") or "198.19.0.2"),
                    tun_routes=rp.get("tun_routes") or [],
                )

                if self._watchdog_stop is not None:
                    self._watchdog_stop.set()
                self._wake_watchdog()
                session_stop_evt = threading.Event()
                self._watchdog_stop = session_stop_evt
                child_pid = self._proc.pid if self._proc is not None else 0
                threading.Thread(
                    target=self._watchdog_loop,
                    args=(self._parent_pid, child_pid, session_stop_evt),
                    daemon=True,
                ).start()

                return {
                    "ok": True,
                    "mihomo_pid": self._proc.pid,
                    "route_ok": ok_m,
                    "route_msg": msg_m,
                }
            except Exception as exc:
                self.stop()
                return {"ok": False, "error": str(exc)}

    def reload_routes(self, new_rp: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            from network.route_guard import apply_intercept_metrics, pre_apply_vpn_routes

            self._route_params.update(new_rp)
            rp = self._route_params
            pre_apply_vpn_routes(
                external_vpn_name=str(rp.get("external_vpn_name") or ""),
                original_metric=rp.get("original_metric"),
                physical_adapter_name=str(rp.get("physical_adapter_name") or ""),
                physical_gateway=str(rp.get("physical_gateway") or ""),
                external_vpn_dns=rp.get("external_vpn_dns") or [],
                vpn_endpoint_cidrs=rp.get("vpn_endpoint_cidrs") or [],
                use_split_slash1=bool(rp.get("use_split_slash1", True)),
                enforce_strong_host=bool(rp.get("enforce_strong_host", True)),
            )
            ok_r, msg_r = apply_intercept_metrics(
                external_vpn_name=str(rp.get("external_vpn_name") or ""),
                original_metric=rp.get("original_metric"),
                physical_adapter_name=str(rp.get("physical_adapter_name") or ""),
                physical_gateway=str(rp.get("physical_gateway") or ""),
                tun_name=self._tun_device,
                external_vpn_dns=rp.get("external_vpn_dns") or [],
                vpn_endpoint_cidrs=rp.get("vpn_endpoint_cidrs") or [],
                use_split_slash1=bool(rp.get("use_split_slash1", True)),
                smhnr_dns_shield=bool(rp.get("smhnr_dns_shield", True)),
                enforce_strong_host=bool(rp.get("enforce_strong_host", True)),
                tun_dns_ip=str(rp.get("tun_dns_ip") or "198.19.0.2"),
                tun_routes=rp.get("tun_routes") or [],
            )
            return {"ok": True, "route_ok": ok_r, "route_msg": msg_r}

    def stop(self, data_dir: str = "") -> dict[str, Any]:
        self._cancel_start.set()
        with self._lock:
            if data_dir:
                try:
                    safe_data_dir = _validate_safe_session_path(data_dir, expected_name="")
                    if safe_data_dir.name in ("KotAWG", "data"):
                        os.environ["KOTAWG_DATA_DIR"] = str(safe_data_dir)
                except Exception:
                    pass
            if self._watchdog_stop is not None:
                self._watchdog_stop.set()
                self._watchdog_stop = None
            self._wake_watchdog()
            from core.api_client import MihomoApiClient
            from network.interface_detector import is_tun_adapter_present
            from network.route_guard import (
                cleanup_stale_tun_routes,
                remove_nrpt_dns_shield,
                restore_intercept_metrics,
                wait_for_tun_removal,
            )

            try:
                remove_nrpt_dns_shield()
            except Exception:
                pass

            if self._proc is not None and self._proc.poll() is None:
                api_client = MihomoApiClient(port=self._api_port, secret=self._api_secret)
                try:
                    api_client.close_all_connections(timeout=0.35)
                    if api_client.disable_tun(timeout=1.2):
                        wait_for_tun_removal(self._tun_device, timeout_sec=1.5)
                except Exception:
                    pass
                finally:
                    api_client.close()
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=1.2)
                except Exception:
                    try:
                        self._proc.kill()
                        self._proc.wait(timeout=1.5)
                    except Exception:
                        pass

            self._proc = None
            if self._log_fp is not None:
                try:
                    self._log_fp.close()
                except Exception:
                    pass
                self._log_fp = None

            if is_tun_adapter_present(self._tun_device):
                wait_for_tun_removal(self._tun_device, timeout_sec=1.5)
            if is_tun_adapter_present(self._tun_device):
                cleanup_stale_tun_routes(self._tun_device)

            # Always restore routes & sweep stale virtual DNS even if daemon restarted mid-session
            rp = self._route_params
            try:
                restore_intercept_metrics(
                    fallback_vpn_name=str(rp.get("external_vpn_name") or ""),
                    fallback_phys_name=str(rp.get("physical_adapter_name") or ""),
                    fallback_phys_gateway=str(rp.get("physical_gateway") or ""),
                )
            except Exception:
                pass
            self._routes_modified = False

            return {"ok": True, "message": "Шлюз остановлен. Маршруты и DNS macOS восстановлены."}

    def _wake_watchdog(self) -> None:
        w = self._watchdog_wake_w
        if w is not None:
            try:
                w.send(b"\x01")
            except OSError:
                pass

    def _watchdog_loop(self, watched_pid: int, child_pid: int, stop_evt: threading.Event) -> None:
        """Event-driven process exit monitor using macOS kqueue EVFILT_PROC/NOTE_EXIT (0 idle wakeups, <1ms reaction)."""
        import select as _select

        kqueue_fn = getattr(_select, "kqueue", None)
        kevent_fn = getattr(_select, "kevent", None)
        if sys.platform == "darwin" and callable(kqueue_fn) and callable(kevent_fn):
            kq = None
            wake_r: Optional[socket.socket] = None
            wake_w: Optional[socket.socket] = None
            try:
                wake_r, wake_w = socket.socketpair()
                wake_r.setblocking(False)
                wake_w.setblocking(False)
                self._watchdog_wake_w = wake_w
                kq = kqueue_fn()
                changelist = [
                    kevent_fn(
                        wake_r.fileno(),
                        filter=_select.KQ_FILTER_READ,
                        flags=_select.KQ_EV_ADD | _select.KQ_EV_ENABLE,
                    )
                ]
                monitored = 0
                for pid in (watched_pid, child_pid):
                    if pid > 1:
                        changelist.append(
                            kevent_fn(
                                pid,
                                filter=_select.KQ_FILTER_PROC,
                                flags=_select.KQ_EV_ADD | _select.KQ_EV_ENABLE | _select.KQ_EV_ONESHOT,
                                fflags=_select.KQ_NOTE_EXIT,
                            )
                        )
                        monitored += 1
                if monitored > 0:
                    kq.control(changelist, 0, 0)
                    while not stop_evt.is_set():
                        try:
                            events = kq.control(None, 4)
                        except InterruptedError:
                            continue
                        for ev in events:
                            if ev.filter == _select.KQ_FILTER_READ:
                                try:
                                    wake_r.recv(64)
                                except OSError:
                                    pass
                                return
                            if ev.filter == _select.KQ_FILTER_PROC:
                                if not stop_evt.is_set():
                                    self.stop()
                                return
                    return
            except OSError:
                if not stop_evt.is_set() and (
                    (watched_pid > 1 and not _is_pid_alive(watched_pid)) or not self.is_running
                ):
                    self.stop()
                    return
            finally:
                self._watchdog_wake_w = None
                if kq is not None:
                    try:
                        kq.close()
                    except OSError:
                        pass
                for s in (wake_r, wake_w):
                    if s is not None:
                        try:
                            s.close()
                        except OSError:
                            pass

        while not stop_evt.wait(8.0):
            if watched_pid > 1 and not _is_pid_alive(watched_pid):
                self.stop()
                return
            if not self.is_running:
                self.stop()
                return


def call_helper_daemon(payload: dict[str, Any], timeout: float = 15.0) -> Optional[dict[str, Any]]:
    """Client helper used by the non-root GUI to talk to the LaunchDaemon over Unix socket."""
    if not Path(HELPER_SOCKET_PATH).exists():
        return None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(HELPER_SOCKET_PATH)
            sock.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
            return _recv_json_line(sock)
    except (OSError, ValueError):
        return None


def is_helper_daemon_available() -> bool:
    """Return True if the zero-password LaunchDaemon is reachable (waits briefly if installed & booting)."""
    plist_installed = Path("/Library/LaunchDaemons/com.kotawg.helper.plist").is_file()
    attempts = 10 if plist_installed else 2
    for attempt in range(attempts):
        resp = call_helper_daemon({"action": "PING"}, timeout=1.2)
        if resp and resp.get("ok"):
            return True
        if attempt < attempts - 1:
            time.sleep(0.35 if plist_installed else 0.2)
    return False


def _configure_socket_permissions(sock_path: str) -> None:
    """Restrict helper socket to root:staff (0o660) so non-interactive system accounts cannot connect."""
    try:
        if grp is not None:
            staff_gid = grp.getgrnam("staff").gr_gid
            os.chown(sock_path, 0, staff_gid)
        os.chmod(sock_path, 0o660)
    except (KeyError, OSError, AttributeError):
        os.chmod(sock_path, 0o660)


def _verify_peer_client(conn: socket.socket) -> bool:
    """Verify connecting Unix socket peer is KotAWG.app on frozen macOS builds."""
    if sys.platform != "darwin" or not getattr(sys, "frozen", False):
        return True
    try:
        import ctypes
        import struct

        SOL_LOCAL = 0
        LOCAL_PEERPID = 0x002
        raw_pid = conn.getsockopt(SOL_LOCAL, LOCAL_PEERPID, 4)
        peer_pid = struct.unpack("i", raw_pid)[0]
        if peer_pid <= 1:
            return False

        peer_path = ""
        try:
            libproc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            buf = ctypes.create_string_buffer(4096)
            ret = libproc.proc_pidpath(ctypes.c_int(peer_pid), buf, ctypes.c_uint32(len(buf)))
            if ret > 0:
                peer_path = buf.value.decode("utf-8", errors="replace").strip()
        except Exception:
            pass

        if not peer_path:
            proc = subprocess.run(
                ["/bin/ps", "-p", str(peer_pid), "-o", "comm="],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            peer_path = (proc.stdout or "").strip()

        if not peer_path:
            return False
        resolved = os.path.realpath(peer_path)
        if resolved != "/Applications/KotAWG.app/Contents/MacOS/KotAWG":
            return False
        st = os.stat(resolved)
        if st.st_mode & 0o022:
            return False
        return True
    except Exception:
        return False


def _install_core_as_root(repo: str = "") -> dict[str, Any]:
    """Securely download, SHA-256 verify, `-v` test, and install official Mihomo directly inside root daemon (zero LPE)."""
    import shutil
    import tempfile
    from urllib.parse import urlparse
    from config_builder.models import DEFAULT_MIHOMO_REPO
    from core.updater_mac import (
        GITHUB_DOWNLOAD_HOSTS,
        _safe_extract_gz,
        _stream_download,
        resolve_latest_mihomo_release,
    )

    clean_repo = (repo or DEFAULT_MIHOMO_REPO).strip()
    if clean_repo != DEFAULT_MIHOMO_REPO:
        raise PermissionError(f"Запрещённый репозиторий Mihomo: {clean_repo}")

    target_dir = Path("/Library/Application Support/KotAWG/bin")
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chown(target_dir, 0, 0)
    os.chmod(target_dir, 0o755)

    tmp_dir = Path(tempfile.mkdtemp(prefix=".kotawg_core_", dir=str(target_dir)))
    os.chmod(tmp_dir, 0o700)
    try:
        tag, dl_url, expected_sha256 = resolve_latest_mihomo_release(clean_repo)
        if not re.fullmatch(r"v?[A-Za-z0-9._-]+", tag):
            raise RuntimeError(f"Некорректный тег релиза Mihomo: {tag}")
        parsed = urlparse((dl_url or "").strip())
        if parsed.scheme != "https" or (parsed.hostname or "").lower() not in (
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "github-releases.githubusercontent.com",
        ):
            raise RuntimeError(f"Недоверенный URL загрузки Mihomo: {dl_url}")
        if not expected_sha256:
            raise RuntimeError("Не удалось получить контрольную сумму SHA-256 для проверки Mihomo.")

        gz_path = tmp_dir / f"mihomo-{tag}.gz"
        size, actual_sha256 = _stream_download(
            dl_url,
            gz_path,
            timeout=(15.0, 30.0),
            allowed_hosts=GITHUB_DOWNLOAD_HOSTS,
        )
        if size < 1_000_000:
            raise RuntimeError(f"Архив Mihomo слишком мал ({size} байт).")
        if actual_sha256 != expected_sha256.lower():
            raise RuntimeError("Контрольная сумма SHA-256 архива Mihomo не совпала!")

        tmp_dst = target_dir / f"mihomo.{os.getpid()}.new"
        try:
            _safe_extract_gz(gz_path, tmp_dst)
            os.chown(tmp_dst, 0, 0)
            os.chmod(tmp_dst, 0o755)
            try:
                subprocess.run(
                    ["/usr/bin/codesign", "--force", "--sign", "-", str(tmp_dst)],
                    capture_output=True,
                    timeout=10.0,
                )
            except Exception:
                pass
            proc = subprocess.run(
                [str(tmp_dst), "-v"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=6.0,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"Бинарник не прошёл проверку (-v): {proc.stderr or proc.stdout}")
            target_bin = target_dir / "mihomo"
            os.replace(tmp_dst, target_bin)
        except Exception:
            tmp_dst.unlink(missing_ok=True)
            raise
        return {"ok": True, "tag": tag, "target_path": str(target_bin)}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def run_daemon() -> int:
    """Root LaunchDaemon entry point (`--kotawg-daemon`) serving `/var/run/kotawg_helper.sock` with zero idle wakeups."""
    sock_path = Path(HELPER_SOCKET_PATH)
    if sock_path.exists():
        try:
            sock_path.unlink()
        except OSError:
            pass

    manager = _ManagedMihomoSession()
    shutdown_evt = threading.Event()
    wake_r, wake_w = socket.socketpair()
    wake_r.setblocking(False)
    wake_w.setblocking(False)

    def _on_sig(_signum: int, _frame: Any) -> None:
        shutdown_evt.set()
        try:
            wake_w.send(b"x")
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o117)
    try:
        server.bind(HELPER_SOCKET_PATH)
    finally:
        os.umask(old_umask)
    _configure_socket_permissions(HELPER_SOCKET_PATH)
    server.listen(8)
    server.setblocking(False)

    # Crash/reboot safety net in background AFTER socket is listening so PING responds in <0.2s
    def _boot_cleanup() -> None:
        try:
            from network.route_guard import cleanup_stale_tun_routes

            if not manager.is_running:
                cleanup_stale_tun_routes("utun19")
        except Exception:
            pass

    threading.Thread(target=_boot_cleanup, name="DaemonBootCleanup", daemon=True).start()

    sel = selectors.DefaultSelector()
    sel.register(server, selectors.EVENT_READ, data="accept")
    sel.register(wake_r, selectors.EVENT_READ, data="wake")
    conn_sem = threading.BoundedSemaphore(16)
    print(f"KotAWG helper daemon listening on {HELPER_SOCKET_PATH} (pid={os.getpid()})", flush=True)

    try:
        while not shutdown_evt.is_set():
            try:
                events = sel.select()
            except InterruptedError:
                continue
            for key, _mask in events:
                if key.data == "wake":
                    try:
                        wake_r.recv(64)
                    except OSError:
                        pass
                    break
                if key.data == "accept":
                    try:
                        conn, _ = server.accept()
                    except OSError:
                        continue
                    if not conn_sem.acquire(blocking=False):
                        try:
                            conn.settimeout(1.0)
                            conn.sendall((json.dumps({"ok": False, "error": "Daemon busy."}) + "\n").encode("utf-8"))
                        except OSError:
                            pass
                        finally:
                            try:
                                conn.close()
                            except OSError:
                                pass
                        continue

                    def _handle_conn(client_conn: socket.socket) -> None:
                        try:
                            with client_conn:
                                client_conn.settimeout(5.0)
                                try:
                                    req = _recv_json_line(client_conn)
                                    if not req:
                                        return
                                    action = str(req.get("action") or "").upper()
                                    if action == "PING":
                                        resp: dict[str, Any] = {"ok": True, "running": manager.is_running}
                                    elif not _verify_peer_client(client_conn):
                                        resp = {"ok": False, "error": "Unauthorized IPC peer."}
                                    elif action == "START":
                                        resp = manager.start(dict(req.get("session") or {}))
                                    elif action == "RELOAD_ROUTES":
                                        resp = manager.reload_routes(dict(req.get("route_params") or {}))
                                    elif action == "STOP":
                                        manager.request_cancel_start()
                                        resp = manager.stop(data_dir=str(req.get("data_dir") or ""))
                                    elif action == "INSTALL_CORE":
                                        resp = _install_core_as_root(str(req.get("repo") or ""))
                                    else:
                                        resp = {"ok": False, "error": f"Unknown action: {action}"}
                                    client_conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                                except Exception as exc:
                                    try:
                                        client_conn.sendall((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode("utf-8"))
                                    except OSError:
                                        pass
                        finally:
                            conn_sem.release()

                    threading.Thread(target=_handle_conn, args=(conn,), daemon=True).start()
    finally:
        sel.close()
        manager.stop()
        for s in (server, wake_r, wake_w):
            try:
                s.close()
            except OSError:
                pass
        try:
            sock_path.unlink(missing_ok=True)
        except OSError:
            pass
    return 0


def run_supervisor(session_dir_str: str) -> int:
    """Fallback one-shot privileged supervisor (`--kotawg-supervisor <session_dir>`) when LaunchDaemon is absent."""
    session_dir = Path(session_dir_str).resolve()
    session_file = session_dir / "session.json"
    status_file = session_dir / "status.json"
    cmd_file = session_dir / "cmd.json"

    if not session_file.is_file():
        return 2

    session = json.loads(session_file.read_text(encoding="utf-8"))
    try:
        session_file.unlink(missing_ok=True)
    except OSError:
        pass
    session["log_file"] = str(session_dir / "mihomo.log")
    parent_pid = int(session.get("parent_pid") or 0)
    manager = _ManagedMihomoSession()
    stop_requested = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_requested.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    def _set_status(state: str, message: str = "", **extra: Any) -> None:
        payload: dict[str, Any] = {
            "state": state,
            "message": message,
            "supervisor_pid": os.getpid(),
            "ts": time.time(),
        }
        payload.update(extra)
        try:
            _write_json_atomic(status_file, payload)
        except OSError:
            pass

    _set_status("starting", "Подготовка маршрутов macOS и запуск Mihomo...")
    res = manager.start(session)
    if not res.get("ok"):
        _set_status("error", str(res.get("error") or "Ошибка запуска Mihomo."))
        return 1

    last_ack_seq = 0
    _set_status(
        "running",
        "Шлюз запущен.",
        route_ok=bool(res.get("route_ok", True)),
        route_msg=str(res.get("route_msg") or ""),
        ack_seq=last_ack_seq,
    )

    last_cmd_mtime_ns = -1
    while not stop_requested.is_set():
        if parent_pid > 1 and not _is_pid_alive(parent_pid):
            break
        if not manager.is_running:
            _set_status("error", "Процесс Mihomo неожиданно завершился.")
            break
        try:
            st_cmd = cmd_file.stat()
            if st_cmd.st_mtime_ns != last_cmd_mtime_ns:
                last_cmd_mtime_ns = st_cmd.st_mtime_ns
                cmd = json.loads(cmd_file.read_text(encoding="utf-8"))
                seq = int(cmd.get("seq") or 0)
                action = str(cmd.get("action") or "").upper()
                if seq > last_ack_seq:
                    if action == "STOP":
                        last_ack_seq = seq
                        break
                    elif action == "RELOAD_ROUTES":
                        r_res = manager.reload_routes(dict(cmd.get("route_params") or {}))
                        last_ack_seq = seq
                        _set_status(
                            "running",
                            "Маршруты обновлены.",
                            route_ok=bool(r_res.get("route_ok", True)),
                            route_msg=str(r_res.get("route_msg") or ""),
                            ack_seq=last_ack_seq,
                        )
        except FileNotFoundError:
            pass
        except Exception:
            pass
        stop_requested.wait(0.5)

    manager.stop()
    _set_status("stopped", "Шлюз остановлен. Маршруты и DNS macOS восстановлены.")
    return 0
