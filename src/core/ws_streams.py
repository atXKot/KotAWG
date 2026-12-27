"""Background WebSocket, event-driven latency & zero-overhead adapter workers for PySide6 UI."""

from __future__ import annotations

import ctypes
import json
import logging
import random
import select
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote

import psutil
import requests
import websocket
from PySide6.QtCore import QThread, Signal

from config_builder.generator import (
    DIRECT_PHYSICAL_PROXY_NAME,
    TUN_DEVICE_NAME,
    TUNNEL_1_PROXY_NAME,
    TUNNEL_2_PROXY_NAME,
)
from config_builder.models import StreamType
from core.api_client import MihomoApiClient
from network.interface_detector import NetworkAdapterInfo, detect_active_external_vpn

logger = logging.getLogger("netgate.ws_streams")


@dataclass
class StreamTrafficSnapshot:
    """Instantaneous throughput (bytes/sec) and active connection count per stream."""

    rx_bps: dict[StreamType, float] = field(
        default_factory=lambda: {
            StreamType.DIRECT: 0.0,
            StreamType.TUNNEL_1: 0.0,
            StreamType.TUNNEL_2: 0.0,
        }
    )
    tx_bps: dict[StreamType, float] = field(
        default_factory=lambda: {
            StreamType.DIRECT: 0.0,
            StreamType.TUNNEL_1: 0.0,
            StreamType.TUNNEL_2: 0.0,
        }
    )
    connections: dict[StreamType, int] = field(
        default_factory=lambda: {
            StreamType.DIRECT: 0,
            StreamType.TUNNEL_1: 0,
            StreamType.TUNNEL_2: 0,
        }
    )
    rx_delta_bytes: dict[StreamType, int] = field(
        default_factory=lambda: {
            StreamType.DIRECT: 0,
            StreamType.TUNNEL_1: 0,
            StreamType.TUNNEL_2: 0,
        }
    )
    tx_delta_bytes: dict[StreamType, int] = field(
        default_factory=lambda: {
            StreamType.DIRECT: 0,
            StreamType.TUNNEL_1: 0,
            StreamType.TUNNEL_2: 0,
        }
    )
    total_download_bytes: int = 0
    total_upload_bytes: int = 0


_TUNNEL_2_NAMES = frozenset((StreamType.TUNNEL_2.value, TUNNEL_2_PROXY_NAME))
_TUNNEL_1_NAMES = frozenset((StreamType.TUNNEL_1.value, TUNNEL_1_PROXY_NAME))


def _classify_chains(chains: list[str]) -> StreamType:
    """Map Mihomo connection chains to one of our 3 independent streams (zero per-item .upper() on hot path)."""
    for raw in chains:
        c = raw if isinstance(raw, str) else str(raw)
        if c == DIRECT_PHYSICAL_PROXY_NAME:
            return StreamType.DIRECT
        if c in _TUNNEL_2_NAMES:
            return StreamType.TUNNEL_2
        if c in _TUNNEL_1_NAMES:
            return StreamType.TUNNEL_1
        cu = c.upper()
        if cu == DIRECT_PHYSICAL_PROXY_NAME:
            return StreamType.DIRECT
        if cu in _TUNNEL_2_NAMES:
            return StreamType.TUNNEL_2
        if cu in _TUNNEL_1_NAMES:
            return StreamType.TUNNEL_1
    return StreamType.DIRECT


class ConnectionsTelemetryWorker(QThread):
    """Subscribes to Mihomo WS /connections when visible; drops to 20s low-power HTTP polling when hidden in tray."""

    snapshot_ready = Signal(object)  # StreamTrafficSnapshot
    controller_lost = Signal()  # Emitted when Mihomo API WS fails consecutively (e.g. daemon core crash)

    BACKGROUND_POLL_SEC: float = 20.0

    def __init__(self, port: int, secret: str, background: bool = False, parent=None) -> None:
        super().__init__(parent)
        self._port = port
        self._secret = secret
        self._running = True
        self._background = bool(background)
        self._stop_evt = threading.Event()
        self._mode_evt = threading.Event()
        self._ws_lock = threading.Lock()
        self._ws: Optional[websocket.WebSocket] = None

    def _abort_active_ws(self) -> None:
        with self._ws_lock:
            ws = self._ws
            self._ws = None
        if ws is not None:
            def _abort_ws() -> None:
                try:
                    ws.abort()
                except Exception:
                    try:
                        ws.close()
                    except Exception:
                        pass

            threading.Thread(target=_abort_ws, daemon=True).start()

    def set_background_mode(self, is_background: bool) -> None:
        """Toggle between live 1s WS (foreground) and 20s low-power HTTP poll (hidden/minimized)."""
        flag = bool(is_background)
        if flag == self._background:
            return
        self._background = flag
        self._mode_evt.set()
        if flag:
            # Close the 1s WebSocket immediately so macOS App Nap can engage right away
            self._abort_active_ws()

    def stop(self) -> None:
        """Non-blocking stop: abort even an in-flight connect() safely under lock."""
        self._running = False
        self._stop_evt.set()
        self._mode_evt.set()
        self._abort_active_ws()

    @staticmethod
    def _process_connections_payload(
        data: dict,
        prev_conn_bytes: dict[str, tuple[int, int]],
        dt: float,
        first_tick: bool,
        compute_speed: bool = True,
    ) -> tuple[StreamTrafficSnapshot, bool]:
        conns = data.get("connections") or []
        snap = StreamTrafficSnapshot(
            total_download_bytes=int(data.get("downloadTotal", 0)),
            total_upload_bytes=int(data.get("uploadTotal", 0)),
        )
        active_ids: set[str] = set()
        has_any_delta = False
        for conn in conns:
            cid = str(conn.get("id", ""))
            if not cid:
                continue
            active_ids.add(cid)
            dl = int(conn.get("download", 0))
            ul = int(conn.get("upload", 0))
            stream = _classify_chains(conn.get("chains") or [])
            snap.connections[stream] += 1

            if cid in prev_conn_bytes:
                prev_dl, prev_ul = prev_conn_bytes[cid]
            elif first_tick:
                prev_dl, prev_ul = dl, ul
            else:
                prev_dl, prev_ul = 0, 0

            delta_dl = max(0, dl - prev_dl)
            delta_ul = max(0, ul - prev_ul)
            if delta_dl or delta_ul:
                has_any_delta = True
            snap.rx_delta_bytes[stream] += delta_dl
            snap.tx_delta_bytes[stream] += delta_ul
            if compute_speed:
                snap.rx_bps[stream] += delta_dl / dt
                snap.tx_bps[stream] += delta_ul / dt
            prev_conn_bytes[cid] = (dl, ul)

        if len(prev_conn_bytes) > len(active_ids):
            for stale_id in list(prev_conn_bytes.keys()):
                if stale_id not in active_ids:
                    prev_conn_bytes.pop(stale_id, None)

        is_idle_zero = (not active_ids) and (not has_any_delta)
        return snap, is_idle_zero

    def run(self) -> None:
        ws_url = f"ws://127.0.0.1:{self._port}/connections"
        http_url = f"http://127.0.0.1:{self._port}/connections"
        ws_headers = [f"Authorization: Bearer {self._secret}"] if self._secret else None
        http_headers = {"Authorization": f"Bearer {self._secret}"} if self._secret else {}
        no_proxy = {"http": None, "https": None}

        prev_conn_bytes: dict[str, tuple[int, int]] = {}
        last_ts = time.monotonic()
        consecutive_failures = 0
        lost_emitted = False
        first_tick = True
        last_was_idle_zero = False

        http_session = requests.Session()
        http_session.trust_env = False
        try:
            while self._running:
                self._mode_evt.clear()
                if self._background:
                    # Low-power background mode: single HTTP snapshot every 20s (20x fewer wakeups, App Nap friendly)
                    try:
                        resp = http_session.get(http_url, headers=http_headers, proxies=no_proxy, timeout=3.0)
                        if resp.status_code == 200:
                            consecutive_failures = 0
                            lost_emitted = False
                            now = time.monotonic()
                            dt = max(0.2, now - last_ts)
                            last_ts = now
                            snap, is_idle_zero = self._process_connections_payload(
                                resp.json(), prev_conn_bytes, dt, first_tick, compute_speed=False
                            )
                            first_tick = False
                            if not (is_idle_zero and last_was_idle_zero) and self._running:
                                self.snapshot_ready.emit(snap)
                            last_was_idle_zero = is_idle_zero
                    except Exception as exc:
                        if self._running:
                            consecutive_failures += 1
                            logger.debug("Background connections poll failed (%d): %s", consecutive_failures, exc)
                            if consecutive_failures == 3 and not lost_emitted:
                                lost_emitted = True
                                self.controller_lost.emit()
                    self._mode_evt.wait(self.BACKGROUND_POLL_SEC)
                    continue

                try:
                    ws = websocket.WebSocket()
                    with self._ws_lock:
                        if not self._running or self._background:
                            try:
                                ws.close()
                            except Exception:
                                pass
                            continue
                        self._ws = ws
                    ws.settimeout(3.0)
                    ws.connect(ws_url, header=ws_headers, http_proxy_host=None, http_proxy_port=None)
                    ws.settimeout(5.0)
                    consecutive_failures = 0
                    lost_emitted = False
                    last_ts = time.monotonic()

                    while self._running and not self._background:
                        try:
                            raw = ws.recv()
                        except websocket.WebSocketTimeoutException:
                            continue
                        if not raw:
                            break

                        now = time.monotonic()
                        dt = max(0.2, now - last_ts)
                        last_ts = now

                        snap, is_idle_zero = self._process_connections_payload(
                            json.loads(raw), prev_conn_bytes, dt, first_tick
                        )
                        first_tick = False
                        if is_idle_zero and last_was_idle_zero:
                            continue
                        last_was_idle_zero = is_idle_zero

                        if self._running:
                            self.snapshot_ready.emit(snap)
                except Exception as exc:
                    if self._running and not self._background:
                        consecutive_failures += 1
                        logger.debug("Connections WS reconnecting (attempt %d): %s", consecutive_failures, exc)
                        if consecutive_failures == 3 and not lost_emitted:
                            lost_emitted = True
                            self.controller_lost.emit()
                        delay = min(15.0, (1.2 * (2 ** min(consecutive_failures - 1, 4))) + random.uniform(0.0, 0.5))
                        self._mode_evt.wait(delay)
                finally:
                    with self._ws_lock:
                        old_ws = self._ws
                        self._ws = None
                    if old_ws is not None:
                        try:
                            old_ws.close()
                        except Exception:
                            pass
        finally:
            try:
                http_session.close()
            except Exception:
                pass


class CoreLogWorker(QThread):
    """Streams live Mihomo logs over WS /logs into the Diagnostics page."""

    log_received = Signal(str, str)  # (level, message)

    def __init__(self, port: int, secret: str, parent=None) -> None:
        super().__init__(parent)
        self._port = port
        self._secret = secret
        self._running = True
        self._stop_evt = threading.Event()
        self._ws_lock = threading.Lock()
        self._ws: Optional[websocket.WebSocket] = None

    def stop(self) -> None:
        """Non-blocking stop: abort even an in-flight connect() safely under lock."""
        self._running = False
        self._stop_evt.set()
        with self._ws_lock:
            ws = self._ws
            self._ws = None
        if ws is not None:
            def _abort_ws() -> None:
                try:
                    ws.abort()
                except Exception:
                    try:
                        ws.close()
                    except Exception:
                        pass

            threading.Thread(target=_abort_ws, daemon=True).start()

    def run(self) -> None:
        url = f"ws://127.0.0.1:{self._port}/logs?level=info"
        ws_headers = [f"Authorization: Bearer {self._secret}"] if self._secret else None
        consecutive_failures = 0

        while self._running:
            try:
                ws = websocket.WebSocket()
                with self._ws_lock:
                    if not self._running:
                        return
                    self._ws = ws
                ws.settimeout(3.0)
                ws.connect(url, header=ws_headers, http_proxy_host=None, http_proxy_port=None)
                ws.settimeout(5.0)
                consecutive_failures = 0

                while self._running:
                    try:
                        raw = ws.recv()
                    except websocket.WebSocketTimeoutException:
                        continue
                    if not raw:
                        break
                    data = json.loads(raw)
                    level = str(data.get("type", "info")).upper()
                    payload = str(data.get("payload", ""))
                    if payload and self._running:
                        self.log_received.emit(level, payload)
            except Exception as exc:
                if self._running:
                    consecutive_failures += 1
                    logger.debug("Logs WS reconnecting (attempt %d): %s", consecutive_failures, exc)
                    delay = min(15.0, (1.5 * (2 ** min(consecutive_failures - 1, 4))) + random.uniform(0.0, 0.5))
                    self._stop_evt.wait(delay)
            finally:
                with self._ws_lock:
                    old_ws = self._ws
                    self._ws = None
                if old_ws is not None:
                    try:
                        old_ws.close()
                    except Exception:
                        pass


class LatencyProbeWorker(QThread):
    """Event-driven on-demand latency probe (0% CPU while idle, thread-safe queue)."""

    latencies_ready = Signal(dict)  # dict[StreamType, Optional[int]]

    def __init__(
        self,
        api_client: MihomoApiClient,
        has_t1: bool,
        has_t2: bool,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._api = api_client
        self._has_t1 = has_t1
        self._has_t2 = has_t2
        self._running = True
        self._lock = threading.Lock()
        self._wake_event = threading.Event()
        self._pending_streams: list[StreamType] = []

    def update_tunnel_presence(self, has_t1: bool, has_t2: bool) -> None:
        with self._lock:
            self._has_t1 = has_t1
            self._has_t2 = has_t2

    def trigger_stream(self, stream: StreamType) -> None:
        with self._lock:
            if stream not in self._pending_streams:
                self._pending_streams.append(stream)
        self._wake_event.set()

    def trigger_now(self) -> None:
        with self._lock:
            for s in (StreamType.DIRECT, StreamType.TUNNEL_1):
                if s not in self._pending_streams:
                    self._pending_streams.append(s)
        self._wake_event.set()

    def stop(self) -> None:
        self._running = False
        self._wake_event.set()

    def run(self) -> None:
        while self._running:
            self._wake_event.wait()
            self._wake_event.clear()
            if not self._running:
                return

            while self._running:
                with self._lock:
                    if not self._pending_streams:
                        break
                    batch = list(self._pending_streams)
                    self._pending_streams.clear()
                    has_t1 = self._has_t1
                    has_t2 = self._has_t2

                results: dict[StreamType, Optional[int]] = {}
                for stream in batch:
                    if not self._running:
                        return
                    try:
                        results[stream] = self._api.test_stream_latency(
                            stream,
                            has_tunnel_1=has_t1,
                            has_tunnel_2=has_t2,
                        )
                    except Exception as exc:
                        logger.debug("Latency probe error for %s: %s", stream, exc)
                        results[stream] = None
                if self._running and results:
                    self.latencies_ready.emit(results)


class _OsNetworkChangeListener:
    """Event-driven OS network interface/route change monitor (0% idle CPU on Windows & macOS).

    - Windows: subscribes to `iphlpapi.NotifyIpInterfaceChange` (kernel callback -> threading.Event).
    - macOS: reads BSD `AF_ROUTE` routing socket via `select()` (wakes only on interface/route changes).
    Falls back gracefully to timed wait if unavailable.
    """

    def __init__(self, wake_event: threading.Event) -> None:
        self._wake_event = wake_event
        self._win_handle: Optional[ctypes.c_void_p] = None
        self._win_cb_ref = None
        self._iphlpapi = None
        self._mac_rt_sock: Optional[socket.socket] = None
        self._mac_wake_r: Optional[socket.socket] = None
        self._mac_wake_w: Optional[socket.socket] = None
        self._mac_thread: Optional[threading.Thread] = None
        self._closed = False
        self.event_driven = False

    def start(self) -> bool:
        if sys.platform == "win32":
            return self._start_windows()
        if sys.platform == "darwin":
            return self._start_macos()
        if sys.platform.startswith("linux"):
            return self._start_linux()
        return False

    def _start_windows(self) -> bool:
        try:
            iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
            cb_type = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)

            def _on_change(_ctx, _row, _notif_type) -> None:
                self._wake_event.set()

            cb_ref = cb_type(_on_change)
            handle = ctypes.c_void_p()
            iphlpapi.NotifyIpInterfaceChange.argtypes = [
                ctypes.c_uint16,
                cb_type,
                ctypes.c_void_p,
                ctypes.c_ubyte,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            iphlpapi.NotifyIpInterfaceChange.restype = ctypes.c_uint32
            iphlpapi.CancelMibChangeNotify2.argtypes = [ctypes.c_void_p]
            iphlpapi.CancelMibChangeNotify2.restype = ctypes.c_uint32

            # AF_INET = 2, InitialNotification = False (0)
            rc = iphlpapi.NotifyIpInterfaceChange(2, cb_ref, None, 0, ctypes.byref(handle))
            if rc == 0 and handle.value:
                self._iphlpapi = iphlpapi
                self._win_cb_ref = cb_ref
                self._win_handle = handle
                self.event_driven = True
                return True
        except Exception as exc:
            logger.debug("Win32 NotifyIpInterfaceChange unavailable, using fallback: %s", exc)
        return False

    def _start_macos(self) -> bool:
        af_route = getattr(socket, "AF_ROUTE", None)
        if af_route is None:
            return False
        try:
            rt_sock = socket.socket(af_route, socket.SOCK_RAW)
            rt_sock.setblocking(False)
            wake_r, wake_w = socket.socketpair()
            wake_r.setblocking(False)
            wake_w.setblocking(False)
            self._mac_rt_sock = rt_sock
            self._mac_wake_r = wake_r
            self._mac_wake_w = wake_w

            def _route_loop() -> None:
                while not self._closed:
                    try:
                        readable, _, _ = select.select([rt_sock, wake_r], [], [])
                    except (OSError, ValueError):
                        break
                    if wake_r in readable:
                        try:
                            wake_r.recv(64)
                        except OSError:
                            pass
                        break
                    if rt_sock in readable:
                        try:
                            while True:
                                rt_sock.recv(4096)
                        except BlockingIOError:
                            pass
                        except OSError:
                            break
                        self._wake_event.set()

            self._mac_thread = threading.Thread(target=_route_loop, name="MacRouteEvents", daemon=True)
            self._mac_thread.start()
            self.event_driven = True
            return True
        except Exception as exc:
            logger.debug("macOS AF_ROUTE listener unavailable, using fallback: %s", exc)
            self.close()
            return False

    def _start_linux(self) -> bool:
        af_netlink = getattr(socket, "AF_NETLINK", None)
        netlink_route = getattr(socket, "NETLINK_ROUTE", None)
        if af_netlink is None or netlink_route is None:
            return False
        try:
            # RTMGRP_LINK (0x1) | RTMGRP_IPV4_IFADDR (0x10) | RTMGRP_IPV4_ROUTE (0x40)
            rt_sock = socket.socket(af_netlink, socket.SOCK_RAW, netlink_route)
            rt_sock.bind((0, 0x1 | 0x10 | 0x40))
            rt_sock.setblocking(False)
            wake_r, wake_w = socket.socketpair()
            wake_r.setblocking(False)
            wake_w.setblocking(False)
            self._mac_rt_sock = rt_sock
            self._mac_wake_r = wake_r
            self._mac_wake_w = wake_w

            def _netlink_loop() -> None:
                while not self._closed:
                    try:
                        readable, _, _ = select.select([rt_sock, wake_r], [], [])
                    except (OSError, ValueError):
                        break
                    if wake_r in readable:
                        try:
                            wake_r.recv(64)
                        except OSError:
                            pass
                        break
                    if rt_sock in readable:
                        try:
                            while True:
                                rt_sock.recv(8192)
                        except BlockingIOError:
                            pass
                        except OSError:
                            break
                        self._wake_event.set()

            self._mac_thread = threading.Thread(target=_netlink_loop, name="LinuxNetlinkEvents", daemon=True)
            self._mac_thread.start()
            self.event_driven = True
            return True
        except Exception as exc:
            logger.debug("Linux AF_NETLINK listener unavailable, using fallback: %s", exc)
            self.close()
            return False

    def close(self) -> None:
        self._closed = True
        if self._win_handle is not None and self._iphlpapi is not None:
            try:
                self._iphlpapi.CancelMibChangeNotify2(self._win_handle)
            except Exception:
                pass
            self._win_handle = None
            self._win_cb_ref = None
        if self._mac_wake_w is not None:
            try:
                self._mac_wake_w.send(b"\x01")
            except OSError:
                pass
        if self._mac_thread is not None and self._mac_thread.is_alive():
            self._mac_thread.join(timeout=1.5)
        for s in (self._mac_rt_sock, self._mac_wake_r, self._mac_wake_w):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        self._mac_rt_sock = None
        self._mac_wake_r = None
        self._mac_wake_w = None


class ExternalVpnWatcher(QThread):
    """Event-driven network interface watcher (0% idle CPU, zero periodic PowerShell/subprocess spawns)."""

    external_vpn_changed = Signal(object)  # Optional[NetworkAdapterInfo]
    network_recovered = Signal(str)  # "sleep_wake" | "physical_change"

    def __init__(self, preferred_name: str = "AUTO", interval_ms: int = 3500, parent=None) -> None:
        super().__init__(parent)
        self._preferred_name = preferred_name
        self._interval_sec = max(1.0, interval_ms / 1000.0)
        self._running = True
        self._stop_evt = threading.Event()
        self._wake_evt = threading.Event()
        self._force_rescan = threading.Event()
        self._last_key: Optional[tuple[str, str, str, int, str, str, tuple[str, ...]]] = None
        self._last_phys_key: Optional[tuple[str, str, str]] = None

    def set_preferred_name(self, preferred_name: str) -> None:
        self._preferred_name = preferred_name
        self._force_rescan.set()
        self._wake_evt.set()

    def stop(self) -> None:
        self._running = False
        self._stop_evt.set()
        self._wake_evt.set()

    @staticmethod
    def _fast_nic_signature() -> tuple[tuple[str, bool, tuple[str, ...]], ...]:
        """0.15ms syscall-only NIC state fingerprint (spawns ZERO child processes)."""
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        sig: list[tuple[str, bool, tuple[str, ...]]] = []
        for name, st in stats.items():
            if name.lower() == TUN_DEVICE_NAME.lower():
                continue
            ips = tuple(
                sorted(
                    snic.address
                    for snic in addrs.get(name, ())
                    if getattr(snic.family, "name", "") == "AF_INET"
                )
            )
            sig.append((name, bool(st.isup), ips))
        sig.sort(key=lambda item: item[0])
        return tuple(sig)

    def run(self) -> None:
        from network.interface_detector import (
            detect_active_physical_adapter,
            detect_vpn_process_endpoints,
            list_network_adapters,
        )

        listener = _OsNetworkChangeListener(self._wake_evt)
        event_driven = listener.start()

        first_run = True
        pending_handshake = False
        os_event_fired = False
        last_fast_sig: Optional[tuple[tuple[str, bool, tuple[str, ...]], ...]] = None
        prev_wall = time.time()
        prev_mono = time.monotonic()

        try:
            while self._running:
                try:
                    now_wall = time.time()
                    now_mono = time.monotonic()
                    woke_from_sleep = (not first_run) and ((now_wall - prev_wall) - (now_mono - prev_mono) >= 5.0)
                    prev_wall = now_wall
                    prev_mono = now_mono

                    cur_fast_sig = self._fast_nic_signature()
                    forced = self._force_rescan.is_set()
                    if forced:
                        self._force_rescan.clear()

                    need_refresh = (
                        first_run
                        or forced
                        or woke_from_sleep
                        or os_event_fired
                        or pending_handshake
                        or (cur_fast_sig != last_fast_sig)
                    )
                    os_event_fired = False

                    if need_refresh:
                        was_first_run = first_run
                        last_fast_sig = cur_fast_sig
                        list_network_adapters(TUN_DEVICE_NAME, force_refresh=True)
                        phys = detect_active_physical_adapter("AUTO")
                        cur_phys_key = (phys.name, phys.ipv4, phys.gateway) if phys else None
                        phys_changed = (not was_first_run) and (cur_phys_key != self._last_phys_key) and (cur_phys_key is not None)
                        self._last_phys_key = cur_phys_key

                        adapter: Optional[NetworkAdapterInfo] = detect_active_external_vpn(
                            preferred_name=self._preferred_name,
                            own_tun_name=TUN_DEVICE_NAME,
                        )
                        if adapter is not None and (
                            not adapter.ipv4 or (not adapter.dns_servers and not adapter.has_default_route)
                        ):
                            handshake_retries = getattr(self, "_handshake_retries", 0) + 1
                            self._handshake_retries = handshake_retries
                            pending_handshake = handshake_retries <= 8
                            adapter = None
                        else:
                            self._handshake_retries = 0
                            pending_handshake = False

                        primary_dns = adapter.dns_servers[0] if (adapter and adapter.dns_servers) else ""
                        ep_sig: tuple[str, ...] = ()
                        if adapter is not None:
                            try:
                                ep_sig = tuple(sorted(detect_vpn_process_endpoints()))
                            except Exception:
                                ep_sig = ()
                        cur_key = (
                            (
                                adapter.name,
                                adapter.ipv4,
                                adapter.gateway,
                                adapter.interface_index,
                                primary_dns,
                                adapter.description,
                                ep_sig,
                            )
                            if adapter
                            else None
                        )
                        vpn_emitted = False
                        if first_run or forced or cur_key != self._last_key:
                            first_run = False
                            self._last_key = cur_key
                            vpn_emitted = True
                            if self._running:
                                self.external_vpn_changed.emit(adapter)
                        if self._running and not was_first_run:
                            if woke_from_sleep:
                                self.network_recovered.emit("sleep_wake")
                            elif phys_changed and not vpn_emitted:
                                self.network_recovered.emit("physical_change")
                except Exception as exc:
                    logger.debug("ExternalVpnWatcher poll error: %s", exc)

                if not self._running:
                    return

                # Sleep until OS network event fires (or bounded backoff retry during VPN handshake)
                if pending_handshake:
                    wait_sec: Optional[float] = 1.5 * min(4, getattr(self, "_handshake_retries", 1))
                elif event_driven:
                    wait_sec = None  # Pure event-driven: 0 wakeups/sec while idle!
                else:
                    wait_sec = self._interval_sec

                woke_by_signal = self._wake_evt.wait(wait_sec)
                self._wake_evt.clear()
                if not self._running:
                    return
                if event_driven and woke_by_signal:
                    os_event_fired = True
                # Debounce rapid kernel interface event bursts (e.g. Wintun IP + route + DNS assignment)
                if event_driven and not self._force_rescan.is_set():
                    if self._stop_evt.wait(0.35):
                        return
                    self._wake_evt.clear()
        finally:
            listener.close()
