"""Cross-platform AmneziaVPN process guard (allows any Amnezia protocol incl. VLESS/tun12/utun22)."""

from __future__ import annotations

import threading
import time

import psutil

_CACHE_LOCK = threading.Lock()
_CACHE_TS: float = 0.0
_CACHE_VAL: bool = False
_CACHE_TTL: float = 1.5

# Official AmneziaVPN desktop app, privileged service, and bundled protocol helper binaries.
_AMNEZIA_PROCESS_NAMES = frozenset({
    "amneziavpn",
    "amneziavpn.exe",
    "amneziavpn-service",
    "amneziavpn-service.exe",
    "amneziawg",
    "amneziawg.exe",
    "amneziawg-go",
    "amnezia-xray",
    "amnezia-xray.exe",
    "amneziaxray.exe",
    "amnezia-openvpn",
    "amnezia-openvpn.exe",
    "amnezia-tun2socks",
    "amnezia-tun2socks.exe",
})


def invalidate_amnezia_process_cache() -> None:
    global _CACHE_TS
    with _CACHE_LOCK:
        _CACHE_TS = 0.0


def is_amnezia_process_running(force_refresh: bool = False) -> bool:
    """Return True if the official AmneziaVPN client or service process is currently running.

    Using process detection instead of strict interface naming allows ANY AmneziaVPN protocol
    (AmneziaWG, VLESS/XRay with arbitrary tun12/utun22 names, OpenVPN, WireGuard) while preventing
    KotAWG from attaching to unrelated third-party VPN clients.
    """
    global _CACHE_TS, _CACHE_VAL
    now = time.monotonic()
    with _CACHE_LOCK:
        if not force_refresh and (now - _CACHE_TS < _CACHE_TTL):
            return _CACHE_VAL

    found = False
    try:
        for proc in psutil.process_iter(attrs=("name", "exe")):
            try:
                info = proc.info
                name_low = str(info.get("name") or "").strip().lower()
                if name_low in _AMNEZIA_PROCESS_NAMES or name_low.startswith("amneziavpn"):
                    found = True
                    break
                exe_low = str(info.get("exe") or "").strip().lower()
                if exe_low and "amneziavpn" in exe_low:
                    found = True
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except Exception:
        found = False

    with _CACHE_LOCK:
        _CACHE_VAL = found
        _CACHE_TS = time.monotonic()
    return found
