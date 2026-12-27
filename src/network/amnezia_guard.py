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


# Generic VPN helper process names that could be spawned from an AmneziaVPN install folder;
# only for these do we incur the expensive proc.exe() syscall (avoids ~250 OpenProcess calls).
_AMNEZIA_HELPER_BIN_NAMES = frozenset({
    "xray",
    "xray.exe",
    "xray-core",
    "xray-core.exe",
    "v2ray",
    "v2ray.exe",
    "tun2socks",
    "tun2socks.exe",
    "tun2socks-windows-amd64.exe",
    "openvpn",
    "openvpn.exe",
    "sing-box",
    "sing-box.exe",
    "wireguard",
    "wireguard.exe",
    "wireguard-go",
    "wireguard-go.exe",
    "awg",
    "awg.exe",
    "ck-client",
    "ck-client.exe",
    "ss-local",
    "ss-local.exe",
    "sslocal",
    "sslocal.exe",
})


def invalidate_amnezia_process_cache() -> None:
    global _CACHE_TS
    with _CACHE_LOCK:
        _CACHE_TS = 0.0


def is_amnezia_process_running(force_refresh: bool = False) -> bool:
    """Return True if the official AmneziaVPN client or service process is currently running.

    Two-phase scan: inspects only process names first (single OS snapshot), and queries `proc.exe()`
    lazily ONLY for known generic tunnel helper binaries (10-20x lower CPU overhead).
    """
    global _CACHE_TS, _CACHE_VAL
    now = time.monotonic()
    with _CACHE_LOCK:
        if not force_refresh and (now - _CACHE_TS < _CACHE_TTL):
            return _CACHE_VAL

    found = False
    try:
        for proc in psutil.process_iter(attrs=("name",)):
            try:
                name_low = str(proc.info.get("name") or "").strip().lower()
                if not name_low:
                    continue
                if name_low in _AMNEZIA_PROCESS_NAMES or name_low.startswith("amneziavpn"):
                    found = True
                    break
                if name_low in _AMNEZIA_HELPER_BIN_NAMES:
                    exe_val = proc.info.get("exe") if isinstance(getattr(proc, "info", None), dict) else None
                    if not exe_val and callable(getattr(proc, "exe", None)):
                        exe_val = proc.exe()
                    exe_low = str(exe_val or "").strip().lower()
                    if exe_low and "amneziavpn" in exe_low:
                        found = True
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
    except Exception:
        found = False

    with _CACHE_LOCK:
        _CACHE_VAL = found
        _CACHE_TS = time.monotonic()
    return found
