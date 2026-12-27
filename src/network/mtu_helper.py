"""Cross-platform automatic TUN MTU calculation based on physical & external VPN interfaces."""

from __future__ import annotations

import ctypes
import logging
import socket
import sys
from typing import Optional

import psutil

from config_builder.models import RoutingMode

logger = logging.getLogger("netgate.mtu_helper")

MIN_TUN_MTU = 576
MAX_TUN_MTU = 9000
SAFE_MIN_AUTO_MTU = 1280
DEFAULT_DIRECT_MTU = 1500
DEFAULT_AWG_FALLBACK_MTU = 1400
DEFAULT_VPN_FALLBACK_MTU = 1420

_WG_LIKE_TOKENS = ("amnezia", "awg", "amn", "wg", "wireguard")


class _MIB_IPINTERFACE_ROW(ctypes.Structure):
    """Minimal x64/x86 Windows MIB_IPINTERFACE_ROW layout (NlMtu at byte offset 152)."""

    _fields_ = [
        ("Family", ctypes.c_uint16),
        ("_pad0", ctypes.c_uint8 * 6),
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", ctypes.c_uint32),
        ("_raw", ctypes.c_uint8 * 168),
    ]


def _get_windows_nl_mtu(iface_name: str) -> Optional[int]:
    """Read real IPv4 NlMtu on Windows via iphlpapi.GetIpInterfaceEntry (matches Get-NetIPInterface)."""
    if sys.platform != "win32":
        return None
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        luid = ctypes.c_uint64(0)
        rc = iphlpapi.ConvertInterfaceAliasToLuid(ctypes.c_wchar_p(iface_name), ctypes.byref(luid))
        if rc != 0:
            return None
        row = _MIB_IPINTERFACE_ROW()
        row.Family = socket.AF_INET
        row.InterfaceLuid = luid.value
        rc2 = iphlpapi.GetIpInterfaceEntry(ctypes.byref(row))
        if rc2 != 0:
            return None
        nl_mtu = int.from_bytes(bytes(row._raw[132:136]), "little")
        if MIN_TUN_MTU <= nl_mtu <= MAX_TUN_MTU:
            return nl_mtu
    except Exception as exc:
        logger.debug("GetIpInterfaceEntry failed for %s: %s", iface_name, exc)
    return None


def get_interface_mtu(iface_name: str) -> Optional[int]:
    """Return the active OS MTU for `iface_name` (Win32 NlMtu on Windows, psutil syscall elsewhere)."""
    target = str(iface_name or "").strip()
    if not target:
        return None
    if sys.platform == "win32":
        win_mtu = _get_windows_nl_mtu(target)
        if win_mtu is not None:
            return win_mtu
    try:
        stats = psutil.net_if_stats()
    except Exception as exc:
        logger.debug("psutil.net_if_stats failed while reading MTU for %s: %s", target, exc)
        return None

    st = stats.get(target)
    if st is None:
        target_low = target.lower()
        for name, cand in stats.items():
            if name.lower() == target_low:
                st = cand
                break
    if st is None:
        return None
    mtu = int(getattr(st, "mtu", 0) or 0)
    if MIN_TUN_MTU <= mtu <= MAX_TUN_MTU:
        return mtu
    return None


def compute_auto_mtu(
    routing_mode: RoutingMode,
    physical_iface: str = "",
    external_vpn_iface: str = "",
    external_vpn_desc: str = "",
) -> int:
    """Compute an optimal fragmentation-free TUN MTU from active physical & VPN adapters.

    - Mode 3 (ALL_DIRECT) or no active external VPN: matches the physical adapter MTU
      (clamped to 1280..1500, e.g. 1500 for Ethernet/Wi-Fi or 1492 for PPPoE).
    - Mode 1 / Mode 2 with active external VPN:
      - If the VPN tunnel adapter reports an explicit tunnel MTU < 1500 (e.g. AmneziaWG
        1280 / 1376 / 1420), matches `min(phys_mtu, vpn_mtu)` (clamped >= 1280) so outer
        UDP packets never fragment inside the physical link.
      - If the VPN adapter reports >= 1500 or is unavailable (e.g. VLESS/tun2socks or
        uninitialized Wintun), selects a safe overhead-adjusted MTU (`min(phys_mtu, 1400)`
        for AmneziaWG/WireGuard names, or `min(phys_mtu, 1420)` for TCP/VLESS tunnels).
    """
    raw_phys = get_interface_mtu(physical_iface)
    phys_mtu = max(SAFE_MIN_AUTO_MTU, min(DEFAULT_DIRECT_MTU, raw_phys)) if raw_phys else DEFAULT_DIRECT_MTU

    clean_vpn = str(external_vpn_iface or "").strip()
    if routing_mode == RoutingMode.ALL_DIRECT or not clean_vpn:
        return phys_mtu

    raw_vpn = get_interface_mtu(clean_vpn)
    if raw_vpn is not None and raw_vpn < DEFAULT_DIRECT_MTU:
        return max(SAFE_MIN_AUTO_MTU, min(phys_mtu, raw_vpn))

    vpn_text = f"{clean_vpn} {external_vpn_desc or ''}".lower()
    if any(tok in vpn_text for tok in _WG_LIKE_TOKENS):
        return max(SAFE_MIN_AUTO_MTU, min(phys_mtu, DEFAULT_AWG_FALLBACK_MTU))
    return max(SAFE_MIN_AUTO_MTU, min(phys_mtu, DEFAULT_VPN_FALLBACK_MTU))
