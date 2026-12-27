"""Cross-platform automatic TUN MTU calculation based on physical & external VPN interfaces."""

from __future__ import annotations

import logging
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


def get_interface_mtu(iface_name: str) -> Optional[int]:
    """Return the active OS MTU for `iface_name` via syscall-only psutil.net_if_stats()."""
    target = str(iface_name or "").strip()
    if not target:
        return None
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
