"""Active physical & external VPN (AmneziaVPN / AmneziaWG / WireGuard / XRay) detector for Linux."""

from __future__ import annotations

import ipaddress
import logging
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

import psutil

logger = logging.getLogger("netgate.interface_detector")

_ADAPTER_CACHE_LOCK = threading.Lock()
_ADAPTER_CACHE_TS: float = 0.0
_ADAPTER_CACHE_DATA: list["NetworkAdapterInfo"] = []
_ADAPTER_CACHE_TTL: float = 2.0

_EXCLUDED_NON_VPN_PREFIXES = (
    "lo",
    "docker",
    "br-",
    "veth",
    "virbr",
    "vmnet",
    "vboxnet",
    "tailscale",
    "zt",
    "cni",
    "flannel",
    "kube",
    "podman",
    "dummy",
    "ifb",
    "sit",
    "ip6tnl",
    "gre",
)

_VPN_IFACE_PREFIXES = (
    "amn",
    "awg",
    "amnezia",
    "wg",
    "tun",
    "utun",
    "xray",
    "v2ray",
    "ppp",
)

_PHYSICAL_IFACE_PREFIXES = (
    "en",
    "eth",
    "wl",
    "wlan",
    "usb",
    "em",
)


@dataclass
class NetworkAdapterInfo:
    name: str
    description: str = ""
    interface_index: int = -1
    ipv4: str = ""
    gateway: str = ""
    dns_servers: list[str] = field(default_factory=list)
    route_metric: int = 9999
    interface_metric: int = 9999
    has_default_route: bool = False
    is_physical: bool = True
    is_external_vpn: bool = False
    status: str = "Up"
    hardware_interface: bool = True
    metric: int = 999999
    network_service: str = ""

    @property
    def display_label(self) -> str:
        ip_part = f" ({self.ipv4})" if self.ipv4 else ""
        desc_part = f" — {self.description}" if self.description else ""
        return f"{self.name}{ip_part}{desc_part}"

    @property
    def label(self) -> str:
        return self.display_label


def _run_cmd(args: list[str], timeout: float = 3.5) -> str:
    if not sys.platform.startswith("linux"):
        return ""
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.stdout or ""
    except Exception as exc:
        logger.debug("Linux command %s failed: %s", args, exc)
        return ""


def _ip_bin() -> str:
    return shutil.which("ip") or "/usr/sbin/ip"


def _is_valid_ipv4(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr.strip()).version == 4
    except ValueError:
        return False


def _is_virtual_name(name: str, description: str = "") -> bool:
    """Return True if an interface name/description corresponds to a virtual/tunnel/container NIC."""
    low = (name or "").strip().lower()
    desc_low = (description or "").strip().lower()
    if low.startswith("kotawg"):
        return True
    if any(low.startswith(pfx) for pfx in _EXCLUDED_NON_VPN_PREFIXES):
        return True
    if any(low.startswith(pfx) for pfx in _VPN_IFACE_PREFIXES):
        return True
    if any(tok in desc_low for tok in ("radmin", "tailscale", "hyper-v", "wsl", "vmware", "virtualbox", "docker")):
        return True
    return False


def _is_external_vpn_name(name: str, description: str = "", own_tun_name: str = "kotawg0") -> bool:
    """Return True if an interface looks like an external VPN tunnel (AmneziaVPN/WireGuard/TUN), excluding own TUN & LAN VPNs."""
    low = (name or "").strip().lower()
    desc_low = (description or "").strip().lower()
    if not low or low == (own_tun_name or "").strip().lower() or low.startswith("kotawg"):
        return False
    if any(low.startswith(pfx) for pfx in _EXCLUDED_NON_VPN_PREFIXES):
        return False
    if any(tok in low or tok in desc_low for tok in ("radmin", "tailscale", "zerotier", "wsl", "hyper-v", "docker")):
        return False
    return any(low.startswith(pfx) for pfx in _VPN_IFACE_PREFIXES)


def _is_excluded_virtual(if_name: str, exclude_tun_name: str) -> bool:
    low = if_name.lower()
    if low == exclude_tun_name.lower() or low.startswith("kotawg"):
        return True
    return any(low.startswith(pfx) for pfx in _EXCLUDED_NON_VPN_PREFIXES)


def _is_vpn_iface(if_name: str, exclude_tun_name: str) -> bool:
    low = if_name.lower()
    if _is_excluded_virtual(if_name, exclude_tun_name):
        return False
    return any(low.startswith(pfx) for pfx in _VPN_IFACE_PREFIXES)


def _is_physical_iface(if_name: str, exclude_tun_name: str) -> bool:
    if _is_excluded_virtual(if_name, exclude_tun_name) or _is_vpn_iface(if_name, exclude_tun_name):
        return False
    low = if_name.lower()
    if any(low.startswith(pfx) for pfx in _PHYSICAL_IFACE_PREFIXES) or re.match(r"^p\d+p\d+", low):
        return True
    # Check /sys/class/net/<name>/device (present for real PCI/USB NICs on Linux)
    try:
        import os

        return os.path.exists(f"/sys/class/net/{if_name}/device")
    except OSError:
        return False


def _parse_ip_routes() -> tuple[dict[str, tuple[str, int]], set[str]]:
    """Parse `ip -4 route show table all` -> (iface -> (gateway, metric), set of ifaces having default or /1 route).

    Using `table all` ensures WireGuard / AmneziaWG policy-routed default routes (e.g. `table 51820`)
    are detected alongside `main` table routes!
    """
    out = _run_cmd([_ip_bin(), "-4", "route", "show", "table", "all"])
    if not out:
        out = _run_cmd([_ip_bin(), "-4", "route", "show"])
    gateways: dict[str, tuple[str, int]] = {}
    default_ifaces: set[str] = set()

    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] in ("local", "broadcast", "unreachable", "blackhole", "prohibit", "throw"):
            continue
        if "table" in parts:
            t_idx = parts.index("table")
            if t_idx + 1 < len(parts) and parts[t_idx + 1] == "local":
                continue
        dest = parts[0]
        is_def = dest in ("default", "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1")
        if not is_def:
            continue
        dev = ""
        gw = ""
        metric = 100
        for i, tok in enumerate(parts):
            if tok == "dev" and i + 1 < len(parts):
                dev = parts[i + 1]
            elif tok == "via" and i + 1 < len(parts):
                gw = parts[i + 1]
            elif tok == "metric" and i + 1 < len(parts):
                try:
                    metric = int(parts[i + 1])
                except ValueError:
                    pass
        if not dev:
            continue
        default_ifaces.add(dev)
        prev = gateways.get(dev)
        if prev is None or (gw and not prev[0]) or metric < prev[1]:
            gateways[dev] = (gw, metric)
    return gateways, default_ifaces


def _collect_dns_by_iface() -> dict[str, list[str]]:
    """Collect IPv4 DNS servers per interface via `resolvectl dns` (systemd-resolved) or `/etc/resolv.conf`."""
    dns_map: dict[str, list[str]] = {}
    resolvectl = shutil.which("resolvectl")
    if resolvectl:
        out = _run_cmd([resolvectl, "dns"], timeout=3.0)
        # Format: "Link 2 (enp0s3): 192.168.1.1 8.8.8.8"
        for line in out.splitlines():
            m = re.match(r"^\s*Link\s+\d+\s+\(([^)]+)\):\s*(.*)$", line)
            if not m:
                continue
            if_name = m.group(1).strip()
            ips = [tok.strip() for tok in m.group(2).split() if _is_valid_ipv4(tok.strip())]
            if ips:
                dns_map[if_name] = ips

    # Global fallback from /etc/resolv.conf
    if not dns_map:
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as fp:
                global_ips: list[str] = []
                for line in fp:
                    s = line.strip()
                    if s.startswith("nameserver"):
                        parts = s.split()
                        if len(parts) >= 2 and _is_valid_ipv4(parts[1]) and not parts[1].startswith("127."):
                            global_ips.append(parts[1])
                if global_ips:
                    dns_map["__global__"] = global_ips
        except OSError:
            pass
    return dns_map


def list_network_adapters(
    exclude_tun_name: str = "kotawg0",
    force_refresh: bool = False,
) -> list[NetworkAdapterInfo]:
    """Enumerate active Linux IPv4 physical and external VPN network adapters (TTL-cached)."""
    global _ADAPTER_CACHE_TS, _ADAPTER_CACHE_DATA

    now = time.monotonic()
    with _ADAPTER_CACHE_LOCK:
        if not force_refresh and _ADAPTER_CACHE_DATA and (now - _ADAPTER_CACHE_TS < _ADAPTER_CACHE_TTL):
            return list(_ADAPTER_CACHE_DATA)

    if not sys.platform.startswith("linux"):
        return []

    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    gateways, default_ifaces = _parse_ip_routes()
    dns_map = _collect_dns_by_iface()
    global_dns = dns_map.get("__global__", [])

    adapters: list[NetworkAdapterInfo] = []
    for name, st in stats.items():
        if not st.isup or _is_excluded_virtual(name, exclude_tun_name):
            continue

        ipv4 = ""
        for snic in addrs.get(name, ()):
            if snic.family == socket.AF_INET and snic.address and not snic.address.startswith(("127.", "169.254.")):
                ipv4 = snic.address
                break
        if not ipv4:
            continue

        is_vpn = _is_vpn_iface(name, exclude_tun_name)
        is_phys = _is_physical_iface(name, exclude_tun_name)
        if not is_vpn and not is_phys:
            continue

        try:
            if_idx = socket.if_nametoindex(name)
        except OSError:
            if_idx = 0

        gw, metric = gateways.get(name, ("", 9999))
        has_def = name in default_ifaces
        dns_list = list(dns_map.get(name) or ([] if is_vpn else global_dns))

        desc = "External VPN (AmneziaVPN / WG)" if is_vpn else ("Wi-Fi" if name.startswith("wl") else "Ethernet")
        adapters.append(
            NetworkAdapterInfo(
                name=name,
                description=desc,
                interface_index=if_idx,
                ipv4=ipv4,
                gateway=gw,
                dns_servers=dns_list,
                route_metric=metric,
                interface_metric=metric,
                has_default_route=has_def,
                is_physical=is_phys,
                is_external_vpn=is_vpn,
            )
        )

    adapters.sort(
        key=lambda a: (
            0 if a.is_physical else 1,
            0 if a.has_default_route else 1,
            a.route_metric,
            a.name,
        )
    )

    with _ADAPTER_CACHE_LOCK:
        _ADAPTER_CACHE_DATA = list(adapters)
        _ADAPTER_CACHE_TS = time.monotonic()

    return adapters


def detect_active_physical_adapter(
    preferred_name: str = "AUTO",
    exclude_tun_name: str = "kotawg0",
) -> Optional[NetworkAdapterInfo]:
    """Return the active physical Ethernet/Wi-Fi adapter on Linux."""
    adapters = [a for a in list_network_adapters(exclude_tun_name) if a.is_physical]
    if not adapters:
        return None
    if preferred_name and preferred_name.upper() != "AUTO":
        for a in adapters:
            if a.name.lower() == preferred_name.lower():
                return a
    with_gw = [a for a in adapters if a.gateway]
    if with_gw:
        with_gw.sort(key=lambda a: (0 if a.has_default_route else 1, a.route_metric, a.name))
        return with_gw[0]
    return adapters[0]


def list_external_vpn_adapters(own_tun_name: str = "kotawg0") -> list[NetworkAdapterInfo]:
    """Return all active AmneziaVPN interfaces (only when AmneziaVPN process is running)."""
    from network.amnezia_guard import is_amnezia_process_running

    if not is_amnezia_process_running():
        return []
    vpns = [a for a in list_network_adapters(own_tun_name) if a.is_external_vpn]

    def _vpn_rank(a: NetworkAdapterInfo) -> tuple[int, int, str]:
        low = a.name.lower()
        prio = 0 if low.startswith(("amn", "awg", "amnezia")) else (1 if low.startswith("wg") else 2)
        return (prio, 0 if a.has_default_route else 1, a.name)

    vpns.sort(key=_vpn_rank)
    return vpns


def detect_active_external_vpn(
    preferred_name: str = "AUTO",
    own_tun_name: str = "kotawg0",
) -> Optional[NetworkAdapterInfo]:
    """Return the preferred or best active external VPN adapter on Linux."""
    vpns = list_external_vpn_adapters(own_tun_name)
    if not vpns:
        return None
    if preferred_name and preferred_name.upper() != "AUTO":
        for v in vpns:
            if v.name.lower() == preferred_name.lower():
                return v
    return vpns[0]


def detect_external_vpn_host_routes(
    physical_if_name_or_index: str | int,
    exclude_ips: Optional[set[str]] = None,
) -> list[str]:
    """Extract public /32 host routes on the physical interface (e.g. AmneziaVPN server endpoint)."""
    if not sys.platform.startswith("linux"):
        return []
    phys_name = str(physical_if_name_or_index or "").strip()
    if isinstance(physical_if_name_or_index, int):
        try:
            phys_name = socket.if_indextoname(physical_if_name_or_index)
        except OSError:
            return []
    if not phys_name:
        return []

    out = _run_cmd([_ip_bin(), "-4", "route", "show", "dev", phys_name])
    skip = exclude_ips or set()
    found: list[str] = []
    seen: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        dest = parts[0]
        if "/" in dest:
            if not dest.endswith("/32"):
                continue
            ip_str = dest.split("/", 1)[0]
        else:
            ip_str = dest
        if ip_str in skip or not _is_valid_ipv4(ip_str):
            continue
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
            continue
        cidr = f"{ip_str}/32"
        if cidr not in seen:
            seen.add(cidr)
            found.append(cidr)
    return found


def detect_vpn_process_endpoints() -> list[str]:
    """Inspect live TCP/UDP sockets of external VPN processes on Linux to extract remote VPN server IPv4s."""
    if not sys.platform.startswith("linux"):
        return []
    vpn_proc_hints = ("amnezia", "awg", "wireguard", "xray", "v2ray", "tun2socks", "openvpn", "sing-box")
    endpoints: list[str] = []
    seen: set[str] = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if not conn.raddr or not conn.pid:
                continue
            r_ip = str(conn.raddr.ip)
            if not _is_valid_ipv4(r_ip):
                continue
            ip_obj = ipaddress.ip_address(r_ip)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
                continue
            try:
                pname = psutil.Process(conn.pid).name().lower()
            except Exception:
                continue
            if any(h in pname for h in vpn_proc_hints):
                cidr = f"{r_ip}/32"
                if cidr not in seen:
                    seen.add(cidr)
                    endpoints.append(cidr)
    except Exception as exc:
        logger.debug("detect_vpn_process_endpoints failed: %s", exc)
    return endpoints


def is_tun_adapter_present(device_name: str = "kotawg0") -> bool:
    """Return True if the specified virtual TUN adapter currently exists in Linux."""
    target = device_name.lower()
    for name in psutil.net_if_addrs().keys():
        if name.lower() == target:
            return True
    return False
