"""Active physical & external VPN (AmneziaVPN/WireGuard/utun) interface detector for macOS (Apple Silicon)."""

from __future__ import annotations

import ipaddress
import logging
import re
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

# Virtual/tunnel interface prefixes & keywords that MUST NEVER be selected as physical egress.
_MAC_VIRTUAL_PREFIXES: tuple[str, ...] = (
    "lo",
    "utun",
    "tun",
    "tap",
    "wg",
    "ppp",
    "ipsec",
    "gif",
    "stf",
    "awdl",
    "llw",
    "anpi",
    "ap",
    "bridge",
    "vmenet",
    "feth",
    "pktap",
    "iptap",
    "XHC",
)

VIRTUAL_ADAPTER_KEYWORDS: tuple[str, ...] = (
    "wintun",
    "kotawg",
    "wireguard",
    "amnezia",
    "clash",
    "mihomo",
    "sing-box",
    "singbox",
    "openvpn",
    "vmware",
    "virtualbox",
    "vbox",
    "tailscale",
    "zerotier",
    "loopback",
    "bluetooth",
    "outline",
    "nekoray",
    "hiddify",
    "v2ray",
    "xray",
    "tun2",
    "bridge",
    "thunderbolt bridge",
)

_SHORT_VIRTUAL_TOKEN_RE = re.compile(r"(?<![a-z0-9])(tun|utun|vpn|wg)(?![a-z0-9])")

EXTERNAL_VPN_KEYWORDS: tuple[str, ...] = (
    "amnezia",
    "awg",
    "wireguard",
    "utun",
    "tun2",
    "xray",
    "v2ray",
    "openvpn",
    "outline",
    "ppp",
    "ipsec",
)

_SKIP_EXTERNAL_VPN_SUBSTRINGS: tuple[str, ...] = (
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "vbox",
    "loopback",
    "bluetooth",
    "radmin",
    "hamachi",
    "tailscale",
    "zerotier",
    "wsl",
    "docker",
    "bridge",
    "awdl",
    "llw",
    "anpi",
)


@dataclass
class NetworkAdapterInfo:
    """Metadata describing a macOS network adapter (physical or external VPN)."""

    name: str
    description: str = ""
    status: str = "Up"
    interface_index: int = -1
    hardware_interface: bool = True
    ipv4: str = ""
    gateway: str = ""
    interface_metric: int = 999
    metric: int = 999999
    has_default_route: bool = False
    dns_servers: list[str] = field(default_factory=list)
    is_physical: bool = True
    is_external_vpn: bool = False
    network_service: str = ""

    @property
    def display_label(self) -> str:
        ip_part = f" ({self.ipv4})" if self.ipv4 else ""
        desc_part = f" — {self.description}" if self.description else ""
        return f"{self.name}{ip_part}{desc_part}"


def _run_cmd(args: list[str], timeout: float = 4.0) -> str:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.stdout if proc.returncode == 0 else ""
    except Exception as exc:
        logger.debug("Command %s failed: %s", args, exc)
        return ""


def _is_virtual_name(name: str, description: str) -> bool:
    low_name = name.lower()
    if any(low_name.startswith(pfx.lower()) for pfx in _MAC_VIRTUAL_PREFIXES):
        return True
    combined = f"{name} {description}".lower()
    if any(kw in combined for kw in VIRTUAL_ADAPTER_KEYWORDS):
        return True
    return bool(_SHORT_VIRTUAL_TOKEN_RE.search(combined))


def _is_external_vpn_name(name: str, description: str, own_tun_name: str = "utun19") -> bool:
    if name.strip().lower() in (own_tun_name.strip().lower(), "kotawg"):
        return False
    low_name = name.lower()
    if low_name.startswith(("utun", "wg", "tun", "ppp", "ipsec")):
        return True
    combined = f"{name} {description}".lower()
    if any(skip in combined for skip in _SKIP_EXTERNAL_VPN_SUBSTRINGS):
        return False
    if any(kw in combined for kw in EXTERNAL_VPN_KEYWORDS):
        return True
    return bool(_SHORT_VIRTUAL_TOKEN_RE.search(combined))


def _get_hardware_ports() -> dict[str, str]:
    """Map BSD device name (e.g. 'en0') -> macOS Hardware Port name (e.g. 'Wi-Fi')."""
    out = _run_cmd(["/usr/sbin/networksetup", "-listallhardwareports"])
    mapping: dict[str, str] = {}
    current_port = ""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Hardware Port:"):
            current_port = line.split(":", 1)[1].strip()
        elif line.startswith("Device:"):
            dev = line.split(":", 1)[1].strip()
            if dev and current_port:
                mapping[dev] = current_port
            current_port = ""
    return mapping


def _get_service_order_and_device_map() -> tuple[dict[str, str], dict[str, int]]:
    """Map BSD device -> macOS Network Service name, and BSD device -> priority rank."""
    out = _run_cmd(["/usr/sbin/networksetup", "-listnetworkserviceorder"])
    dev_to_service: dict[str, str] = {}
    dev_to_rank: dict[str, int] = {}
    current_service = ""
    rank = 0
    for line in out.splitlines():
        line = line.strip()
        m_svc = re.match(r"^\(\d+\)\s+(.+)$", line)
        if m_svc:
            current_service = m_svc.group(1).strip()
            rank += 1
            continue
        m_dev = re.search(r"Device:\s*([A-Za-z0-9_]+)\)", line)
        if m_dev and current_service:
            dev = m_dev.group(1).strip()
            if dev not in dev_to_service:
                dev_to_service[dev] = current_service
                dev_to_rank[dev] = rank
    return dev_to_service, dev_to_rank


def _parse_default_and_slash1_routes() -> tuple[dict[str, str], set[str], dict[str, list[str]]]:
    """Parse `netstat -rn -f inet` for gateways, default/split routes, and internal DNS /32 host routes per utun."""
    out = _run_cmd(["/usr/sbin/netstat", "-rn", "-f", "inet"])
    gateways: dict[str, str] = {}
    default_ifaces: set[str] = set()
    vpn_dns_by_iface: dict[str, list[str]] = {}
    cgnat = ipaddress.ip_network("100.64.0.0/10")

    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        dest, gw, flags, iface = parts[0], parts[1], parts[2], parts[3]
        if dest in ("default", "0.0.0.0/0", "0/1", "0.0.0.0/1", "128.0/1", "128.0.0.0/1", "64/2"):
            default_ifaces.add(iface)
            try:
                ip = ipaddress.ip_address(gw)
                if ip.version == 4 and iface not in gateways:
                    gateways[iface] = str(ip)
            except ValueError:
                pass
        # Detect internal VPN DNS host routes (e.g., `100.64.0.1  10.33.0.2  UGHS  utun22`)
        if "H" in flags and iface.startswith(("utun", "wg", "tun")) and "/" not in dest:
            try:
                dip = ipaddress.ip_address(dest)
                if dip.version == 4 and (dip in cgnat or str(dip) in ("1.1.1.1", "8.8.8.8", "8.8.4.4")):
                    lst = vpn_dns_by_iface.setdefault(iface, [])
                    if str(dip) not in lst:
                        lst.append(str(dip))
            except ValueError:
                pass

    r_out = _run_cmd(["/sbin/route", "-n", "get", "default"])
    r_gw = ""
    r_if = ""
    for line in r_out.splitlines():
        s = line.strip()
        if s.startswith("gateway:"):
            r_gw = s.split(":", 1)[1].strip()
        elif s.startswith("interface:"):
            r_if = s.split(":", 1)[1].strip()
    if r_if:
        default_ifaces.add(r_if)
        if r_gw:
            try:
                if ipaddress.ip_address(r_gw).version == 4:
                    gateways[r_if] = r_gw
            except ValueError:
                pass
    return gateways, default_ifaces, vpn_dns_by_iface


def _parse_scutil_dns() -> tuple[dict[int, list[str]], list[str]]:
    """Parse `scutil --dns` to extract IPv4 nameservers per if_index and global fallback."""
    out = _run_cmd(["/usr/sbin/scutil", "--dns"])
    dns_by_ifidx: dict[int, list[str]] = {}
    global_dns: list[str] = []

    current_ns: list[str] = []
    current_ifidx: Optional[int] = None

    def _flush() -> None:
        nonlocal current_ns, current_ifidx
        if not current_ns:
            current_ifidx = None
            return
        if current_ifidx is not None:
            lst = dns_by_ifidx.setdefault(current_ifidx, [])
            for ip in current_ns:
                if ip not in lst:
                    lst.append(ip)
        else:
            for ip in current_ns:
                if ip not in global_dns:
                    global_dns.append(ip)
        current_ns = []
        current_ifidx = None

    for line in out.splitlines():
        s = line.strip()
        if s.startswith("resolver #"):
            _flush()
            continue
        m_ns = re.match(r"^nameserver\[\d+\]\s*:\s*([0-9.]+)$", s)
        if m_ns:
            ip_s = m_ns.group(1).strip()
            try:
                if ipaddress.ip_address(ip_s).version == 4 and ip_s not in current_ns:
                    current_ns.append(ip_s)
            except ValueError:
                pass
            continue
        m_if = re.match(r"^if_index\s*:\s*(\d+)", s)
        if m_if:
            current_ifidx = int(m_if.group(1))
    _flush()
    return dns_by_ifidx, global_dns


def get_network_service_for_device(device_name: str) -> str:
    """Return the macOS networksetup service name (e.g. 'Wi-Fi', 'USB 10/100/1000 LAN') for a BSD device."""
    dev_to_service, _ = _get_service_order_and_device_map()
    if device_name in dev_to_service:
        return dev_to_service[device_name]
    hw_ports = _get_hardware_ports()
    return hw_ports.get(device_name, "")


def list_network_adapters(
    own_tun_name: str = "utun19",
    force_refresh: bool = False,
) -> list[NetworkAdapterInfo]:
    """Enumerate all macOS network adapters with short TTL caching."""
    global _ADAPTER_CACHE_TS, _ADAPTER_CACHE_DATA

    now = time.monotonic()
    with _ADAPTER_CACHE_LOCK:
        if not force_refresh and _ADAPTER_CACHE_DATA and (now - _ADAPTER_CACHE_TS) < _ADAPTER_CACHE_TTL:
            return list(_ADAPTER_CACHE_DATA)

    hw_ports = _get_hardware_ports()
    dev_to_service, dev_to_rank = _get_service_order_and_device_map()
    gateways, default_ifaces, vpn_dns_by_iface = _parse_default_and_slash1_routes()
    dns_by_ifidx, global_dns = _parse_scutil_dns()

    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    result: list[NetworkAdapterInfo] = []

    for name, snic_list in addrs.items():
        st = stats.get(name)
        is_up = bool(st and st.isup)
        ipv4 = ""
        for snic in snic_list:
            if getattr(snic.family, "name", "") == "AF_INET":
                addr = snic.address or ""
                if addr and not addr.startswith("127.") and not addr.startswith("169.254."):
                    ipv4 = addr
                    break

        try:
            if_idx = socket.if_nametoindex(name)
        except OSError:
            if_idx = -1

        desc = hw_ports.get(name, "")
        svc = dev_to_service.get(name, desc)
        is_phys = (not _is_virtual_name(name, desc)) and (name in hw_ports or name.startswith("en"))
        is_ext_vpn = (not is_phys) and _is_external_vpn_name(name, desc, own_tun_name)

        # Ignore completely inactive macOS utun interfaces without any IPv4 (macOS creates 3-5 empty utun0..3 for iCloud/BackToMyMac)
        if name.startswith("utun") and not ipv4:
            is_ext_vpn = False

        if is_ext_vpn and not desc:
            if ipv4.startswith("100.64.") or ipv4.startswith("10.8."):
                desc = "External VPN (AmneziaVPN / WireGuard)"
            else:
                desc = "External VPN Tunnel"

        gw = gateways.get(name, "")
        has_def = name in default_ifaces
        rank = dev_to_rank.get(name, 50)
        dns_list = list(dns_by_ifidx.get(if_idx, []))
        if not dns_list and is_phys and has_def and global_dns:
            dns_list = list(global_dns)
        # If external VPN has route-table DNS (e.g. 100.64.0.1 -> utunX) or CGNAT IP, preserve internal DNS even while DNS shield is active
        if is_ext_vpn:
            if name in vpn_dns_by_iface:
                for d in vpn_dns_by_iface[name]:
                    if d not in dns_list:
                        dns_list.append(d)
            if not dns_list and global_dns:
                vpn_dns = [d for d in global_dns if d.startswith("100.64.") or d.startswith("10.") or d.startswith("172.")]
                if vpn_dns:
                    dns_list = vpn_dns
            if not dns_list and ipv4.startswith("100."):
                dns_list = ["100.64.0.1"]

        metric = rank if (is_up and ipv4 and (gw or has_def)) else (100 + rank if (is_up and ipv4) else 999999)

        result.append(
            NetworkAdapterInfo(
                name=name,
                description=desc,
                status="Up" if is_up else "Disconnected",
                interface_index=if_idx,
                hardware_interface=is_phys,
                ipv4=ipv4,
                gateway=gw,
                interface_metric=rank,
                metric=metric,
                has_default_route=has_def,
                dns_servers=dns_list,
                is_physical=is_phys,
                is_external_vpn=is_ext_vpn,
                network_service=svc,
            )
        )

    result.sort(key=lambda a: (not a.is_physical, a.status.lower() != "up", a.metric, a.name))

    with _ADAPTER_CACHE_LOCK:
        _ADAPTER_CACHE_TS = time.monotonic()
        _ADAPTER_CACHE_DATA = list(result)
    return result


def detect_active_physical_adapter(
    preferred_name: str = "AUTO",
) -> Optional[NetworkAdapterInfo]:
    """Return the active physical Ethernet/Wi-Fi adapter with the best default route priority."""
    adapters = list_network_adapters()

    if preferred_name and preferred_name.upper() != "AUTO":
        for adapter in adapters:
            if adapter.name.lower() == preferred_name.lower() and adapter.status.lower() == "up":
                return adapter

    candidates = [
        a
        for a in adapters
        if a.is_physical and a.status.lower() == "up" and a.ipv4 and a.gateway
    ]
    if candidates:
        candidates.sort(key=lambda a: a.metric)
        return candidates[0]

    fallback = [a for a in adapters if a.is_physical and a.status.lower() == "up" and a.ipv4]
    if fallback:
        fallback.sort(key=lambda a: a.metric)
        return fallback[0]

    return None


def list_physical_adapters() -> list[NetworkAdapterInfo]:
    """Return only physical adapters (Wi-Fi / Ethernet)."""
    return [a for a in list_network_adapters() if a.is_physical]


def list_external_vpn_adapters(own_tun_name: str = "utun19") -> list[NetworkAdapterInfo]:
    """Return all currently UP AmneziaVPN adapters (only when AmneziaVPN process is running)."""
    from network.amnezia_guard import is_amnezia_process_running

    if not is_amnezia_process_running():
        return []
    vpns = [
        a
        for a in list_network_adapters(own_tun_name)
        if a.is_external_vpn and a.status.lower() == "up" and a.ipv4
    ]

    def _priority(a: NetworkAdapterInfo) -> tuple[int, int, int, str]:
        text = f"{a.name} {a.description}".lower()
        if "amnezia" in text or "awg" in text:
            rank = 0
        elif a.ipv4.startswith("10.8.") or a.ipv4.startswith("100.64."):
            rank = 1
        elif "wireguard" in text or a.name.startswith("wg"):
            rank = 2
        elif a.name.startswith("utun"):
            rank = 3
        else:
            rank = 4
        return (0 if a.has_default_route else 1, rank, 0 if a.ipv4 else 1, a.name)

    vpns.sort(key=_priority)
    return vpns


def detect_active_external_vpn(
    preferred_name: str = "AUTO",
    own_tun_name: str = "utun19",
) -> Optional[NetworkAdapterInfo]:
    """Return the active external VPN adapter (e.g. AmneziaVPN utun) ready to be intercepted."""
    vpns = list_external_vpn_adapters(own_tun_name)
    if not vpns:
        return None
    if preferred_name and preferred_name.upper() != "AUTO":
        for vpn in vpns:
            if vpn.name.lower() == preferred_name.lower():
                return vpn
    return vpns[0]


def detect_external_vpn_host_routes(
    physical_if_name_or_index: object,
    netstat_out: Optional[str] = None,
) -> list[str]:
    """Detect /32 host routes via gateway on the physical adapter (created by AmneziaVPN/WG
    for reaching the VPN server endpoint). Excluding these prevents routing loops!
    """
    phys_name = ""
    if isinstance(physical_if_name_or_index, str):
        phys_name = physical_if_name_or_index.strip()
    elif isinstance(physical_if_name_or_index, int) and physical_if_name_or_index > 0:
        try:
            phys_name = socket.if_indextoname(physical_if_name_or_index)
        except OSError:
            phys_name = ""
    if not phys_name:
        return []

    out = netstat_out if netstat_out is not None else _run_cmd(["/usr/sbin/netstat", "-rn", "-f", "inet"])
    valid: list[str] = []
    seen: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        dest, gw, flags, iface = parts[0], parts[1], parts[2], parts[3]
        if iface != phys_name:
            continue
        if "H" not in flags or "G" not in flags:
            continue
        if "/" in dest:
            continue
        try:
            ip = ipaddress.ip_address(dest)
            gw_ip = ipaddress.ip_address(gw)
        except ValueError:
            continue
        if ip.version != 4 or gw_ip.version != 4:
            continue
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
        ):
            continue
        cidr = f"{ip}/32"
        if cidr not in seen:
            seen.add(cidr)
            valid.append(cidr)
    return valid


def detect_vpn_process_endpoints() -> list[str]:
    """Inspect live TCP/UDP sockets of external VPN processes to extract remote public VPN server IPv4s."""
    vpn_proc_keywords = (
        "amnezia",
        "xray",
        "v2ray",
        "tun2socks",
        "sing-box",
        "openvpn",
        "wireguard",
        "ck-client",
        "ss-local",
        "sslocal",
        "awg",
    )
    own_proc_keywords = ("mihomo", "netgate", "kotawg")
    cgnat_net = ipaddress.ip_network("100.64.0.0/10")
    fakeip_net = ipaddress.ip_network("198.18.0.0/15")

    endpoints: list[str] = []
    seen: set[str] = set()
    pid_is_vpn: dict[int, bool] = {}

    try:
        all_conns = psutil.net_connections(kind="inet")
    except Exception as exc:
        logger.debug("detect_vpn_process_endpoints net_connections error: %s", exc)
        return endpoints

    for c in all_conns:
        pid = getattr(c, "pid", None)
        raddr = getattr(c, "raddr", None)
        if not pid or not raddr or not getattr(raddr, "ip", None):
            continue

        rip = str(raddr.ip).strip()
        try:
            ip_obj = ipaddress.ip_address(rip)
        except ValueError:
            continue
        if ip_obj.version != 4:
            continue
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj in cgnat_net
            or ip_obj in fakeip_net
        ):
            continue

        is_vpn = pid_is_vpn.get(pid)
        if is_vpn is None:
            is_vpn = False
            try:
                p = psutil.Process(pid)
                pname = (p.name() or "").lower()
                if not any(own in pname for own in own_proc_keywords):
                    if any(kw in pname for kw in vpn_proc_keywords):
                        is_vpn = True
                    else:
                        pexe = (p.exe() or "").lower()
                        if not any(own in pexe for own in own_proc_keywords) and any(
                            kw in pexe for kw in vpn_proc_keywords
                        ):
                            is_vpn = True
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                is_vpn = False
            pid_is_vpn[pid] = is_vpn

        if not is_vpn:
            continue

        cidr = f"{rip}/32"
        if cidr not in seen:
            seen.add(cidr)
            endpoints.append(cidr)

    return endpoints


def _parse_bsd_cidr(dest: str) -> Optional[ipaddress.IPv4Network]:
    """Parse macOS netstat abbreviated CIDR notation (e.g. '0/1', '64/2', '128.0/1', '1', '10.0.0/24')."""
    s = dest.strip()
    if not s or s == "default":
        return None
    if "/" in s:
        ip_part, pfx_str = s.split("/", 1)
        if not pfx_str.isdigit():
            return None
        pfx = int(pfx_str)
    else:
        ip_part = s
        octets = ip_part.split(".")
        if len(octets) == 1:
            pfx = 8
        elif len(octets) == 2:
            pfx = 16
        elif len(octets) == 3:
            pfx = 24
        elif len(octets) == 4:
            pfx = 32
        else:
            return None

    octets = ip_part.split(".")
    if not all(o.isdigit() and 0 <= int(o) <= 255 for o in octets) or len(octets) > 4:
        return None
    while len(octets) < 4:
        octets.append("0")
    try:
        return ipaddress.ip_network(f"{'.'.join(octets)}/{pfx}", strict=False)
    except ValueError:
        return None


def compute_non_colliding_tun_routes(
    own_tun_name: str = "utun19",
    netstat_out: Optional[str] = None,
) -> list[str]:
    """Compute a minimal set of IPv4 CIDRs covering public internet that NEVER collide with existing
    macOS BSD routes (works seamlessly with AmneziaWG /1 routes, VLESS 1/8..64/2+128/1 routes, etc.).
    """
    out = netstat_out if netstat_out is not None else _run_cmd(["/usr/sbin/netstat", "-rn", "-f", "inet"])
    existing_nets: list[ipaddress.IPv4Network] = []
    own_low = own_tun_name.strip().lower()

    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        dest, _gw, flags, iface = parts[0], parts[1], parts[2], parts[3]
        if iface.lower() == own_low:
            continue
        # Interface-scoped routes ('I') never collide with global routes
        if "I" in flags:
            continue
        net = _parse_bsd_cidr(dest)
        if net is not None and 1 <= net.prefixlen <= 10:
            existing_nets.append(net)

    skip_nets = (
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("100.64.0.0/10"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("224.0.0.0/4"),
        ipaddress.ip_network("240.0.0.0/4"),
    )
    work: list[ipaddress.IPv4Network] = [
        ipaddress.ip_network("0.0.0.0/2"),
        ipaddress.ip_network("64.0.0.0/2"),
        ipaddress.ip_network("128.0.0.0/2"),
        ipaddress.ip_network("192.0.0.0/3"),
    ]
    result: list[ipaddress.IPv4Network] = []

    while work:
        cur = work.pop(0)
        if any(cur.subnet_of(sk) for sk in skip_nets):
            continue
        # Must split if cur equals an existing global route, is a supernet of an existing route,
        # or overlaps a reserved/RFC1918 skip_net (excluding 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16!)
        needs_ex_split = any(
            cur == ex or (cur.prefixlen < ex.prefixlen and cur.supernet_of(ex))
            for ex in existing_nets
        )
        needs_skip_split = any(
            cur.prefixlen < sk.prefixlen and cur.supernet_of(sk) for sk in skip_nets
        )
        if (needs_skip_split and cur.prefixlen < 16) or (needs_ex_split and cur.prefixlen < 12):
            subs = list(cur.subnets(prefixlen_diff=1))
            work = subs + work
        else:
            result.append(cur)

    return [str(n) for n in result]


def is_tun_adapter_present(device_name: str = "utun19") -> bool:
    """Return True if the specified virtual TUN adapter currently exists in macOS."""
    target = device_name.lower()
    for name in psutil.net_if_addrs().keys():
        if name.lower() == target:
            return True
    return False
