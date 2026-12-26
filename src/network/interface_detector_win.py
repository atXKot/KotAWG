"""Active physical & external VPN (AmneziaVPN/WireGuard) interface detector for Windows 11."""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import psutil

logger = logging.getLogger("netgate.interface_detector")

_ADAPTER_CACHE_LOCK = threading.Lock()
_ADAPTER_CACHE_TS: float = 0.0
_ADAPTER_CACHE_DATA: list["NetworkAdapterInfo"] = []
_ADAPTER_CACHE_TTL: float = 2.0

# Substring keywords identifying virtual/tunnel adapters that MUST NEVER be selected as physical egress.
# Short tokens ('tun', 'vpn') are matched on word boundaries via _SHORT_VIRTUAL_TOKEN_RE so physical
# names like "Fortuna" or "NetTuning" are never misclassified.
VIRTUAL_ADAPTER_KEYWORDS: tuple[str, ...] = (
    "wintun",
    "kotawg",
    "wireguard",
    "amnezia",
    "clash",
    "mihomo",
    "sing-box",
    "singbox",
    "tap-windows",
    "tap-nord",
    "openvpn",
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "vbox",
    "tailscale",
    "zerotier",
    "radmin",
    "hamachi",
    "loopback",
    "teredo",
    "isatap",
    "wan miniport",
    "bluetooth",
    "km-test",
    "outline",
    "nekoray",
    "hiddify",
    "v2ray",
    "xray",
    "tun2",
)

_SHORT_VIRTUAL_TOKEN_RE = re.compile(r"(?<![a-z0-9])(tun|vpn)(?![a-z0-9])")

# Keywords identifying external VPN client adapters that KotAWG can intercept & split
EXTERNAL_VPN_KEYWORDS: tuple[str, ...] = (
    "amnezia",
    "awg",
    "wireguard",
    "wintun",
    "tun2",
    "xray",
    "v2ray",
    "tap-windows",
    "openvpn",
    "outline",
)

# Virtual LAN / hypervisor / mesh adapters that must NEVER be hijacked as an internet VPN upstream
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
)

# Batched CIM query: fetches IP addresses, DNS servers, routes, and IP interfaces ONCE up front
# (5 total CIM queries instead of 2 + 2*N per-adapter queries).
_POWERSHELL_ADAPTER_QUERY = r"""
$ErrorActionPreference = 'SilentlyContinue'
$routes = @(Get-NetRoute -AddressFamily IPv4 |
    Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0', '0.0.0.0/1') } |
    Select-Object InterfaceIndex, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric)
$ipIfaces = @{}
foreach ($ifi in @(Get-NetIPInterface -AddressFamily IPv4 | Select-Object ifIndex, InterfaceMetric, ConnectionState)) {
    $ipIfaces[[int]$ifi.ifIndex] = $ifi
}
$ipsByIf = @{}
foreach ($ipa in @(Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1' })) {
    $k = [int]$ipa.InterfaceIndex
    if (-not $ipsByIf.ContainsKey($k)) {
        $ipsByIf[$k] = [string]$ipa.IPAddress
    }
}
$dnsByIf = @{}
foreach ($d in @(Get-DnsClientServerAddress -AddressFamily IPv4)) {
    $k = [int]$d.InterfaceIndex
    if ($d.ServerAddresses) {
        $dnsByIf[$k] = @($d.ServerAddresses)
    }
}
$adapters = @(Get-NetAdapter) | ForEach-Object {
    $idx = [int]$_.ifIndex
    $ipv4 = if ($ipsByIf.ContainsKey($idx)) { $ipsByIf[$idx] } else { '' }
    $dnsArr = if ($dnsByIf.ContainsKey($idx)) { $dnsByIf[$idx] } else { @() }
    $routeObj = $routes | Where-Object { [int]$_.InterfaceIndex -eq $idx } |
        Sort-Object @{ Expression = { if ($_.DestinationPrefix -eq '0.0.0.0/0') { 0 } else { 1 } } },
                    @{ Expression = { [int]$_.RouteMetric + [int]$_.InterfaceMetric } } |
        Select-Object -First 1
    $ifObj = if ($ipIfaces.ContainsKey($idx)) { $ipIfaces[$idx] } else { $null }
    $ifMetric = if ($ifObj) { [int]$ifObj.InterfaceMetric } else { 999 }
    $effMetric = if ($routeObj) { [int]$routeObj.RouteMetric + $ifMetric } else { 999999 }
    [PSCustomObject]@{
        Name = [string]$_.Name
        Description = [string]$_.InterfaceDescription
        Status = $_.Status.ToString()
        InterfaceIndex = $idx
        HardwareInterface = [bool]$_.HardwareInterface
        IPv4 = $ipv4
        Gateway = if ($routeObj) { [string]$routeObj.NextHop } else { '' }
        InterfaceMetric = $ifMetric
        Metric = $effMetric
        HasDefaultRoute = [bool]($null -ne $routeObj)
        DnsServers = $dnsArr
    }
}
@($adapters) | ConvertTo-Json -Depth 4 -Compress
"""


@dataclass
class NetworkAdapterInfo:
    """Metadata describing a Windows network adapter (physical or external VPN)."""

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

    @property
    def display_label(self) -> str:
        ip_part = f" ({self.ipv4})" if self.ipv4 else ""
        desc_part = f" — {self.description}" if self.description else ""
        return f"{self.name}{ip_part}{desc_part}"


def _is_virtual_name(name: str, description: str) -> bool:
    combined = f"{name} {description}".lower()
    if any(kw in combined for kw in VIRTUAL_ADAPTER_KEYWORDS):
        return True
    return bool(_SHORT_VIRTUAL_TOKEN_RE.search(combined))


def _is_external_vpn_name(name: str, description: str, own_tun_name: str = "KotAWG") -> bool:
    if name.strip().lower() == own_tun_name.strip().lower():
        return False
    combined = f"{name} {description}".lower()
    if any(skip in combined for skip in _SKIP_EXTERNAL_VPN_SUBSTRINGS):
        return False
    if any(kw in combined for kw in EXTERNAL_VPN_KEYWORDS):
        return True
    return bool(_SHORT_VIRTUAL_TOKEN_RE.search(combined))


def encode_powershell_utf8(script: str) -> str:
    """Encode a PowerShell script as UTF-16LE Base64 with a UTF-8 stdout/stderr prelude.

    Guarantees Cyrillic adapter names (e.g. 'Беспроводная сеть') never corrupt under CP866/CP1251.
    """
    prelude = (
        "[Console]::InputEncoding = [Console]::OutputEncoding = "
        "$OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
    )
    return base64.b64encode((prelude + script).encode("utf-16-le")).decode("ascii")


def _run_powershell_json(
    script: str,
    timeout: float = 6.0,
    env_vars: Optional[dict[str, str]] = None,
) -> Optional[object]:
    if sys.platform != "win32":
        return None
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    run_env = {**os.environ, **(env_vars or {})} if env_vars else None
    ps_exe = str(
        Path(os.environ.get("SystemRoot", r"C:\Windows"))
        / "System32"
        / "WindowsPowerShell"
        / "v1.0"
        / "powershell.exe"
    )
    try:
        proc = subprocess.run(
            [
                ps_exe,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encode_powershell_utf8(script),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=creation_flags,
            env=run_env,
        )
        out = proc.stdout.strip().lstrip("\ufeff")
        if proc.returncode != 0 or not out:
            return None
        return json.loads(out)
    except Exception as exc:
        logger.debug("PowerShell adapter query failed: %s", exc)
        return None


def _list_adapters_psutil_fallback(own_tun_name: str = "KotAWG") -> list[NetworkAdapterInfo]:
    adapters: list[NetworkAdapterInfo] = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    for name, snic_list in addrs.items():
        st = stats.get(name)
        is_up = bool(st and st.isup)
        ipv4 = ""
        for snic in snic_list:
            if getattr(snic.family, "name", "") == "AF_INET":
                if not snic.address.startswith("127.") and not snic.address.startswith("169.254."):
                    ipv4 = snic.address
                    break
        is_phys = not _is_virtual_name(name, "")
        is_ext_vpn = (not is_phys) and _is_external_vpn_name(name, "", own_tun_name)
        adapters.append(
            NetworkAdapterInfo(
                name=name,
                description="",
                status="Up" if is_up else "Disconnected",
                hardware_interface=is_phys,
                ipv4=ipv4,
                is_physical=is_phys,
                is_external_vpn=is_ext_vpn,
                metric=100 if (is_up and ipv4 and is_phys) else 999999,
            )
        )
    return adapters


def list_network_adapters(
    own_tun_name: str = "KotAWG",
    force_refresh: bool = False,
) -> list[NetworkAdapterInfo]:
    """Enumerate all Windows network adapters with short TTL caching (prevents repeated PowerShell spawns)."""
    global _ADAPTER_CACHE_TS, _ADAPTER_CACHE_DATA

    now = time.monotonic()
    with _ADAPTER_CACHE_LOCK:
        if not force_refresh and _ADAPTER_CACHE_DATA and (now - _ADAPTER_CACHE_TS) < _ADAPTER_CACHE_TTL:
            return list(_ADAPTER_CACHE_DATA)

    raw = _run_powershell_json(_POWERSHELL_ADAPTER_QUERY)
    if raw is None:
        result = _list_adapters_psutil_fallback(own_tun_name)
    else:
        items = raw if isinstance(raw, list) else [raw]
        result = []
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Name") or "").strip()
            if not name:
                continue
            desc = str(item.get("Description") or "").strip()
            hw = bool(item.get("HardwareInterface", True))
            is_phys = hw and not _is_virtual_name(name, desc)
            is_ext_vpn = (not is_phys) and _is_external_vpn_name(name, desc, own_tun_name)

            dns_raw = item.get("DnsServers") or []
            if isinstance(dns_raw, str):
                dns_list = [dns_raw] if dns_raw else []
            else:
                dns_list = [str(x).strip() for x in dns_raw if str(x).strip()]

            result.append(
                NetworkAdapterInfo(
                    name=name,
                    description=desc,
                    status=str(item.get("Status") or "Unknown"),
                    interface_index=int(item.get("InterfaceIndex", -1)),
                    hardware_interface=hw,
                    ipv4=str(item.get("IPv4") or "").strip(),
                    gateway=str(item.get("Gateway") or "").strip(),
                    interface_metric=int(item.get("InterfaceMetric", 999)),
                    metric=int(item.get("Metric", 999999)),
                    has_default_route=bool(item.get("HasDefaultRoute", False)),
                    dns_servers=dns_list,
                    is_physical=is_phys,
                    is_external_vpn=is_ext_vpn,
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
    """Return the active physical Ethernet/Wi-Fi adapter with the best default route metric."""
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
    """Return only physical adapters (Ethernet / Wi-Fi)."""
    return [a for a in list_network_adapters() if a.is_physical]


def list_external_vpn_adapters(own_tun_name: str = "KotAWG") -> list[NetworkAdapterInfo]:
    """Return all currently UP AmneziaVPN adapters (only when AmneziaVPN process is running)."""
    from network.amnezia_guard import is_amnezia_process_running

    if not is_amnezia_process_running():
        return []
    vpns = [
        a
        for a in list_network_adapters(own_tun_name)
        if a.is_external_vpn and a.status.lower() == "up"
    ]

    def _priority(a: NetworkAdapterInfo) -> tuple[int, int, int, str]:
        text = f"{a.name} {a.description}".lower()
        if "amnezia" in text or "awg" in text:
            rank = 0
        elif "tun2" in text or "xray" in text or "v2ray" in text:
            rank = 1
        elif "wireguard" in text:
            rank = 2
        elif "wintun" in text:
            rank = 3
        else:
            rank = 4
        return (0 if (a.ipv4 and a.has_default_route) else 1, rank, 0 if a.ipv4 else 1, a.name)

    vpns.sort(key=_priority)
    return vpns


def detect_active_external_vpn(
    preferred_name: str = "AUTO",
    own_tun_name: str = "KotAWG",
) -> Optional[NetworkAdapterInfo]:
    """Return the active external VPN adapter (e.g. AmneziaVPN) ready to be intercepted."""
    vpns = list_external_vpn_adapters(own_tun_name)
    if not vpns:
        return None
    if preferred_name and preferred_name.upper() != "AUTO":
        for vpn in vpns:
            if vpn.name.lower() == preferred_name.lower():
                return vpn
    return vpns[0]


def detect_external_vpn_host_routes(physical_if_index: int) -> list[str]:
    """Detect /32 host routes via default gateway on the physical adapter (created by AmneziaVPN/WG
    for reaching the VPN server endpoint). Excluding these prevents routing loops!
    """
    if sys.platform != "win32" or physical_if_index < 0:
        return []

    script = """
$ErrorActionPreference = 'SilentlyContinue'
$idx = [int]$env:NG_PHYS_IFINDEX
$routes = Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $idx |
    Where-Object {
        $_.DestinationPrefix -like '*/32' -and
        $_.NextHop -ne '0.0.0.0' -and
        $_.DestinationPrefix -notlike '127.*' -and
        $_.DestinationPrefix -notlike '10.*' -and
        $_.DestinationPrefix -notlike '192.168.*' -and
        $_.DestinationPrefix -notlike '169.254.*' -and
        $_.DestinationPrefix -notlike '224.*' -and
        $_.DestinationPrefix -notlike '255.*'
    } | Select-Object -ExpandProperty DestinationPrefix -Unique
@($routes) | ConvertTo-Json -Compress
"""
    raw = _run_powershell_json(
        script,
        timeout=4.0,
        env_vars={"NG_PHYS_IFINDEX": str(int(physical_if_index))},
    )
    if not raw:
        return []
    items = [raw] if isinstance(raw, str) else (raw if isinstance(raw, list) else [])
    valid: list[str] = []
    for x in items:
        s = str(x).strip()
        try:
            net = ipaddress.ip_network(s, strict=False)
            if net.version == 4 and net.prefixlen == 32:
                valid.append(str(net))
        except ValueError:
            continue
    return valid


def detect_vpn_process_endpoints() -> list[str]:
    """Inspect live TCP/UDP sockets of external VPN processes (xray.exe, AmneziaVPN, tun2socks, etc.)
    to extract remote public VPN server IPv4s as /32 CIDRs (crucial for VLESS where no static /32 route may exist).

    Uses a single `psutil.net_connections(kind='inet')` syscall and resolves process names lazily only for
    PIDs owning public remote sockets (20-50x faster than scanning all 250+ OS processes).
    """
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


def is_tun_adapter_present(device_name: str = "KotAWG") -> bool:
    """Return True if the specified virtual TUN adapter currently exists in Windows."""
    target = device_name.lower()
    for name in psutil.net_if_addrs().keys():
        if name.lower() == target:
            return True
    return False
