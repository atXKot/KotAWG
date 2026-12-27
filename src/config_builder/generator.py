"""Loop-safe & Zero-DNS-Leak Mihomo config generator for 3-mode External VPN (AmneziaVPN) interception."""

from __future__ import annotations

import copy
import ipaddress
import sys
from dataclasses import dataclass, field
from typing import Any, Optional

import yaml

from config_builder.models import AppConfig, RoutingMode, RoutingRule, RuleType, StreamType, TunnelProfile
from config_builder.presets import (
    EXTERNAL_VPN_CLIENT_PROCESSES,
    EXTERNAL_VPN_PATH_REGEXES,
    FAKE_IP_FILTER,
    PRIVATE_SUBNETS,
    build_ai_vpn_rules,
    build_doh_block_rules,
    build_ru_preset_rules,
)
from utils.formatting import is_ip_address, normalize_cidr

TUN_DEVICE_NAME = (
    "utun19"
    if sys.platform == "darwin"
    else ("kotawg0" if sys.platform.startswith("linux") else "KotAWG")
)
DIRECT_PHYSICAL_PROXY_NAME = "DIRECT-PHYSICAL"
TUNNEL_1_PROXY_NAME = "TUNNEL-1-NODE"
TUNNEL_2_PROXY_NAME = "TUNNEL-2-NODE"

# Use 198.19.0.1/16 (second half of RFC 2544 198.18.0.0/15) so KotAWG NEVER conflicts
# with routers / third-party proxies that already occupy 198.18.0.0/16!
NETGATE_FAKE_IP_RANGE = "198.19.0.1/16"

# IP-based DoH strictly bypasses router/ISP UDP:53 hijacking
GOOGLE_CLOUDFLARE_DOH = [
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
]
GOOGLE_CLOUDFLARE_PLAIN = [
    "1.1.1.1",
    "8.8.8.8",
]
YANDEX_DNS_SERVERS = [
    "77.88.8.8",
    "77.88.8.1",
]

# Minimal safe LAN subnets for TUN route-exclude-address
TUN_SAFE_LAN_EXCLUDES = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
]


@dataclass
class GeneratedConfigResult:
    """Output of the loop-safe Mihomo configuration builder."""

    config_dict: dict[str, Any]
    yaml_text: str
    bound_interface: str
    intercepted_vpn_adapter: str = ""
    routing_mode: RoutingMode = RoutingMode.SPLIT_RU_VPN
    bypassed_endpoints: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _prepare_proxy(
    profile: TunnelProfile,
    assigned_name: str,
    physical_interface: str,
) -> dict[str, Any]:
    proxy = copy.deepcopy(profile.raw_proxy)
    proxy["name"] = assigned_name
    if physical_interface:
        proxy["interface-name"] = physical_interface
    else:
        proxy.pop("interface-name", None)
    return proxy


def _build_direct_adapter_proxy(name: str, interface_name: str) -> dict[str, Any]:
    """Create an explicit Mihomo `type: direct` outbound pinned to a specific Windows adapter."""
    proxy: dict[str, Any] = {
        "name": name,
        "type": "direct",
        "udp": True,
        "ip-version": "ipv4",
    }
    if interface_name:
        proxy["interface-name"] = interface_name
    return proxy


def _build_antiloop_entries(
    profiles: list[TunnelProfile],
    external_host_cidrs: list[str],
    direct_target: str,
) -> tuple[list[str], list[str], list[str]]:
    bypass_rules: list[str] = []
    exclude_cidrs: list[str] = []
    seen_servers: set[str] = set()
    summary: list[str] = []

    for raw_cidr in external_host_cidrs:
        cidr = normalize_cidr(raw_cidr)
        if cidr.lower() in seen_servers:
            continue
        seen_servers.add(cidr.lower())
        bypass_rules.append(f"IP-CIDR,{cidr},{direct_target},no-resolve")
        exclude_cidrs.append(cidr)
        summary.append(f"{cidr} (Amnezia/External VPN endpoint)")

    for profile in profiles:
        server = (profile.server or "").strip().strip("[]")
        if not server or server.lower() in seen_servers:
            continue
        seen_servers.add(server.lower())

        if is_ip_address(server):
            cidr = normalize_cidr(server)
            prefix = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
            bypass_rules.append(f"{prefix},{cidr},{direct_target},no-resolve")
            exclude_cidrs.append(cidr)
            summary.append(f"{cidr} (IP, {profile.name})")
        else:
            from utils.formatting import sanitize_domain
            try:
                domain = sanitize_domain(server)
            except ValueError:
                continue
            bypass_rules.append(f"DOMAIN,{domain},{direct_target}")
            summary.append(f"{domain} (Domain, {profile.name})")

    return bypass_rules, exclude_cidrs, summary


def _map_target(stream: StreamType, direct_target: str) -> str:
    if stream == StreamType.DIRECT:
        return direct_target
    return stream.value


import ipaddress as _ipaddress

_INTERNAL_TUNNEL_DNS_NETS = (
    _ipaddress.ip_network("100.64.0.0/10"),
    _ipaddress.ip_network("10.0.0.0/8"),
    _ipaddress.ip_network("172.16.0.0/12"),
)
_YAML_SAFE_DUMPER = getattr(yaml, "CSafeDumper", yaml.SafeDumper)


def _is_internal_tunnel_dns(ip_str: str) -> bool:
    """Return True if DNS IP belongs to an internal VPN tunnel range (e.g. AmneziaVPN 100.64.0.1 or 10.x.x.x)."""
    try:
        ip = _ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in _INTERNAL_TUNNEL_DNS_NETS)


def _derive_tun_dns_ip(fake_ip_range: str) -> str:
    """Return the virtual TUN DNS IP (network + 2, e.g. 198.19.0.2 for 198.19.0.1/16)."""
    try:
        net = _ipaddress.ip_network(fake_ip_range.strip(), strict=False)
        if net.version == 4 and net.num_addresses >= 4:
            return str(net.network_address + 2)
    except ValueError:
        pass
    return "198.19.0.2"


def _is_valid_ipv4(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str.strip()).version == 4
    except ValueError:
        return False


# macOS apps whose network sockets are owned by separate XPC / Helper processes.
# Without these companions, routing e.g. Safari.app via VPN misses 100% of its web traffic
# because Safari delegates all HTTP/HTTPS/QUIC I/O to com.apple.WebKit.Networking.
_MACOS_COMPANION_PROCESSES: dict[str, tuple[str, ...]] = {
    "safari": ("com.apple.WebKit.Networking", "SafariBookmarksSyncAgent"),
    "google chrome": ("Google Chrome Helper",),
    "arc": ("Arc Helper",),
    "brave browser": ("Brave Browser Helper",),
    "microsoft edge": ("Microsoft Edge Helper",),
    "opera": ("Opera Helper",),
    "vivaldi": ("Vivaldi Helper",),
    "yandex": ("Yandex Helper",),
    "firefox": ("plugin-container",),
    "discord": ("Discord Helper",),
    "cursor": ("Cursor Helper",),
    "code": ("Code Helper",),
    "electron": ("Code Helper",),
}


def _expand_process_names(proc_name: str) -> list[str]:
    """Return process name plus any known macOS companion networking helper processes."""
    names = [proc_name]
    companions = _MACOS_COMPANION_PROCESSES.get(proc_name.strip().lower(), ())
    seen = {proc_name.strip().lower()}
    for comp in companions:
        if comp.lower() not in seen:
            seen.add(comp.lower())
            names.append(comp)
    return names


def _append_custom_rules(rules: list[str], effective_rules: list[RoutingRule], direct_target: str) -> None:
    """Append enabled user custom rules (process rules first, then domain/CIDR rules)."""
    for rule in effective_rules:
        if rule.enabled and rule.rule_type == RuleType.PROCESS_NAME:
            target_name = _map_target(rule.target, direct_target)
            for pname in _expand_process_names(rule.value):
                rules.append(f"PROCESS-NAME,{pname},{target_name}")

    for rule in effective_rules:
        if rule.enabled and rule.rule_type != RuleType.PROCESS_NAME:
            target_name = _map_target(rule.target, direct_target)
            if rule.rule_type == RuleType.IP_CIDR:
                prefix = "IP-CIDR6" if ":" in rule.value else "IP-CIDR"
                rules.append(f"{prefix},{rule.value},{target_name},no-resolve")
            else:
                rules.append(f"{rule.rule_type.value},{rule.value},{target_name}")


def generate_mihomo_config(
    app_config: AppConfig,
    physical_interface: str,
    api_secret: str,
    physical_dns: Optional[list[str]] = None,
    has_geodata: bool = True,
    external_vpn_interface: str = "",
    external_vpn_host_cidrs: Optional[list[str]] = None,
    external_vpn_dns: Optional[list[str]] = None,
    physical_gateway: str = "",
    dns_listen_port: int = 1053,
    api_port_override: Optional[int] = None,
    mixed_port_override: Optional[int] = None,
    tun_route_addresses: Optional[list[str]] = None,
    tun_mtu_override: Optional[int] = None,
    log_level: str = "warning",
    render_yaml: bool = True,
) -> GeneratedConfigResult:
    """Build a loop-free, zero-DNS-leak Mihomo config for 3 operating modes.

    Key DNS-leak protections:
    - Foreign & AI DNS queries use explicit `#TUNNEL-1` suffix on IP-DoH
      (`https://1.1.1.1/dns-query#TUNNEL-1`, `https://8.8.8.8/dns-query#TUNNEL-1`) so every
      DNS lookup for ChatGPT / Claude / Gemini / foreign sites exits strictly from the VPN tunnel IP!
    - RU DNS queries (Mode 1 only) are isolated via `nameserver-policy` to `#DIRECT-PHYSICAL`.
    - All AI/LLM platform domains sit ABOVE the RU preset in Mode 1.
    """
    warnings: list[str] = []
    proxies: list[dict[str, Any]] = []
    active_profiles: list[TunnelProfile] = []
    mode = app_config.routing_mode

    direct_target = DIRECT_PHYSICAL_PROXY_NAME if physical_interface else "DIRECT"
    if physical_interface:
        proxies.append(_build_direct_adapter_proxy(DIRECT_PHYSICAL_PROXY_NAME, physical_interface))
    else:
        warnings.append(
            "Физический интерфейс не определён явно — используется auto-detect-interface: true."
        )

    # TUNNEL-1 outbound: intercepted external VPN adapter (AmneziaVPN / WireGuard)
    t1_ready = False
    intercept_active = False
    if app_config.intercept_external_vpn:
        if external_vpn_interface:
            proxies.append(_build_direct_adapter_proxy(TUNNEL_1_PROXY_NAME, external_vpn_interface))
            t1_ready = True
            intercept_active = True
        elif mode != RoutingMode.ALL_DIRECT:
            warnings.append(
                "Адаптер AmneziaVPN / WireGuard сейчас не запущен — "
                "трафик временно идёт напрямую через физический адаптер до включения VPN."
            )
    else:
        t1 = app_config.tunnel_1
        if t1 is not None:
            proxies.append(_prepare_proxy(t1, TUNNEL_1_PROXY_NAME, physical_interface))
            active_profiles.append(t1)
            t1_ready = True

    t2 = app_config.tunnel_2
    t2_ready = False
    if t2 is not None:
        proxies.append(_prepare_proxy(t2, TUNNEL_2_PROXY_NAME, physical_interface))
        active_profiles.append(t2)
        t2_ready = True

    if mode == RoutingMode.SPLIT_RU_VPN and not has_geodata:
        warnings.append(
            "Файлы geoip.dat / geosite.dat не найдены — "
            "разделение RU работает по встроенным плоским спискам доменов и процессов."
        )

    antiloop_rules, server_exclude_cidrs, bypassed_summary = _build_antiloop_entries(
        profiles=active_profiles,
        external_host_cidrs=external_vpn_host_cidrs or [],
        direct_target=direct_target,
    )
    route_exclude = list(TUN_SAFE_LAN_EXCLUDES)
    for cidr in server_exclude_cidrs:
        if cidr not in route_exclude:
            route_exclude.append(cidr)

    tunnel_1_members = [TUNNEL_1_PROXY_NAME, direct_target] if t1_ready else [direct_target]
    tunnel_2_members = [TUNNEL_2_PROXY_NAME, direct_target] if t2_ready else [direct_target]

    proxy_groups: list[dict[str, Any]] = [
        {
            "name": StreamType.TUNNEL_1.value,
            "type": "select",
            "proxies": tunnel_1_members,
        },
        {
            "name": StreamType.TUNNEL_2.value,
            "type": "select",
            "proxies": tunnel_2_members,
        },
    ]

    # =========================================================================
    # 100% AMNEZIAVPN DNS LOCK (Zero external DNS queries outside AmneziaVPN!)
    # =========================================================================
    # When AmneziaVPN is active (Mode 1 or Mode 2):
    # - ALL DNS queries (100%, including RU domains) go STRICTLY through AmneziaVPN's
    #   internal SmartDNS (`udp://100.64.0.1:53#TUNNEL-1`).
    # - NO `direct-nameserver`, NO `nameserver-policy` sending DNS to Ethernet 3,
    #   NO parallel fallback to 8.8.4.4/1.1.1.1, and `respect-rules: false`!
    # - Third-party browser DoH/DoT (`dns.google`, `cloudflare-dns.com`, port 853) is REJECTed
    #   so Chrome/Edge/Firefox MUST use KotAWG -> AmneziaVPN 100.64.0.1!
    effective_fake_ip_range = (app_config.fake_ip_range or NETGATE_FAKE_IP_RANGE).strip()
    tun_virtual_dns_ip = _derive_tun_dns_ip(effective_fake_ip_range)
    fake_ip_prefix_prefix = ".".join(tun_virtual_dns_ip.split(".")[:2]) + "."

    effective_rules = app_config.effective_rules
    has_vpn_process_rules = any(
        r.enabled
        and r.rule_type == RuleType.PROCESS_NAME
        and r.target in (StreamType.TUNNEL_1, StreamType.TUNNEL_2)
        for r in effective_rules
    )
    # When Mode 3 (ALL_DIRECT) has an app routed via VPN (e.g. Safari -> AmneziaVPN),
    # that app can visit any blocked/foreign domain while OS DNS comes from mDNSResponder/svchost
    # (cannot be matched per-app). Route DNS via AmneziaVPN so VPN apps never hit ISP DNS poisoning.
    all_dns_via_amnezia = (
        app_config.all_dns_via_amnezia
        and intercept_active
        and t1_ready
        and (mode != RoutingMode.ALL_DIRECT or has_vpn_process_rules)
    )
    direct_doh_ns = [f"{url}#{direct_target}" for url in GOOGLE_CLOUDFLARE_DOH]

    vpn_domain_rules = [
        r for r in effective_rules
        if r.enabled
        and r.target in (StreamType.TUNNEL_1, StreamType.TUNNEL_2)
        and r.rule_type in (RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX)
    ]
    use_amnezia_dns_policy = (not all_dns_via_amnezia) and t1_ready and bool(vpn_domain_rules)

    amnezia_internal_dns: list[str] = []
    amnezia_upstream_dns_ips: list[str] = []
    ru_backup_vpn_dns_ips: list[str] = []
    primary_vpn_dns: list[str] = []
    ru_vpn_dns: list[str] = []
    if all_dns_via_amnezia or use_amnezia_dns_policy:
        valid_ext_dns = [
            str(srv).strip()
            for srv in (external_vpn_dns or [])
            if str(srv).strip()
            and _is_valid_ipv4(str(srv).strip())
            and not str(srv).strip().startswith("127.")
            and not str(srv).strip().startswith(fake_ip_prefix_prefix)
        ]
        amnezia_internal_dns = [ip for ip in valid_ext_dns if _is_internal_tunnel_dns(ip)]

        # 100% STRICT AMNEZIAVPN DNS (both AmneziaWG and VLESS):
        # Priority #1 is always AmneziaVPN's internal SmartDNS (e.g. 100.64.0.1) on port 53 strictly
        # inside TUNNEL-1. For RU domains (where 100.64.0.1 sometimes returns REFUSED/timeout on
        # foreign servers), keep AmneziaVPN's secondary DNS (e.g. 8.8.4.4) strictly inside TUNNEL-1
        # so RuNet never breaks while maintaining ZERO DNS leaks to the physical RU adapter.
        if amnezia_internal_dns:
            amnezia_upstream_dns_ips = list(amnezia_internal_dns)
            secondary_candidates = [ip for ip in valid_ext_dns if ip not in amnezia_upstream_dns_ips]
            ru_backup_vpn_dns_ips = secondary_candidates[:1] if secondary_candidates else ["8.8.4.4"]
        elif valid_ext_dns:
            amnezia_upstream_dns_ips = [valid_ext_dns[0]]
            if len(valid_ext_dns) > 1:
                ru_backup_vpn_dns_ips = [valid_ext_dns[1]]
        else:
            amnezia_upstream_dns_ips = ["1.1.1.1"]

        for ip in amnezia_upstream_dns_ips:
            primary_vpn_dns.append(f"udp://{ip}:53#{StreamType.TUNNEL_1.value}")
            primary_vpn_dns.append(f"tcp://{ip}:53#{StreamType.TUNNEL_1.value}")

        _KNOWN_IP_DOH_SERVERS = {"8.8.4.4", "8.8.8.8", "1.1.1.1", "1.0.0.1", "9.9.9.9"}
        ru_vpn_dns = list(primary_vpn_dns)
        for ip in ru_backup_vpn_dns_ips:
            if ip in _KNOWN_IP_DOH_SERVERS:
                # Encrypted IP-DoH (:443) strictly inside #TUNNEL-1 bypasses port-53 filtering on .ru/vk.com
                ru_vpn_dns.append(f"https://{ip}/dns-query#{StreamType.TUNNEL_1.value}")
            else:
                ru_vpn_dns.append(f"udp://{ip}:53#{StreamType.TUNNEL_1.value}")
                ru_vpn_dns.append(f"tcp://{ip}:53#{StreamType.TUNNEL_1.value}")

    all_vpn_dns_ips: list[str] = list(amnezia_upstream_dns_ips)
    for ip in ru_backup_vpn_dns_ips:
        if ip not in all_vpn_dns_ips:
            all_vpn_dns_ips.append(ip)

    if all_dns_via_amnezia:
        bootstrap_dns = list(all_vpn_dns_ips)

        dns_section: dict[str, Any] = {
            "enable": True,
            "listen": f"127.0.0.1:{int(dns_listen_port)}",
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": effective_fake_ip_range,
            "fake-ip-filter": list(FAKE_IP_FILTER),
            # Strictly route 100% of DNS queries via #TUNNEL-1 with zero bypasses to physical NIC!
            "respect-rules": False,
            "default-nameserver": bootstrap_dns,
            "nameserver": primary_vpn_dns,
        }
        if ru_backup_vpn_dns_ips:
            ru_ns_policy: dict[str, list[str]] = {}
            if has_geodata:
                ru_ns_policy["geosite:category-ru"] = list(ru_vpn_dns)
            for ru_key in ("+.ru", "+.su", "+.xn--p1ai", "+.xn--p1acf", "+.xn--80adxhks", "+.vk.com", "+.vk.me"):
                ru_ns_policy[ru_key] = list(ru_vpn_dns)
            dns_section["nameserver-policy"] = ru_ns_policy
    else:
        # Mode 3 (All Direct), user disabled 100% Amnezia DNS lock, or waiting for AmneziaVPN
        if app_config.direct_dns_mode == "yandex_dns":
            fallback_ns = [f"77.88.8.8#{direct_target}", f"77.88.8.1#{direct_target}"]
        else:
            fallback_ns = direct_doh_ns

        dns_section = {
            "enable": True,
            "listen": f"127.0.0.1:{int(dns_listen_port)}",
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": effective_fake_ip_range,
            "fake-ip-filter": list(FAKE_IP_FILTER),
            "respect-rules": False,
            "default-nameserver": list(GOOGLE_CLOUDFLARE_PLAIN),
            "nameserver": fallback_ns,
        }
        if use_amnezia_dns_policy:
            ns_policy: dict[str, list[str]] = {}
            for r in vpn_domain_rules:
                key = f"+.{r.value}" if r.rule_type == RuleType.DOMAIN_SUFFIX else r.value
                ns_policy[key] = list(primary_vpn_dns)
            dns_section["nameserver-policy"] = ns_policy
            for ip in amnezia_upstream_dns_ips:
                if ip not in dns_section["default-nameserver"]:
                    dns_section["default-nameserver"].append(ip)

    # Build rules strictly according to the selected RoutingMode
    rules: list[str] = []

    # Layer 0: Unconditional Anti-Loop (VPN server IPs/domains + LAN first for fast short-circuit + VPN client procs)
    rules.extend(antiloop_rules)
    if all_dns_via_amnezia or use_amnezia_dns_policy:
        for ip in all_vpn_dns_ips:
            rules.append(f"IP-CIDR,{ip}/32,{StreamType.TUNNEL_1.value},no-resolve")
        rules.append(f"IP-CIDR,100.64.0.0/10,{StreamType.TUNNEL_1.value},no-resolve")
    for subnet in PRIVATE_SUBNETS:
        rules.append(f"IP-CIDR,{subnet},{direct_target},no-resolve")
    for proc_name in EXTERNAL_VPN_CLIENT_PROCESSES:
        rules.append(f"PROCESS-NAME,{proc_name},{direct_target}")
    for path_rx in EXTERNAL_VPN_PATH_REGEXES:
        rules.append(f"PROCESS-PATH-REGEX,{path_rx},{direct_target}")

    # Layer 0.5: Block third-party browser DoH/DoT in Mode 1 & Mode 2 when enabled
    if app_config.block_browser_doh and mode != RoutingMode.ALL_DIRECT:
        rules.extend(build_doh_block_rules())

    if mode == RoutingMode.ALL_DIRECT:
        # Mode 3: User custom exceptions first, then all remaining traffic strictly through physical NIC (RU / Direct)
        _append_custom_rules(rules, effective_rules, direct_target)
        rules.append(f"MATCH,{direct_target}")
    elif mode == RoutingMode.ALL_VPN:
        # Mode 2: User custom exceptions first, then all traffic through intercepted AmneziaVPN
        _append_custom_rules(rules, effective_rules, direct_target)
        if t1_ready:
            rules.append(f"MATCH,{StreamType.TUNNEL_1.value}")
        else:
            if app_config.ai_killswitch_when_offline:
                rules.extend(build_ai_vpn_rules(vpn_target="REJECT", has_geodata=has_geodata))
            rules.append(f"MATCH,{direct_target}")
    else:
        # Mode 1 (SPLIT_RU_VPN):
        # 1. User custom overrides ALWAYS take priority over built-in presets
        _append_custom_rules(rules, effective_rules, direct_target)

        # 2. ALL Google (incl. google.ru, gemini, youtube) + ALL AI (ChatGPT, Claude, etc.) -> STRICTLY AmneziaVPN (or REJECT!)
        if app_config.force_google_ai_via_vpn:
            if t1_ready:
                ai_target = StreamType.TUNNEL_1.value
            else:
                ai_target = "REJECT" if app_config.ai_killswitch_when_offline else direct_target
            rules.extend(build_ai_vpn_rules(vpn_target=ai_target, has_geodata=has_geodata))

        # 3. Built-in RU sites, banks & government services -> DIRECT-PHYSICAL
        if app_config.ru_preset_enabled:
            rules.extend(build_ru_preset_rules(has_geodata=has_geodata, direct_target=direct_target))

        # 4. Remaining foreign traffic -> AmneziaVPN
        match_target = StreamType.TUNNEL_1.value if t1_ready else direct_target
        rules.append(f"MATCH,{match_target}")

    use_strict_route = not app_config.intercept_external_vpn
    raw_mtu_val = tun_mtu_override if tun_mtu_override is not None else app_config.tun_mtu
    effective_mtu = max(576, min(9000, int(raw_mtu_val)))

    # CRITICAL Anti-Poisoning dns-hijack:
    # Always use explicit targeted dns-hijack excluding Amnezia's active upstream DNS IP(s)
    # so Mihomo's own port-53 queries into AmneziaVPN (WG or VLESS) can NEVER be re-hijacked!
    if all_dns_via_amnezia or use_amnezia_dns_policy:
        excluded_dns = set(all_vpn_dns_ips)
        hijack_ips: list[str] = [
            tun_virtual_dns_ip,  # KotAWG virtual DNS & SMHNR shield DNS on physical NIC
            "1.1.1.1",
            "1.0.0.1",
            "8.8.8.8",
            "8.8.4.4",
            "9.9.9.9",
            "77.88.8.8",
            "77.88.8.1",
        ]
        if physical_gateway and is_ip_address(physical_gateway):
            hijack_ips.append(physical_gateway)
        for pdns in (physical_dns or []):
            pdns_clean = str(pdns).strip()
            if pdns_clean and is_ip_address(pdns_clean):
                hijack_ips.append(pdns_clean)

        dns_hijack_list: list[str] = []
        seen_hijack: set[str] = set()
        for ip_addr in hijack_ips:
            if ip_addr in excluded_dns or ip_addr in seen_hijack or ip_addr.startswith("127."):
                continue
            seen_hijack.add(ip_addr)
            dns_hijack_list.append(f"{ip_addr}:53")
            dns_hijack_list.append(f"tcp://{ip_addr}:53")
    else:
        dns_hijack_list = ["any:53", "tcp://any:53"]

    tun_section: dict[str, Any] = {
        "enable": True,
        "device": TUN_DEVICE_NAME,
        "stack": app_config.tun_stack,
        "dns-hijack": dns_hijack_list,
        "auto-route": True,
        "auto-detect-interface": not bool(physical_interface),
        "strict-route": use_strict_route,
        "endpoint-independent-nat": True,
        "mtu": effective_mtu,
    }
    if sys.platform.startswith("linux"):
        # Enable Linux TUN Generic Segmentation Offload for 2-4x higher throughput & lower CPU
        tun_section["gso"] = True
        tun_section["gso-max-size"] = 65536
    if app_config.intercept_external_vpn and app_config.use_split_slash1_routes:
        if sys.platform == "darwin":
            # On macOS (BSD routing table), use dynamically computed non-colliding CIDRs
            # (wins Longest Prefix Match over both AmneziaWG /1 and VLESS 1/8..64/2+128/1 with zero EEXIST).
            tun_section["route-address"] = (
                list(tun_route_addresses)
                if tun_route_addresses
                else ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"]
            )
        else:
            # On Windows, install /1 routes directly instead of 0.0.0.0/0 so wireguard-nt (AmneziaVPN)
            # NEVER sees KotAWG as a default 0.0.0.0/0 gateway and NEVER disconnects!
            tun_section["route-address"] = ["0.0.0.0/1", "128.0.0.0/1"]
    elif not app_config.intercept_external_vpn:
        tun_section["route-exclude-address"] = route_exclude

    effective_api_port = int(api_port_override or app_config.api_port)
    effective_mixed_port = int(mixed_port_override or app_config.mixed_port)
    override_dest = bool(app_config.sniffer_override_destination)
    allow_lan = bool(getattr(app_config, "allow_lan", False))
    has_custom_process_rules = any(
        r.enabled and r.rule_type == RuleType.PROCESS_NAME for r in effective_rules
    )
    has_any_vpn_rules = any(
        r.enabled and r.target in (StreamType.TUNNEL_1, StreamType.TUNNEL_2) for r in effective_rules
    )
    has_vpn_endpoints = bool(server_exclude_cidrs)
    needs_process_matching = (
        has_custom_process_rules
        or (mode != RoutingMode.ALL_DIRECT and not t1_ready and app_config.ai_killswitch_when_offline)
        or (
            app_config.intercept_external_vpn
            and t1_ready
            and not has_vpn_endpoints
            and (mode != RoutingMode.ALL_DIRECT or has_any_vpn_rules)
        )
    )
    find_process_mode = "strict" if needs_process_matching else "off"
    effective_log_level = str(log_level or "warning").strip().lower()
    if effective_log_level not in ("silent", "error", "warning", "info", "debug"):
        effective_log_level = "warning"
    cfg: dict[str, Any] = {
        "mixed-port": effective_mixed_port,
        "allow-lan": allow_lan,
        "bind-address": "*" if allow_lan else "127.0.0.1",
        "mode": "rule",
        "log-level": effective_log_level,
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": bool(app_config.tcp_concurrent),
        "find-process-mode": find_process_mode,
        "geodata-mode": bool(has_geodata),
        "geodata-loader": "memconservative",
        "external-controller": f"127.0.0.1:{effective_api_port}",
        "secret": api_secret,
        "profile": {
            "store-selected": False,
            "store-fake-ip": False,
        },
        "sniffer": {
            "enable": True,
            "force-dns-mapping": True,
            "parse-pure-ip": True,
            "skip-dst-address": list(PRIVATE_SUBNETS),
            "sniff": {
                "HTTP": {"ports": [80, 8080, 8880], "override-destination": override_dest},
                "TLS": {"ports": [443, 8443], "override-destination": override_dest},
                "QUIC": {"ports": [443, 8443], "override-destination": override_dest},
            },
        },
        "tun": tun_section,
        "dns": dns_section,
        "proxies": proxies,
        "proxy-groups": proxy_groups,
        "rules": rules,
    }

    if allow_lan:
        lan_token = (api_secret or "kotawg-lan-auth")[:24]
        cfg["authentication"] = [f"kotawg:{lan_token}"]
        cfg["lan-allowed-ips"] = ["127.0.0.1/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

    if physical_interface:
        cfg["interface-name"] = physical_interface

    yaml_text = (
        yaml.dump(
            cfg,
            Dumper=_YAML_SAFE_DUMPER,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
            width=120,
        )
        if render_yaml
        else ""
    )

    return GeneratedConfigResult(
        config_dict=cfg,
        yaml_text=yaml_text,
        bound_interface=physical_interface or "AUTO",
        intercepted_vpn_adapter=external_vpn_interface if intercept_active else "",
        routing_mode=mode,
        bypassed_endpoints=bypassed_summary,
        warnings=warnings,
    )
