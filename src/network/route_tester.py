"""Route diagnostics engine: evaluates queries directly against the real generated Mihomo ruleset."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

from config_builder.generator import (
    DIRECT_PHYSICAL_PROXY_NAME,
    TUN_DEVICE_NAME,
    generate_mihomo_config,
)
from config_builder.models import AppConfig, RoutingMode, StreamType
from utils.formatting import is_ip_address, sanitize_domain
from utils.i18n import get_language


@dataclass
class RouteTestResult:
    """Result of evaluating a domain, IP, or executable against the active Mihomo routing table."""

    query: str
    normalized_query: str
    target_stream: StreamType
    matched_rule: str
    layer_name: str
    egress_interface: str
    egress_node: str
    dns_resolver: str
    resolved_ips: list[str]
    notes: str = ""
    is_rejected: bool = False


def _domain_matches_suffix(domain: str, suffix: str) -> bool:
    d = domain.lower().rstrip(".")
    s = suffix.lower().rstrip(".")
    return d == s or d.endswith(f".{s}")


def _ip_in_cidr(ip_str: str, cidr_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        net_obj = ipaddress.ip_network(cidr_str, strict=False)
        return ip_obj in net_obj
    except ValueError:
        return False


def _resolve_ips_quick(domain: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain, None, family=socket.AF_INET)
        seen: list[str] = []
        for info in infos:
            addr = str(info[4][0])
            if addr not in seen:
                seen.append(addr)
        return seen[:4]
    except OSError:
        return []


def _describe_layer(rule_type: str, target_raw: str, mode: RoutingMode, en: bool) -> str:
    if target_raw == "REJECT":
        if rule_type in ("DOMAIN", "DST-PORT"):
            return "Anti-Leak — Browser DoH/DoT Blocked (REJECT)" if en else "Защита от утечек — Блокировка стороннего DoH/DoT (REJECT)"
        return "AI Kill-Switch — Blocked while AmneziaVPN is offline (REJECT)" if en else "AI Kill-Switch — Заблокировано, пока AmneziaVPN выключена (REJECT)"
    if rule_type in ("PROCESS-PATH-REGEX",):
        return "Layer 0 — Anti-Loop (VPN Client Path)" if en else "Слой 0 — Anti-Loop (Путь процесса VPN-клиента)"
    if mode == RoutingMode.ALL_DIRECT and rule_type == "MATCH":
        return "Mode 3 — All Direct (RU)" if en else "Режим 3 — Всё через RU-трафик (напрямую)"
    if mode == RoutingMode.ALL_VPN and rule_type == "MATCH":
        return "Mode 2 — All via AmneziaVPN" if en else "Режим 2 — Всё через AmneziaVPN"
    if rule_type == "MATCH":
        return "Mode 1 — Foreign Traffic (default rule)" if en else "Режим 1 — Зарубежный трафик (правило по умолчанию)"
    return f"Mihomo Rule ({rule_type})" if en else f"Правило ядра Mihomo ({rule_type})"


def test_route(
    raw_query: str,
    app_config: AppConfig,
    physical_interface: str,
    gateway_running: bool = False,
    external_vpn_interface: str = "",
    resolve_dns: bool = False,
    external_vpn_host_cidrs: Optional[list[str]] = None,
    external_vpn_dns: Optional[list[str]] = None,
    has_geodata: bool = True,
) -> RouteTestResult:
    """Evaluate how KotAWG routes a domain, IP[:port], or Windows process (.exe) using the real config generator."""
    en = get_language() == "en"
    cleaned = raw_query.strip()
    if not cleaned:
        import sys
        app_ext = (
            ".app"
            if sys.platform == "darwin"
            else ("process" if sys.platform.startswith("linux") else ".exe")
        )
        raise ValueError(
            f"Enter a domain, IP address, or application ({app_ext})"
            if en
            else f"Введите домен, IP-адрес или имя программы ({app_ext})"
        )

    # Extract optional :port if user pasted host:port (e.g. dns.google:853 or 8.8.8.8:853)
    explicit_port: Optional[int] = None
    is_path_or_app = (
        cleaned.lower().endswith((".exe", ".app"))
        or ("\\" in cleaned)
        or (cleaned.startswith("/") and "://" not in cleaned)
    )
    query_core = cleaned
    if not is_path_or_app:
        if "://" in cleaned:
            parsed_url = urlparse(cleaned)
            if parsed_url.hostname:
                try:
                    explicit_port = parsed_url.port
                except ValueError:
                    explicit_port = None
                query_core = parsed_url.hostname.strip()
        elif not cleaned.startswith("[") and cleaned.count(":") == 1:
            host_part, port_part = cleaned.rsplit(":", 1)
            if port_part.isdigit():
                explicit_port = int(port_part)
                query_core = host_part.strip()

    # Detect bare macOS/Unix process name (no dots, no scheme, not IP) OR known dotted macOS XPC process
    # (e.g. com.apple.WebKit.Networking) matching an active PROCESS-NAME rule.
    is_known_dotted_proc = False
    if "." in query_core and "://" not in query_core and not is_ip_address(query_core):
        q_low = query_core.lower()
        is_known_dotted_proc = q_low.startswith("com.apple.") or any(
            q_low == r.value.lower()
            for r in app_config.effective_rules
            if r.enabled and r.rule_type.value == "PROCESS-NAME"
        )
    is_bare_process = (
        not is_path_or_app
        and "://" not in query_core
        and "." not in query_core
        and ":" not in query_core
        and not is_ip_address(query_core)
    )
    is_exe = is_path_or_app or is_bare_process or is_known_dotted_proc or query_core.lower().endswith(".exe")
    is_ip = not is_exe and is_ip_address(query_core)
    full_path_query = cleaned if ("\\" in cleaned or "/" in cleaned) else ""
    resolved_ips: list[str] = []

    if is_exe:
        from utils.formatting import normalize_process_name

        normalized = normalize_process_name(query_core)
    elif is_ip:
        normalized = query_core.strip("[]")
        resolved_ips = [normalized]
    else:
        normalized = sanitize_domain(query_core)
        has_custom_cidr = any(r.enabled and r.rule_type.value == "IP-CIDR" for r in app_config.effective_rules)
        if resolve_dns or has_custom_cidr:
            resolved_ips = _resolve_ips_quick(normalized)

    # Generate the exact runtime config Mihomo uses — single source of truth (skip YAML dump for speed)!
    gen = generate_mihomo_config(
        app_config=app_config,
        physical_interface=physical_interface,
        api_secret="route-test",
        has_geodata=has_geodata,
        external_vpn_interface=external_vpn_interface,
        external_vpn_host_cidrs=external_vpn_host_cidrs,
        external_vpn_dns=external_vpn_dns,
        render_yaml=False,
    )
    cfg_dict = gen.config_dict
    rules_list: list[str] = cfg_dict.get("rules") or []
    dns_nameservers: list[str] = (cfg_dict.get("dns") or {}).get("nameserver") or []
    dns_summary = ", ".join(dns_nameservers) if dns_nameservers else "Fake-IP DNS"

    t1 = app_config.tunnel_1
    t2 = app_config.tunnel_2
    t1_via_external = app_config.intercept_external_vpn and bool(external_vpn_interface)

    def _build_result(raw_target: str, matched_rule: str, rule_type: str) -> RouteTestResult:
        notes_parts: list[str] = []
        rejected = raw_target.upper() == "REJECT"

        if rejected:
            effective_stream = StreamType.DIRECT
        elif raw_target in (DIRECT_PHYSICAL_PROXY_NAME, "DIRECT", StreamType.DIRECT.value):
            effective_stream = StreamType.DIRECT
        elif raw_target == StreamType.TUNNEL_2.value:
            if t2 is None:
                effective_stream = StreamType.DIRECT
                notes_parts.append(
                    "Tunnel 2 is not configured → fallback DIRECT."
                    if en
                    else "Туннель 2 не настроен → fallback DIRECT."
                )
            else:
                effective_stream = StreamType.TUNNEL_2
        else:
            # TUNNEL-1
            if not t1_via_external and (app_config.intercept_external_vpn or t1 is None):
                effective_stream = StreamType.DIRECT
                notes_parts.append(
                    "AmneziaVPN is currently offline → fallback DIRECT."
                    if en
                    else "Внешний VPN (AmneziaVPN) сейчас не запущен → fallback DIRECT."
                )
            else:
                effective_stream = StreamType.TUNNEL_1

        phys = physical_interface or ("Auto (physical adapter)" if en else "Авто (физический адаптер)")
        if rejected:
            egress_if = "REJECT (blocked by KotAWG)" if en else "REJECT (соединение заблокировано шлюзом)"
            egress_node = "REJECT — Blocked (Zero-Leak Guard)" if en else "REJECT — Заблокировано (защита от утечек)"
        elif effective_stream == StreamType.DIRECT:
            egress_if = (
                f"{phys} (direct, bypassing AmneziaVPN & TUN)"
                if en
                else f"{phys} (напрямую, мимо AmneziaVPN и TUN)"
            )
            egress_node = "DIRECT-PHYSICAL (Direct Internet)" if en else "DIRECT-PHYSICAL (Прямой интернет)"
        elif effective_stream == StreamType.TUNNEL_1:
            if t1_via_external:
                egress_if = f"{TUN_DEVICE_NAME} → {external_vpn_interface}"
                egress_node = (
                    f"TUNNEL-1: Intercepted VPN ({external_vpn_interface})"
                    if en
                    else f"TUNNEL-1: Перехваченный внешний VPN ({external_vpn_interface})"
                )
            else:
                assert t1 is not None
                egress_if = f"{TUN_DEVICE_NAME} → {phys}"
                egress_node = f"TUNNEL-1: {t1.name} ({t1.protocol.upper()} @ {t1.server}:{t1.port})"
        else:
            assert t2 is not None
            egress_if = f"{TUN_DEVICE_NAME} → {phys}"
            egress_node = f"TUNNEL-2: {t2.name} ({t2.protocol.upper()} @ {t2.server}:{t2.port})"

        if not gateway_running:
            notes_parts.append(
                "Gateway is currently stopped (showing calculated route)."
                if en
                else "Шлюз сейчас остановлен (показан расчётный маршрут)."
            )

        return RouteTestResult(
            query=raw_query,
            normalized_query=normalized,
            target_stream=effective_stream,
            matched_rule=matched_rule,
            layer_name=_describe_layer(rule_type, raw_target, app_config.routing_mode, en),
            egress_interface=egress_if,
            egress_node=egress_node,
            dns_resolver=dns_summary,
            resolved_ips=resolved_ips,
            notes=" ".join(notes_parts),
            is_rejected=rejected,
        )

    # Walk the exact generated Mihomo rules top-to-bottom
    for rule_str in rules_list:
        parts = [p.strip() for p in rule_str.split(",")]
        if not parts:
            continue
        rtype = parts[0].upper()

        if rtype == "MATCH" and len(parts) >= 2:
            return _build_result(parts[1], rule_str, rtype)

        if len(parts) < 3:
            continue
        rval, rtarget = parts[1], parts[2]

        if rtype == "DOMAIN" and not is_ip and not is_exe:
            if normalized == rval.lower().rstrip("."):
                return _build_result(rtarget, rule_str, rtype)

        elif rtype == "DOMAIN-SUFFIX" and not is_ip and not is_exe:
            if _domain_matches_suffix(normalized, rval):
                return _build_result(rtarget, rule_str, rtype)

        elif rtype == "PROCESS-NAME" and is_exe:
            if normalized.lower() == rval.lower():
                return _build_result(rtarget, rule_str, rtype)

        elif rtype == "PROCESS-PATH-REGEX" and is_exe and full_path_query:
            try:
                if re.search(rval, full_path_query):
                    return _build_result(rtarget, rule_str, rtype)
            except re.error:
                continue

        elif rtype in ("IP-CIDR", "IP-CIDR6") and not is_exe:
            check_ips = [normalized] if is_ip else resolved_ips
            for candidate_ip in check_ips:
                if _ip_in_cidr(candidate_ip, rval):
                    return _build_result(rtarget, rule_str, rtype)

        elif rtype == "DST-PORT" and explicit_port is not None:
            if "-" in rval:
                p_lo, p_hi = rval.split("-", 1)
                if p_lo.isdigit() and p_hi.isdigit() and int(p_lo) <= explicit_port <= int(p_hi):
                    return _build_result(rtarget, rule_str, rtype)
            elif rval.isdigit() and int(rval) == explicit_port:
                return _build_result(rtarget, rule_str, rtype)

        elif rtype == "GEOSITE" and not is_ip and not is_exe:
            cat = rval.lower()
            if cat == "google" and (
                _domain_matches_suffix(normalized, "google.com")
                or _domain_matches_suffix(normalized, "youtube.com")
            ):
                return _build_result(rtarget, rule_str, rtype)
            if cat == "openai" and (
                _domain_matches_suffix(normalized, "openai.com")
                or _domain_matches_suffix(normalized, "chatgpt.com")
            ):
                return _build_result(rtarget, rule_str, rtype)
            if cat == "anthropic" and (
                _domain_matches_suffix(normalized, "anthropic.com")
                or _domain_matches_suffix(normalized, "claude.ai")
            ):
                return _build_result(rtarget, rule_str, rtype)
            if cat == "category-ru" and (
                normalized.endswith(".ru")
                or normalized.endswith(".su")
                or normalized.endswith(".xn--p1ai")
                or normalized.endswith(".рф")
            ):
                return _build_result(rtarget, rule_str, rtype)

    return _build_result(DIRECT_PHYSICAL_PROXY_NAME, f"MATCH,{DIRECT_PHYSICAL_PROXY_NAME}", "MATCH")
