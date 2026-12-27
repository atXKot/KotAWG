"""Data models for KotAWG 3-mode routing, rules, and application configuration."""

from __future__ import annotations

import sys
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from utils.formatting import is_cidr, is_ip_address, normalize_cidr, normalize_process_name, sanitize_domain


def _safe_int(val: Any, default: int, min_val: Optional[int] = None, max_val: Optional[int] = None) -> int:
    try:
        res = int(val)
    except (TypeError, ValueError):
        res = default
    if min_val is not None:
        res = max(min_val, res)
    if max_val is not None:
        res = min(max_val, res)
    return res


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default

DEFAULT_GEOIP_URL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat"
DEFAULT_GEOSITE_URL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
DEFAULT_MIHOMO_REPO = "MetaCubeX/mihomo"
MAX_ROUTING_LISTS = 10
MAX_LIST_ENTRIES = 100


class RoutingMode(str, Enum):
    """Three core operating modes for KotAWG."""

    SPLIT_RU_VPN = "SPLIT_RU_VPN"  # Режим 1: RU -> физ. адаптер, зарубежный -> AmneziaVPN
    ALL_VPN = "ALL_VPN"            # Режим 2: Всё через AmneziaVPN (кроме LAN и Anti-Loop)
    ALL_DIRECT = "ALL_DIRECT"      # Режим 3: Всё через физический адаптер (мимо AmneziaVPN)

    @property
    def title_ru(self) -> str:
        return {
            RoutingMode.SPLIT_RU_VPN: "AmneziaVPN + RU",
            RoutingMode.ALL_VPN: "AmneziaVPN + маршруты",
            RoutingMode.ALL_DIRECT: "RU + маршруты",
        }[self]

    @property
    def short_label_ru(self) -> str:
        return {
            RoutingMode.SPLIT_RU_VPN: "AmneziaVPN + RU",
            RoutingMode.ALL_VPN: "AmneziaVPN + маршруты",
            RoutingMode.ALL_DIRECT: "RU + маршруты",
        }[self]

    @property
    def short_label_en(self) -> str:
        return {
            RoutingMode.SPLIT_RU_VPN: "AmneziaVPN + RU",
            RoutingMode.ALL_VPN: "AmneziaVPN + routes",
            RoutingMode.ALL_DIRECT: "RU + routes",
        }[self]


class StreamType(str, Enum):
    """Traffic streams managed by KotAWG."""

    DIRECT = "DIRECT"
    TUNNEL_1 = "TUNNEL-1"
    TUNNEL_2 = "TUNNEL-2"

    @property
    def label_ru(self) -> str:
        return {
            StreamType.DIRECT: "Прямо (RU)",
            StreamType.TUNNEL_1: "Через VPN",
            StreamType.TUNNEL_2: "Туннель 2",
        }[self]


class RuleType(str, Enum):
    """Supported flat rule types (strictly no wildcard '*')."""

    DOMAIN_SUFFIX = "DOMAIN-SUFFIX"
    DOMAIN = "DOMAIN"
    IP_CIDR = "IP-CIDR"
    PROCESS_NAME = "PROCESS-NAME"

    @property
    def label_ru(self) -> str:
        app_ext = (
            ".app"
            if sys.platform == "darwin"
            else ("процесс" if sys.platform.startswith("linux") else ".exe")
        )
        return {
            RuleType.DOMAIN_SUFFIX: "Домен + поддомены",
            RuleType.DOMAIN: "Точный домен",
            RuleType.IP_CIDR: "IP / Подсеть",
            RuleType.PROCESS_NAME: f"Программа ({app_ext})",
        }[self]

    @property
    def label_en(self) -> str:
        app_ext = (
            ".app"
            if sys.platform == "darwin"
            else ("process" if sys.platform.startswith("linux") else ".exe")
        )
        return {
            RuleType.DOMAIN_SUFFIX: "Domain + subdomains",
            RuleType.DOMAIN: "Exact domain",
            RuleType.IP_CIDR: "IP / Subnet",
            RuleType.PROCESS_NAME: f"Application ({app_ext})",
        }[self]


@dataclass
class TunnelProfile:
    """Normalized proxy profile (kept for backwards compatibility and tests)."""

    name: str
    protocol: str
    server: str
    port: int
    raw_proxy: dict[str, Any]
    source_format: str = "uri"
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "protocol": self.protocol,
            "server": self.server,
            "port": self.port,
            "raw_proxy": self.raw_proxy,
            "source_format": self.source_format,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TunnelProfile":
        return cls(
            id=data.get("id", uuid.uuid4().hex[:12]),
            name=str(data.get("name", "Unnamed")),
            protocol=str(data.get("protocol", "unknown")),
            server=str(data.get("server", "")),
            port=_safe_int(data.get("port", 0), 0, min_val=0, max_val=65535),
            raw_proxy=dict(data.get("raw_proxy", {})),
            source_format=str(data.get("source_format", "uri")),
        )


@dataclass
class RoutingRule:
    """Optional custom override rule assigning a domain, CIDR, or .exe to DIRECT or VPN."""

    rule_type: RuleType
    value: str
    target: StreamType
    enabled: bool = True
    comment: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])

    def __post_init__(self) -> None:
        if not isinstance(self.rule_type, RuleType):
            self.rule_type = RuleType(str(self.rule_type))
        if not isinstance(self.target, StreamType):
            self.target = StreamType(str(self.target))
        self.value = str(self.value).strip()
        if not self.value or any(ch in self.value for ch in (",", "\r", "\n", "\x00")):
            raise ValueError(f"Invalid routing rule value: {self.value!r}")

    def to_mihomo_rule(self) -> str:
        if self.rule_type == RuleType.IP_CIDR:
            prefix = "IP-CIDR6" if ":" in self.value else "IP-CIDR"
            return f"{prefix},{self.value},{self.target.value},no-resolve"
        return f"{self.rule_type.value},{self.value},{self.target.value}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule_type": self.rule_type.value,
            "value": self.value,
            "target": self.target.value,
            "enabled": self.enabled,
            "comment": self.comment,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RoutingRule":
        rt = RuleType(data["rule_type"])
        raw_val = str(data["value"]).strip()
        if any(ch in raw_val for ch in (",", "\r", "\n")):
            raise ValueError(f"Invalid characters in routing rule: {raw_val!r}")
        if rt in (RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX):
            clean_val = sanitize_domain(raw_val)
        elif rt == RuleType.IP_CIDR:
            clean_val = normalize_cidr(raw_val)
        else:
            clean_val = normalize_process_name(raw_val)
        if any(ch in clean_val for ch in (",", "\r", "\n")):
            raise ValueError(f"Normalized rule value contains delimiters: {clean_val!r}")
        return cls(
            id=str(data.get("id") or uuid.uuid4().hex[:10]),
            rule_type=rt,
            value=clean_val,
            target=StreamType(data["target"]),
            enabled=bool(data.get("enabled", True)),
            comment=str(data.get("comment", "")),
        )


def _classify_list_entry(raw: str) -> tuple[RuleType, str]:
    """Classify a single domain, IP/CIDR, or process entry and normalize it."""
    text = raw.split("#", 1)[0].strip()
    if not text:
        raise ValueError("empty")
    if text.lower().startswith("app:"):
        return RuleType.PROCESS_NAME, normalize_process_name(text[4:])
    if is_ip_address(text) or is_cidr(text):
        return RuleType.IP_CIDR, normalize_cidr(text)
    if text.lower().endswith((".exe", ".app")):
        return RuleType.PROCESS_NAME, normalize_process_name(text)
    if "." not in text and "/" not in text and ":" not in text and " " not in text:
        return RuleType.PROCESS_NAME, normalize_process_name(text)
    return RuleType.DOMAIN_SUFFIX, sanitize_domain(text)


def parse_routing_list_entries(lines: list[str]) -> tuple[list[str], int, int, list[str]]:
    """Parse multiline domain/IP/app entries into deduplicated normalized strings plus counts."""
    normalized: list[str] = []
    seen: set[str] = set()
    domain_count = 0
    ip_count = 0
    invalid: list[str] = []

    for raw in lines:
        stripped = raw.split("#", 1)[0].strip()
        if not stripped:
            continue
        try:
            rt, clean = _classify_list_entry(stripped)
        except ValueError:
            invalid.append(stripped)
            continue
        # Preserve macOS app names with spaces or dots (e.g. "Google Chrome.app" -> "app:Google Chrome")
        # so they survive serialization round-trips without being misclassified as invalid domains!
        stored = clean
        if rt == RuleType.PROCESS_NAME and not clean.lower().endswith(".exe") and (" " in clean or "." in clean):
            stored = f"app:{clean}"
        key = f"{rt.value}:{clean.lower()}"
        if key in seen:
            continue
        seen.add(key)
        normalized.append(stored)
        if rt == RuleType.IP_CIDR:
            ip_count += 1
        elif rt in (RuleType.DOMAIN, RuleType.DOMAIN_SUFFIX):
            domain_count += 1
    return normalized, domain_count, ip_count, invalid


@dataclass
class RoutingList:
    """Named bulk routing list containing domains and IP/CIDR entries."""

    name: str
    entries: list[str] = field(default_factory=list)
    target: StreamType = StreamType.TUNNEL_1
    enabled: bool = True
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])

    def __post_init__(self) -> None:
        if not isinstance(self.target, StreamType):
            self.target = StreamType(str(self.target))

    def counts(self) -> tuple[int, int]:
        """Return (domain_count, ip_count) for valid entries in this list (cached by entries tuple)."""
        domains, ips, _apps = self.counts_with_apps()
        return domains, ips

    def counts_with_apps(self) -> tuple[int, int, int]:
        """Return (domain_count, ip_count, app_count) for valid entries in this list (cached by entries tuple)."""
        key = tuple(self.entries)
        cached_key = getattr(self, "_counts_cache_key", None)
        if cached_key == key:
            return getattr(self, "_counts_cache_val")
        normalized, domains, ips, _ = parse_routing_list_entries(self.entries)
        apps = max(0, len(normalized) - domains - ips)
        self._counts_cache_key = key
        self._counts_cache_val = (domains, ips, apps)
        return domains, ips, apps

    def to_routing_rules(self) -> list[RoutingRule]:
        """Expand this list into individual RoutingRule objects for Mihomo config generation."""
        if not self.enabled:
            return []
        result: list[RoutingRule] = []
        for entry in self.entries:
            try:
                rt, clean = _classify_list_entry(entry)
            except ValueError:
                continue
            result.append(
                RoutingRule(
                    rule_type=rt,
                    value=clean,
                    target=self.target,
                    enabled=True,
                    id=f"{self.id}_{len(result)}",
                )
            )
        return result

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "entries": list(self.entries),
            "target": self.target.value,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RoutingList":
        raw_entries = [str(e) for e in (data.get("entries") or []) if str(e).strip()]
        normalized, _, _, _ = parse_routing_list_entries(raw_entries)
        normalized = normalized[:MAX_LIST_ENTRIES]
        return cls(
            id=str(data.get("id") or uuid.uuid4().hex[:10]),
            name=str(data.get("name") or "Список").strip() or "Список",
            entries=normalized,
            target=StreamType(data.get("target", StreamType.TUNNEL_1.value)),
            enabled=bool(data.get("enabled", True)),
        )


@dataclass
class AppConfig:
    """Persistent configuration state of KotAWG."""

    routing_mode: RoutingMode = RoutingMode.SPLIT_RU_VPN
    tunnel_1_id: Optional[str] = None
    tunnel_2_id: Optional[str] = None
    profiles: list[TunnelProfile] = field(default_factory=list)
    rules: list[RoutingRule] = field(default_factory=list)
    routing_lists: list[RoutingList] = field(default_factory=list)
    default_stream: StreamType = StreamType.TUNNEL_1
    ru_preset_enabled: bool = True
    selected_interface: str = "AUTO"
    intercept_external_vpn: bool = True
    external_vpn_adapter: str = "AUTO"
    auto_intercept_on_connect: bool = False
    direct_dns_mode: str = "google_cloudflare"  # yandex_dns | google_cloudflare
    api_port: int = 9090
    mixed_port: int = 7897
    tun_mtu: int = 1500
    tun_mtu_user_set: bool = False
    auto_mtu: bool = True
    tun_stack: str = "mixed"
    theme: str = "dark"
    language: str = "ru"
    sidebar_collapsed: bool = False
    # Advanced YAML / routing / anti-leak settings (all editable in Settings UI)
    fake_ip_range: str = "198.19.0.1/16"
    all_dns_via_amnezia: bool = True
    block_browser_doh: bool = True
    force_google_ai_via_vpn: bool = True
    ai_killswitch_when_offline: bool = True
    sniffer_override_destination: bool = True
    smhnr_dns_shield: bool = True
    enforce_strong_host: bool = True
    use_split_slash1_routes: bool = True
    tcp_concurrent: bool = True
    allow_lan: bool = False
    geoip_url: str = DEFAULT_GEOIP_URL
    geosite_url: str = DEFAULT_GEOSITE_URL
    last_core_check_ts: float = 0.0
    last_geo_check_ts: float = 0.0
    last_app_update_check_ts: float = 0.0
    dismissed_app_update_tag: str = ""

    def get_profile(self, profile_id: Optional[str]) -> Optional[TunnelProfile]:
        if not profile_id:
            return None
        for profile in self.profiles:
            if profile.id == profile_id:
                return profile
        return None

    @property
    def tunnel_1(self) -> Optional[TunnelProfile]:
        return self.get_profile(self.tunnel_1_id)

    @property
    def tunnel_2(self) -> Optional[TunnelProfile]:
        return self.get_profile(self.tunnel_2_id)

    @property
    def effective_rules(self) -> list[RoutingRule]:
        """Combined active rules from named RoutingLists followed by individual rules."""
        combined: list[RoutingRule] = []
        for rlist in self.routing_lists:
            combined.extend(rlist.to_routing_rules())
        combined.extend(self.rules)
        return combined

    def to_dict(self) -> dict[str, Any]:
        return {
            "routing_mode": self.routing_mode.value,
            "tunnel_1_id": self.tunnel_1_id,
            "tunnel_2_id": self.tunnel_2_id,
            "profiles": [p.to_dict() for p in self.profiles],
            "rules": [r.to_dict() for r in self.rules],
            "routing_lists": [rl.to_dict() for rl in self.routing_lists],
            "default_stream": self.default_stream.value,
            "ru_preset_enabled": self.ru_preset_enabled,
            "selected_interface": self.selected_interface,
            "intercept_external_vpn": self.intercept_external_vpn,
            "external_vpn_adapter": self.external_vpn_adapter,
            "auto_intercept_on_connect": self.auto_intercept_on_connect,
            "direct_dns_mode": self.direct_dns_mode,
            "api_port": self.api_port,
            "mixed_port": self.mixed_port,
            "tun_mtu": self.tun_mtu,
            "tun_mtu_user_set": self.tun_mtu_user_set,
            "auto_mtu": self.auto_mtu,
            "tun_stack": self.tun_stack,
            "theme": self.theme,
            "language": self.language,
            "sidebar_collapsed": self.sidebar_collapsed,
            "fake_ip_range": self.fake_ip_range,
            "all_dns_via_amnezia": self.all_dns_via_amnezia,
            "block_browser_doh": self.block_browser_doh,
            "force_google_ai_via_vpn": self.force_google_ai_via_vpn,
            "ai_killswitch_when_offline": self.ai_killswitch_when_offline,
            "sniffer_override_destination": self.sniffer_override_destination,
            "smhnr_dns_shield": self.smhnr_dns_shield,
            "enforce_strong_host": self.enforce_strong_host,
            "use_split_slash1_routes": self.use_split_slash1_routes,
            "tcp_concurrent": self.tcp_concurrent,
            "allow_lan": self.allow_lan,
            "geoip_url": self.geoip_url,
            "geosite_url": self.geosite_url,
            "last_core_check_ts": self.last_core_check_ts,
            "last_geo_check_ts": self.last_geo_check_ts,
            "last_app_update_check_ts": self.last_app_update_check_ts,
            "dismissed_app_update_tag": self.dismissed_app_update_tag,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AppConfig":
        profiles: list[TunnelProfile] = []
        for p in (data.get("profiles") or []):
            if isinstance(p, dict):
                try:
                    profiles.append(TunnelProfile.from_dict(p))
                except (KeyError, ValueError, TypeError):
                    continue

        rules: list[RoutingRule] = []
        for r in (data.get("rules") or []):
            if isinstance(r, dict):
                try:
                    rules.append(RoutingRule.from_dict(r))
                except (KeyError, ValueError, TypeError):
                    continue

        routing_lists: list[RoutingList] = []
        for rl in (data.get("routing_lists") or []):
            if isinstance(rl, dict):
                try:
                    routing_lists.append(RoutingList.from_dict(rl))
                except (KeyError, ValueError, TypeError):
                    continue
        routing_lists = routing_lists[:MAX_ROUTING_LISTS]

        mode_raw = data.get("routing_mode", RoutingMode.SPLIT_RU_VPN.value)
        try:
            routing_mode = RoutingMode(mode_raw)
        except ValueError:
            routing_mode = RoutingMode.SPLIT_RU_VPN

        default_stream_raw = data.get("default_stream", StreamType.TUNNEL_1.value)
        try:
            default_stream = StreamType(default_stream_raw)
        except ValueError:
            default_stream = StreamType.TUNNEL_1

        mtu_user_set = bool(data.get("tun_mtu_user_set", False))
        raw_mtu = _safe_int(data.get("tun_mtu", 1500), 1500, min_val=576, max_val=9000)
        if not mtu_user_set and raw_mtu == 1280:
            raw_mtu = 1500
        auto_mtu = bool(data["auto_mtu"]) if "auto_mtu" in data else (not mtu_user_set)

        direct_dns_raw = str(data.get("direct_dns_mode", "google_cloudflare"))
        direct_dns_mode = direct_dns_raw if direct_dns_raw in ("google_cloudflare", "yandex_dns") else "google_cloudflare"

        tun_stack_raw = str(data.get("tun_stack", "mixed")).lower()
        tun_stack = tun_stack_raw if tun_stack_raw in ("mixed", "system", "gvisor") else "mixed"

        fake_ip_raw = str(data.get("fake_ip_range", "198.19.0.1/16")).strip()
        try:
            import ipaddress
            net = ipaddress.ip_network(fake_ip_raw, strict=False)
            fake_ip_range = fake_ip_raw if net.version == 4 else "198.19.0.1/16"
        except ValueError:
            fake_ip_range = "198.19.0.1/16"

        return cls(
            routing_mode=routing_mode,
            tunnel_1_id=data.get("tunnel_1_id"),
            tunnel_2_id=data.get("tunnel_2_id"),
            profiles=profiles,
            rules=rules,
            routing_lists=routing_lists,
            default_stream=default_stream,
            ru_preset_enabled=bool(data.get("ru_preset_enabled", True)),
            selected_interface=str(data.get("selected_interface", "AUTO")),
            intercept_external_vpn=bool(data.get("intercept_external_vpn", True)),
            external_vpn_adapter=str(data.get("external_vpn_adapter", "AUTO")),
            auto_intercept_on_connect=bool(data.get("auto_intercept_on_connect", False)),
            direct_dns_mode=direct_dns_mode,
            api_port=_safe_int(data.get("api_port", 9090), 9090, min_val=1024, max_val=65535),
            mixed_port=_safe_int(data.get("mixed_port", 7897), 7897, min_val=1024, max_val=65535),
            tun_mtu=raw_mtu,
            tun_mtu_user_set=mtu_user_set,
            auto_mtu=auto_mtu,
            tun_stack=tun_stack,
            theme=str(data.get("theme", "dark")),
            language=str(data.get("language", "ru")),
            sidebar_collapsed=bool(data.get("sidebar_collapsed", False)),
            fake_ip_range=fake_ip_range,
            all_dns_via_amnezia=bool(data.get("all_dns_via_amnezia", True)),
            block_browser_doh=bool(data.get("block_browser_doh", True)),
            force_google_ai_via_vpn=bool(data.get("force_google_ai_via_vpn", True)),
            ai_killswitch_when_offline=bool(data.get("ai_killswitch_when_offline", True)),
            sniffer_override_destination=bool(data.get("sniffer_override_destination", True)),
            smhnr_dns_shield=bool(data.get("smhnr_dns_shield", True)),
            enforce_strong_host=bool(data.get("enforce_strong_host", True)),
            use_split_slash1_routes=bool(data.get("use_split_slash1_routes", True)),
            tcp_concurrent=bool(data.get("tcp_concurrent", True)),
            allow_lan=bool(data.get("allow_lan", False)),
            geoip_url=str(data.get("geoip_url", DEFAULT_GEOIP_URL) or DEFAULT_GEOIP_URL),
            geosite_url=str(data.get("geosite_url", DEFAULT_GEOSITE_URL) or DEFAULT_GEOSITE_URL),
            last_core_check_ts=_safe_float(data.get("last_core_check_ts", 0.0), 0.0),
            last_geo_check_ts=_safe_float(data.get("last_geo_check_ts", 0.0), 0.0),
            last_app_update_check_ts=_safe_float(data.get("last_app_update_check_ts", 0.0), 0.0),
            dismissed_app_update_tag=str(data.get("dismissed_app_update_tag", "") or ""),
        )
