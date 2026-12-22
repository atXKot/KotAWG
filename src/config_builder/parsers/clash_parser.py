"""Importer for Clash / Clash Verge / Mihomo YAML proxy profiles."""

from __future__ import annotations

from typing import Any

import yaml

from config_builder.models import TunnelProfile

SUPPORTED_CLASH_TYPES = {
    "vless",
    "vmess",
    "trojan",
    "ss",
    "ssr",
    "wireguard",
    "hysteria",
    "hysteria2",
    "tuic",
    "socks5",
    "http",
    "ssh",
    "anytls",
}


def parse_clash_yaml(yaml_text: str) -> list[TunnelProfile]:
    """Extract all valid proxy nodes from a Clash / Clash Verge YAML configuration."""
    data = yaml.safe_load(yaml_text)
    if not isinstance(data, dict):
        raise ValueError("YAML-файл не является корректным профилем Clash")

    raw_proxies: list[Any] = []
    if isinstance(data.get("proxies"), list):
        raw_proxies = data["proxies"]
    elif "type" in data and "server" in data:
        # User pasted a single proxy block directly
        raw_proxies = [data]
    else:
        raise ValueError("В Clash YAML не найдена секция 'proxies:'")

    profiles: list[TunnelProfile] = []
    for idx, entry in enumerate(raw_proxies):
        if not isinstance(entry, dict):
            continue
        p_type = str(entry.get("type", "")).lower().strip()
        server = str(entry.get("server", "")).strip()
        port_raw = entry.get("port")
        if not p_type or not server or port_raw is None:
            continue
        if p_type not in SUPPORTED_CLASH_TYPES:
            continue
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            continue

        cleaned = dict(entry)
        # Strip stale interface-name or routing-mark: KotAWG binds sockets dynamically
        cleaned.pop("interface-name", None)
        cleaned.pop("routing-mark", None)

        name = str(cleaned.get("name") or f"{p_type.upper()}-{idx + 1}").strip()
        cleaned["name"] = name

        protocol = (
            "amnezia-wg"
            if p_type == "wireguard" and "amnezia-wg-option" in cleaned
            else p_type
        )
        profiles.append(
            TunnelProfile(
                name=name,
                protocol=protocol,
                server=server,
                port=port,
                raw_proxy=cleaned,
                source_format="clash-yaml",
            )
        )

    if not profiles:
        raise ValueError("В профиле Clash YAML не найдено ни одного поддерживаемого прокси-узла")
    return profiles
