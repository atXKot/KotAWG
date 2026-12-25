"""Parser for vless://, vmess://, trojan://, and ss:// proxy URIs into Mihomo proxy dicts."""

from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from config_builder.models import TunnelProfile


def _b64decode_padded(data: str) -> str:
    cleaned = data.strip().replace("-", "+").replace("_", "/")
    pad = (-len(cleaned)) % 4
    raw = base64.b64decode(cleaned + ("=" * pad))
    return raw.decode("utf-8", errors="replace")


def _first_param(params: dict[str, list[str]], key: str, default: str = "") -> str:
    values = params.get(key)
    if not values:
        return default
    return values[0].strip()


def _parse_vless(uri: str) -> TunnelProfile:
    parsed = urlparse(uri)
    if not parsed.hostname or not parsed.port or not parsed.username:
        raise ValueError(f"Некорректная VLESS-ссылка: {uri[:60]}")

    params = parse_qs(parsed.query)
    name = unquote(parsed.fragment).strip() or f"VLESS {parsed.hostname}"
    network = _first_param(params, "type", "tcp").lower()
    security = _first_param(params, "security", "none").lower()
    sni = _first_param(params, "sni") or _first_param(params, "peer")
    fp = _first_param(params, "fp")
    flow = _first_param(params, "flow")
    alpn_raw = _first_param(params, "alpn")

    proxy: dict[str, Any] = {
        "name": name,
        "type": "vless",
        "server": parsed.hostname,
        "port": int(parsed.port),
        "uuid": unquote(parsed.username),
        "udp": True,
        "network": network,
    }

    if flow:
        proxy["flow"] = flow
    if security in ("tls", "reality"):
        proxy["tls"] = True
    if sni:
        proxy["servername"] = sni
    if fp:
        proxy["client-fingerprint"] = fp
    if alpn_raw:
        proxy["alpn"] = [item.strip() for item in alpn_raw.split(",") if item.strip()]
    if _first_param(params, "allowInsecure") in ("1", "true"):
        proxy["skip-cert-verify"] = True

    if security == "reality":
        pbk = _first_param(params, "pbk")
        sid = _first_param(params, "sid")
        reality_opts: dict[str, Any] = {}
        if pbk:
            reality_opts["public-key"] = pbk
        if sid:
            reality_opts["short-id"] = sid
        if reality_opts:
            proxy["reality-opts"] = reality_opts

    if network == "ws":
        ws_opts: dict[str, Any] = {}
        ws_path = _first_param(params, "path", "/")
        ws_host = _first_param(params, "host")
        if ws_path:
            ws_opts["path"] = ws_path
        if ws_host:
            ws_opts["headers"] = {"Host": ws_host}
        proxy["ws-opts"] = ws_opts
    elif network == "grpc":
        service_name = _first_param(params, "serviceName")
        if service_name:
            proxy["grpc-opts"] = {"grpc-service-name": service_name}
    elif network == "h2":
        h2_opts: dict[str, Any] = {}
        h2_path = _first_param(params, "path")
        h2_host = _first_param(params, "host")
        if h2_path:
            h2_opts["path"] = h2_path
        if h2_host:
            h2_opts["host"] = [h2_host]
        if h2_opts:
            proxy["h2-opts"] = h2_opts

    return TunnelProfile(
        name=name,
        protocol="vless",
        server=parsed.hostname,
        port=int(parsed.port),
        raw_proxy=proxy,
        source_format="uri",
    )


def _parse_vmess(uri: str) -> TunnelProfile:
    payload = uri[len("vmess://") :].strip()
    decoded = _b64decode_padded(payload)
    data = json.loads(decoded)
    if not isinstance(data, dict):
        raise ValueError("Некорректная VMess-ссылка: JSON должен быть объектом")

    server = str(data.get("add", "")).strip()
    try:
        port = int(data.get("port", 0))
    except (TypeError, ValueError) as exc:
        raise ValueError("Некорректный порт в VMess-ссылке") from exc
    uuid_val = str(data.get("id", "")).strip()
    if not server or not (1 <= port <= 65535) or not uuid_val:
        raise ValueError("Некорректная VMess-ссылка: отсутствует сервер, корректный порт или UUID")

    name = str(data.get("ps") or f"VMess {server}").strip()
    network = str(data.get("net") or "tcp").lower()
    tls_enabled = str(data.get("tls", "")).lower() in ("tls", "true", "1")
    sni = str(data.get("sni") or data.get("host") or "").strip()

    proxy: dict[str, Any] = {
        "name": name,
        "type": "vmess",
        "server": server,
        "port": port,
        "uuid": uuid_val,
        "alterId": int(data.get("aid", 0) or 0),
        "cipher": str(data.get("scy") or "auto"),
        "udp": True,
        "tls": tls_enabled,
        "network": network,
    }

    if tls_enabled and sni:
        proxy["servername"] = sni
    if data.get("fp"):
        proxy["client-fingerprint"] = str(data["fp"])
    if data.get("alpn"):
        proxy["alpn"] = [x.strip() for x in str(data["alpn"]).split(",") if x.strip()]

    if network == "ws":
        ws_opts: dict[str, Any] = {"path": str(data.get("path") or "/")}
        if data.get("host"):
            ws_opts["headers"] = {"Host": str(data["host"])}
        proxy["ws-opts"] = ws_opts
    elif network == "grpc":
        if data.get("path"):
            proxy["grpc-opts"] = {"grpc-service-name": str(data["path"])}

    return TunnelProfile(
        name=name,
        protocol="vmess",
        server=server,
        port=port,
        raw_proxy=proxy,
        source_format="uri",
    )


def _parse_trojan(uri: str) -> TunnelProfile:
    parsed = urlparse(uri)
    if not parsed.hostname or not parsed.port or not parsed.username or not (1 <= int(parsed.port) <= 65535):
        raise ValueError(f"Некорректная Trojan-ссылка: {uri[:60]}")

    params = parse_qs(parsed.query)
    name = unquote(parsed.fragment).strip() or f"Trojan {parsed.hostname}"
    network = _first_param(params, "type", "tcp").lower()
    sni = _first_param(params, "sni") or _first_param(params, "peer") or parsed.hostname
    fp = _first_param(params, "fp")
    alpn_raw = _first_param(params, "alpn")
    raw_password = (
        f"{parsed.username}:{parsed.password}"
        if parsed.password is not None
        else parsed.username
    )

    proxy: dict[str, Any] = {
        "name": name,
        "type": "trojan",
        "server": parsed.hostname,
        "port": int(parsed.port),
        "password": unquote(raw_password),
        "udp": True,
        "sni": sni,
    }

    if network and network != "tcp":
        proxy["network"] = network
    if fp:
        proxy["client-fingerprint"] = fp
    if alpn_raw:
        proxy["alpn"] = [x.strip() for x in alpn_raw.split(",") if x.strip()]
    if _first_param(params, "allowInsecure") in ("1", "true"):
        proxy["skip-cert-verify"] = True

    if network == "ws":
        ws_opts: dict[str, Any] = {"path": _first_param(params, "path", "/")}
        host = _first_param(params, "host")
        if host:
            ws_opts["headers"] = {"Host": host}
        proxy["ws-opts"] = ws_opts
    elif network == "grpc":
        svc = _first_param(params, "serviceName")
        if svc:
            proxy["grpc-opts"] = {"grpc-service-name": svc}

    return TunnelProfile(
        name=name,
        protocol="trojan",
        server=parsed.hostname,
        port=int(parsed.port),
        raw_proxy=proxy,
        source_format="uri",
    )


def _parse_ss(uri: str) -> TunnelProfile:
    # Supports both SIP002 (ss://base64(method:pass)@host:port#name) and legacy (ss://base64(method:pass@host:port)#name)
    body = uri[len("ss://") :]
    name = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        name = unquote(frag).strip()

    # Strip optional SIP002 plugin query string
    if "?" in body:
        body, _query = body.split("?", 1)

    if "@" not in body:
        decoded = _b64decode_padded(body)
        if "@" not in decoded:
            raise ValueError("Некорректная Shadowsocks-ссылка")
        userinfo, hostport = decoded.rsplit("@", 1)
    else:
        userinfo_raw, hostport = body.rsplit("@", 1)
        if ":" in unquote(userinfo_raw):
            userinfo = unquote(userinfo_raw)
        else:
            userinfo = _b64decode_padded(userinfo_raw)

    if ":" not in userinfo:
        raise ValueError("Некорректный формат cipher:password в ss://")
    cipher, password = userinfo.split(":", 1)

    # Parse IPv6 [host]:port or host:port (strip optional SIP002 trailing '/' before ? or #)
    hostport = hostport.rstrip("/")
    if hostport.startswith("[") and "]:" in hostport:
        host, port_str = hostport[1:].split("]:", 1)
    elif ":" in hostport:
        host, port_str = hostport.rsplit(":", 1)
    else:
        raise ValueError("В ss:// не указан порт")

    port = int(port_str)
    if not (1 <= port <= 65535):
        raise ValueError(f"Некорректный порт в ss://: {port}")
    name = name or f"SS {host}"
    proxy: dict[str, Any] = {
        "name": name,
        "type": "ss",
        "server": host,
        "port": port,
        "cipher": cipher,
        "password": password,
        "udp": True,
    }

    return TunnelProfile(
        name=name,
        protocol="ss",
        server=host,
        port=port,
        raw_proxy=proxy,
        source_format="uri",
    )


def parse_single_uri(uri: str) -> TunnelProfile:
    """Parse one vless://, vmess://, trojan://, or ss:// link."""
    cleaned = uri.strip()
    lower = cleaned.lower()
    if lower.startswith("vless://"):
        return _parse_vless(cleaned)
    if lower.startswith("vmess://"):
        return _parse_vmess(cleaned)
    if lower.startswith("trojan://"):
        return _parse_trojan(cleaned)
    if lower.startswith("ss://"):
        return _parse_ss(cleaned)
    raise ValueError(f"Неподдерживаемый протокол URI: {cleaned[:32]}")


def parse_proxy_uris(text: str) -> list[TunnelProfile]:
    """Parse one or multiple proxy URIs (including base64 subscription blobs)."""
    stripped = text.strip()
    lines = [line.strip() for line in stripped.splitlines() if line.strip()]

    # Check if the whole text is a base64-encoded subscription list
    if len(lines) == 1 and "://" not in lines[0]:
        try:
            decoded = _b64decode_padded(lines[0])
            if "://" in decoded:
                lines = [line.strip() for line in decoded.splitlines() if line.strip()]
        except Exception as exc:
            raise ValueError("Не удалось распознать формат ссылки или подписки") from exc

    profiles: list[TunnelProfile] = []
    errors: list[str] = []
    for line in lines:
        if "://" not in line:
            continue
        try:
            profiles.append(parse_single_uri(line))
        except Exception as exc:
            errors.append(str(exc))

    if not profiles:
        detail = "; ".join(errors) if errors else "Поддерживаемые ссылки не найдены"
        raise ValueError(f"Ошибка импорта URI: {detail}")
    return profiles
