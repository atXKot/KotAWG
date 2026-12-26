"""macOS routing table hygiene, external VPN /1 & /32 route preservation, and Zero-DNS-Leak shield."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Iterable, Optional

from network.interface_detector import get_network_service_for_device, is_tun_adapter_present
from utils.logger import get_app_data_dir

logger = logging.getLogger("netgate.route_guard")

INTERCEPT_VPN_METRIC = 500
NETGATE_TUN_METRIC = 1
SHIELD_HIJACK_DNS = "198.19.0.2"
NRPT_SHIELD_COMMENT = "KotAWG_DNS_Shield"

_SAFE_IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def _backup_file() -> Path:
    if sys.platform == "darwin" and hasattr(os, "geteuid") and os.geteuid() == 0:
        sys_dir = Path("/Library/Application Support/KotAWG")
        try:
            sys_dir.mkdir(parents=True, exist_ok=True)
            return sys_dir / "intercept_metric_backup.json"
        except OSError:
            pass
    return get_app_data_dir() / "intercept_metric_backup.json"


def has_pending_route_backup() -> bool:
    """Return True if an uncleaned route/DNS backup file exists from an abnormal shutdown."""
    candidates = [
        Path("/Library/Application Support/KotAWG/intercept_metric_backup.json"),
        get_app_data_dir() / "intercept_metric_backup.json",
    ]
    for cand in candidates:
        try:
            if cand.is_file():
                return True
        except OSError:
            continue
    return False


def _save_backup_atomic(bf: Path, data: dict[str, object]) -> None:
    tmp_bf = bf.with_name(f"{bf.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_bf), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fp.write(json.dumps(data, ensure_ascii=False, indent=2))
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp_bf, bf)
    except Exception:
        tmp_bf.unlink(missing_ok=True)
        raise


def _sanitize_ipv4_addr(raw: str, default: str = "") -> str:
    s = str(raw or "").strip()
    if not s:
        return default
    try:
        ip = ipaddress.ip_address(s)
        return str(ip) if ip.version == 4 else default
    except ValueError:
        return default


def _sanitize_ipv4_cidrs(items: Optional[Iterable[object]], only_slash32: bool = False) -> list[str]:
    clean: list[str] = []
    seen: set[str] = set()
    for raw in (items or ()):
        s = str(raw or "").strip()
        if not s:
            continue
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            continue
        if net.version != 4:
            continue
        if only_slash32 and net.prefixlen != 32:
            continue
        canon = str(net)
        if canon not in seen:
            seen.add(canon)
            clean.append(canon)
    return clean


def _sanitize_iface(raw: str) -> str:
    s = str(raw or "").strip()
    return s if _SAFE_IFACE_RE.match(s) else ""


def _run_root_cmd(args: list[str], timeout: float = 5.0) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        return proc.returncode == 0, out
    except Exception as exc:
        logger.debug("Command %s failed: %s", args, exc)
        return False, str(exc)


def flush_macos_dns_cache() -> None:
    """Flush macOS mDNSResponder cache."""
    if sys.platform != "darwin":
        return
    _run_root_cmd(["/usr/bin/dscacheutil", "-flushcache"], timeout=3.0)
    if os.geteuid() == 0:
        _run_root_cmd(["/usr/bin/killall", "-HUP", "mDNSResponder"], timeout=3.0)


def flush_windows_dns_cache() -> None:
    """Cross-platform alias kept for API parity with Windows codebase."""
    flush_macos_dns_cache()


def _is_valid_ip(addr: str) -> bool:
    try:
        ipaddress.ip_address(addr.strip())
        return True
    except ValueError:
        return False


def _get_service_dns_servers(service_name: str) -> list[str]:
    if not service_name:
        return []
    ok, out = _run_root_cmd(["/usr/sbin/networksetup", "-getdnsservers", service_name], timeout=4.0)
    if not ok or not out:
        return []
    if "aren't any dns servers" in out.lower() or "there aren't any" in out.lower():
        return []
    servers: list[str] = []
    for line in out.splitlines():
        s = line.strip()
        if s and _is_valid_ip(s):
            servers.append(s)
    return servers


def _set_service_dns_servers(service_name: str, servers: list[str]) -> bool:
    if not service_name or service_name.startswith("-") or os.geteuid() != 0:
        return False
    clean_servers = [s.strip() for s in servers if _is_valid_ip(str(s))]
    args = ["/usr/sbin/networksetup", "-setdnsservers", service_name]
    if clean_servers:
        args.extend(clean_servers)
    else:
        args.append("Empty")
    ok, _ = _run_root_cmd(args, timeout=5.0)
    return ok


def _list_all_network_services() -> list[str]:
    """Return enabled macOS network service names via `networksetup -listallnetworkservices`."""
    ok, out = _run_root_cmd(["/usr/sbin/networksetup", "-listallnetworkservices"], timeout=4.0)
    if not ok or not out:
        return []
    services: list[str] = []
    for line in out.splitlines():
        s = line.strip()
        if not s or s.startswith("*") or "denotes that a network service is disabled" in s.lower():
            continue
        services.append(s)
    return services


def _clear_stale_shield_dns_from_all_services(shield_ip: str = SHIELD_HIJACK_DNS) -> bool:
    """Safety net: strip our virtual DNS IP (198.19.0.2) from ANY macOS service even if backup is missing."""
    if sys.platform != "darwin" or os.geteuid() != 0:
        return True
    target_ip = _sanitize_ipv4_addr(shield_ip, default=SHIELD_HIJACK_DNS)
    all_ok = True
    for svc in _list_all_network_services():
        cur = _get_service_dns_servers(svc)
        if target_ip in cur:
            cleaned = [s for s in cur if s != target_ip]
            if not _set_service_dns_servers(svc, cleaned):
                all_ok = False
    return all_ok


def remove_nrpt_dns_shield(shield_ip: str = SHIELD_HIJACK_DNS) -> bool:
    """Restore macOS network service DNS servers from backup and sweep any leftover virtual DNS."""
    if sys.platform != "darwin":
        return True
    bf = _backup_file()
    data: dict[str, object] = {}
    if bf.exists():
        try:
            data = json.loads(bf.read_text(encoding="utf-8"))
        except Exception:
            data = {}

    if os.geteuid() == 0:
        svc = str(data.get("dns_shield_service") or "").strip()
        orig_dns = data.get("dns_shield_original_servers")
        saved_shield = str(data.get("tun_dns_ip") or shield_ip or SHIELD_HIJACK_DNS).strip()
        if svc:
            servers = [str(x) for x in orig_dns if str(x) != saved_shield] if isinstance(orig_dns, list) else []
            _set_service_dns_servers(svc, servers)
        # Always sweep all services so a missing/corrupt backup or interface switch can NEVER leave 198.19.0.2 behind
        _clear_stale_shield_dns_from_all_services(saved_shield)
        flush_macos_dns_cache()
    return True


def wait_for_tun_creation(
    device_name: str = "utun19",
    timeout_sec: float = 6.0,
    cancel_event: Optional[threading.Event] = None,
) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if cancel_event is not None and cancel_event.is_set():
            return False
        if is_tun_adapter_present(device_name):
            return True
        time.sleep(0.15)
    return is_tun_adapter_present(device_name)


def wait_for_tun_removal(device_name: str = "utun19", timeout_sec: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if not is_tun_adapter_present(device_name):
            return True
        time.sleep(0.1)
    return not is_tun_adapter_present(device_name)


def _collect_vpn_dns_prefixes(external_vpn_dns: Optional[list[str]]) -> list[str]:
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    rfc1918_10 = ipaddress.ip_network("10.0.0.0/8")
    rfc1918_172 = ipaddress.ip_network("172.16.0.0/12")

    prefixes: list[str] = []
    seen: set[str] = set()
    has_cgnat = False
    for raw in (external_vpn_dns or []):
        s = str(raw).strip()
        if not s:
            continue
        try:
            ip = ipaddress.ip_address(s)
        except ValueError:
            continue
        if ip.version != 4:
            continue
        if ip in cgnat or ip in rfc1918_10 or ip in rfc1918_172:
            pfx = f"{ip}/32"
            if pfx not in seen:
                seen.add(pfx)
                prefixes.append(pfx)
            if ip in cgnat:
                has_cgnat = True
    if has_cgnat and "100.64.0.0/10" not in seen:
        prefixes.append("100.64.0.0/10")
    return prefixes


def pre_apply_vpn_routes(
    external_vpn_name: str,
    original_metric: Optional[int],
    physical_adapter_name: str = "",
    physical_gateway: str = "",
    external_vpn_dns: Optional[list[str]] = None,
    vpn_endpoint_cidrs: Optional[list[str]] = None,
    use_split_slash1: bool = True,
    enforce_strong_host: bool = True,
) -> tuple[bool, str]:
    """Pre-install /32 VPN server bypass routes & internal VPN DNS routes before Mihomo starts."""
    if sys.platform != "darwin" or os.geteuid() != 0:
        return True, ""

    clean_phys = _sanitize_iface(physical_adapter_name)
    clean_vpn = _sanitize_iface(external_vpn_name)
    clean_gw = _sanitize_ipv4_addr(physical_gateway)
    vpn_dns_prefixes = _sanitize_ipv4_cidrs(_collect_vpn_dns_prefixes(external_vpn_dns))
    ep_cidrs = _sanitize_ipv4_cidrs(vpn_endpoint_cidrs, only_slash32=True)

    bf = _backup_file()
    existing_backup: dict[str, object] = {}
    if bf.exists():
        try:
            existing_backup = json.loads(bf.read_text(encoding="utf-8"))
        except Exception:
            existing_backup = {}

    # Ensure interface-scoped default routes for macOS IP_BOUND_IF (crucial for DIRECT-PHYSICAL & TUNNEL-1!)
    added_ifscope_phys = bool(existing_backup.get("added_ifscope_phys", False))
    if clean_phys and clean_gw:
        ok_sp, _ = _run_root_cmd(["/sbin/route", "-n", "add", "-ifscope", clean_phys, "default", clean_gw])
        if ok_sp:
            added_ifscope_phys = True
        else:
            _run_root_cmd(["/sbin/route", "-n", "change", "-ifscope", clean_phys, "default", clean_gw])

    added_ifscope_vpn = bool(existing_backup.get("added_ifscope_vpn", False))
    if clean_vpn:
        ok_sv, _ = _run_root_cmd(["/sbin/route", "-n", "add", "-ifscope", clean_vpn, "default", "-interface", clean_vpn])
        if ok_sv:
            added_ifscope_vpn = True
        else:
            _run_root_cmd(["/sbin/route", "-n", "change", "-ifscope", clean_vpn, "default", "-interface", clean_vpn])

    added_eps = _sanitize_ipv4_cidrs(
        existing_backup.get("added_phys_endpoints") if isinstance(existing_backup.get("added_phys_endpoints"), list) else [],
        only_slash32=True,
    )
    if clean_gw:
        for ep in ep_cidrs:
            ip_str = ep.split("/", 1)[0]
            ok, _ = _run_root_cmd(["/sbin/route", "-n", "add", "-host", ip_str, clean_gw])
            if ok and ep not in added_eps:
                added_eps.append(ep)

    added_vpn_dns = _sanitize_ipv4_cidrs(
        existing_backup.get("vpn_dns_prefixes") if isinstance(existing_backup.get("vpn_dns_prefixes"), list) else []
    )
    pre_existing_vpn = set(existing_backup.get("pre_existing_vpn_routes") or [])
    if clean_vpn:
        if not pre_existing_vpn:
            pre_existing_vpn = set(_list_bsd_routes_for_iface(clean_vpn))
        for dpfx in vpn_dns_prefixes:
            ok, _ = _run_root_cmd(["/sbin/route", "-n", "add", "-net", dpfx, "-interface", clean_vpn])
            if ok and dpfx not in added_vpn_dns:
                added_vpn_dns.append(dpfx)
            elif not ok:
                # Route already existed on AmneziaVPN — preserve it so restore_intercept_metrics never deletes it
                pre_existing_vpn.add(dpfx)

    existing_backup["external_vpn_name"] = clean_vpn
    existing_backup["physical_adapter_name"] = clean_phys
    existing_backup["physical_gateway"] = clean_gw
    existing_backup["added_phys_endpoints"] = added_eps
    existing_backup["vpn_dns_prefixes"] = added_vpn_dns
    existing_backup["pre_existing_vpn_routes"] = sorted(pre_existing_vpn)
    existing_backup["added_ifscope_phys"] = added_ifscope_phys
    existing_backup["added_ifscope_vpn"] = added_ifscope_vpn

    try:
        _save_backup_atomic(bf, existing_backup)
    except Exception as exc:
        logger.error("Could not write macOS pre-apply route backup: %s", exc)
        return False, f"Не удалось сохранить бэкап маршрутов macOS: {exc}"

    return True, "PRE_OK"


def apply_intercept_metrics(
    external_vpn_name: str,
    original_metric: Optional[int],
    physical_adapter_name: str = "",
    physical_gateway: str = "",
    tun_name: str = "utun19",
    external_vpn_dns: Optional[list[str]] = None,
    vpn_endpoint_cidrs: Optional[list[str]] = None,
    use_split_slash1: bool = True,
    smhnr_dns_shield: bool = True,
    enforce_strong_host: bool = True,
    tun_dns_ip: str = SHIELD_HIJACK_DNS,
    tun_routes: Optional[list[str]] = None,
) -> tuple[bool, str]:
    """Configure macOS routing table & Zero-DNS-Leak shield cleanly."""
    if sys.platform != "darwin" or os.geteuid() != 0:
        return True, ""

    clean_phys = _sanitize_iface(physical_adapter_name)
    clean_vpn = _sanitize_iface(external_vpn_name)
    clean_tun = _sanitize_iface(tun_name) or "utun19"
    clean_gw = _sanitize_ipv4_addr(physical_gateway)
    clean_tun_dns = _sanitize_ipv4_addr(tun_dns_ip, default=SHIELD_HIJACK_DNS)
    vpn_dns_prefixes = _sanitize_ipv4_cidrs(_collect_vpn_dns_prefixes(external_vpn_dns))
    ep_cidrs = _sanitize_ipv4_cidrs(vpn_endpoint_cidrs, only_slash32=True)

    bf = _backup_file()
    existing_backup: dict[str, object] = {}
    if bf.exists():
        try:
            existing_backup = json.loads(bf.read_text(encoding="utf-8"))
        except Exception:
            existing_backup = {}

    # Ensure interface-scoped default routes for macOS IP_BOUND_IF (DIRECT-PHYSICAL & TUNNEL-1)
    if clean_phys and clean_gw:
        ok_sp, _ = _run_root_cmd(["/sbin/route", "-n", "add", "-ifscope", clean_phys, "default", clean_gw])
        if ok_sp:
            existing_backup["added_ifscope_phys"] = True
        else:
            _run_root_cmd(["/sbin/route", "-n", "change", "-ifscope", clean_phys, "default", clean_gw])
    if clean_vpn:
        ok_sv, _ = _run_root_cmd(["/sbin/route", "-n", "add", "-ifscope", clean_vpn, "default", "-interface", clean_vpn])
        if ok_sv:
            existing_backup["added_ifscope_vpn"] = True
        else:
            _run_root_cmd(["/sbin/route", "-n", "change", "-ifscope", clean_vpn, "default", "-interface", clean_vpn])

    # Ensure /32 endpoint bypass routes via physical gateway
    added_eps = _sanitize_ipv4_cidrs(
        existing_backup.get("added_phys_endpoints") if isinstance(existing_backup.get("added_phys_endpoints"), list) else [],
        only_slash32=True,
    )
    if clean_gw:
        for ep in ep_cidrs:
            ip_str = ep.split("/", 1)[0]
            ok_ep, _ = _run_root_cmd(["/sbin/route", "-n", "add", "-host", ip_str, clean_gw])
            if ok_ep and ep not in added_eps:
                added_eps.append(ep)

    # Ensure internal VPN DNS routes point to external VPN utun (without claiming pre-existing AmneziaVPN routes)
    added_vpn_dns = _sanitize_ipv4_cidrs(
        existing_backup.get("vpn_dns_prefixes") if isinstance(existing_backup.get("vpn_dns_prefixes"), list) else []
    )
    pre_existing_vpn = set(existing_backup.get("pre_existing_vpn_routes") or [])
    if clean_vpn:
        for dpfx in vpn_dns_prefixes:
            if dpfx in pre_existing_vpn:
                continue
            ok_d, _ = _run_root_cmd(["/sbin/route", "-n", "add", "-net", dpfx, "-interface", clean_vpn])
            if ok_d and dpfx not in added_vpn_dns:
                added_vpn_dns.append(dpfx)
            elif not ok_d and dpfx not in added_vpn_dns:
                pre_existing_vpn.add(dpfx)
    existing_backup["pre_existing_vpn_routes"] = sorted(pre_existing_vpn)

    # Apply macOS DNS Shield on the active physical network service
    dns_shield_applied = False
    prev_svc = str(existing_backup.get("dns_shield_service") or "").strip()
    svc_name = get_network_service_for_device(clean_phys) if clean_phys else prev_svc

    # If user switched physical interface (e.g. Wi-Fi -> Ethernet), restore the previous service's DNS first
    if prev_svc and svc_name and prev_svc != svc_name:
        prev_orig = existing_backup.get("dns_shield_original_servers")
        prev_servers = [str(x) for x in prev_orig if str(x) != clean_tun_dns] if isinstance(prev_orig, list) else []
        _set_service_dns_servers(prev_svc, prev_servers)
        existing_backup.pop("dns_shield_original_servers", None)
        existing_backup.pop("dns_shield_service", None)

    if smhnr_dns_shield and svc_name:
        if "dns_shield_original_servers" not in existing_backup or existing_backup.get("dns_shield_service") != svc_name:
            orig_servers = _get_service_dns_servers(svc_name)
            # Never save our own virtual DNS as original
            orig_servers = [s for s in orig_servers if s != clean_tun_dns]
            existing_backup["dns_shield_service"] = svc_name
            existing_backup["dns_shield_original_servers"] = orig_servers
        dns_shield_applied = _set_service_dns_servers(svc_name, [clean_tun_dns])
    elif not smhnr_dns_shield and existing_backup.get("dns_shield_service"):
        remove_nrpt_dns_shield(clean_tun_dns)
        existing_backup["dns_shield_active"] = False

    existing_backup["external_vpn_name"] = clean_vpn
    existing_backup["physical_adapter_name"] = clean_phys
    existing_backup["physical_gateway"] = clean_gw
    existing_backup["tun_name"] = clean_tun
    existing_backup["tun_dns_ip"] = clean_tun_dns
    existing_backup["added_phys_endpoints"] = added_eps
    existing_backup["vpn_dns_prefixes"] = added_vpn_dns
    existing_backup["dns_shield_active"] = dns_shield_applied
    clean_tun_routes = _sanitize_ipv4_cidrs(tun_routes)
    if clean_tun_routes:
        existing_backup["tun_routes"] = clean_tun_routes

    try:
        _save_backup_atomic(bf, existing_backup)
    except Exception as exc:
        logger.warning("Could not write macOS route/DNS backup: %s", exc)

    flush_macos_dns_cache()

    parts = [f"TUN {clean_tun} (ifscope + split-маршруты активны)"]
    if clean_vpn:
        dns_note = f", DNS-маршруты {', '.join(vpn_dns_prefixes)}" if vpn_dns_prefixes else ""
        parts.append(f"перехват {clean_vpn}{dns_note}")
    if smhnr_dns_shield and svc_name:
        state_txt = "активен" if dns_shield_applied else "не применился"
        parts.append(f"DNS-щит macOS ({svc_name} → {clean_tun_dns}: {state_txt})")
    return True, "Маршруты macOS и защита от DNS-утечек активны: " + ", ".join(parts) + "."


def _list_bsd_routes_for_iface(iface_name: str) -> list[str]:
    """Query `netstat -rn -f inet` and return all destinations (including `default`) currently bound to `iface_name`."""
    clean = _sanitize_iface(iface_name)
    if not clean:
        return []
    ok, out = _run_root_cmd(["/usr/sbin/netstat", "-rn", "-f", "inet"], timeout=4.0)
    if not ok or not out:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        dest, _gw, _flags, iface = parts[0], parts[1], parts[2], parts[3]
        if iface.lower() != clean.lower() or dest == "Destination":
            continue
        if dest not in seen:
            seen.add(dest)
            found.append(dest)
    return found


def _delete_tun_routes(tun_name: str, saved_routes: Optional[list[str]] = None) -> None:
    """Remove saved dynamic TUN routes, fallback /1-/2 routes, and any live BSD routes still bound to `tun_name`."""
    clean_tun = _sanitize_iface(tun_name) or "utun19"
    candidates: list[str] = list(
        dict.fromkeys(
            _sanitize_ipv4_cidrs(saved_routes)
            + [
                "0.0.0.0/1",
                "128.0.0.0/1",
                "0.0.0.0/2",
                "64.0.0.0/2",
                "128.0.0.0/2",
                "192.0.0.0/2",
                "198.19.0.0/16",
            ]
        )
    )
    for pfx in candidates:
        _run_root_cmd(["/sbin/route", "-n", "delete", "-net", pfx, "-interface", clean_tun])
    # Sweep any remaining dynamically-split routes (including `default` and abbreviated BSD nets like `198.19`)
    for dest in _list_bsd_routes_for_iface(clean_tun):
        if dest == "default":
            _run_root_cmd(["/sbin/route", "-n", "delete", "default", "-interface", clean_tun])
        elif "/" in dest or dest.count(".") < 3:
            _run_root_cmd(["/sbin/route", "-n", "delete", "-net", dest, "-interface", clean_tun])
        else:
            _run_root_cmd(["/sbin/route", "-n", "delete", "-host", dest, "-interface", clean_tun])


def restore_intercept_metrics(
    fallback_vpn_name: str = "",
    fallback_phys_name: str = "",
    fallback_phys_gateway: str = "",
) -> tuple[bool, str]:
    """Restore macOS DNS servers and delete temporary KotAWG routes cleanly."""
    if sys.platform != "darwin":
        return True, ""

    bf = _backup_file()
    data: dict[str, object] = {}
    if bf.exists():
        try:
            data = json.loads(bf.read_text(encoding="utf-8"))
        except Exception:
            data = {}

    if os.geteuid() != 0:
        flush_macos_dns_cache()
        return True, ""

    # 1. Restore macOS network service DNS servers first + sweep any service still holding 198.19.0.2
    dns_restored = True
    saved_shield = str(data.get("tun_dns_ip") or SHIELD_HIJACK_DNS).strip()
    svc = str(data.get("dns_shield_service") or "").strip()
    orig_dns = data.get("dns_shield_original_servers")
    if svc:
        servers = [str(x) for x in orig_dns if str(x) != saved_shield] if isinstance(orig_dns, list) else []
        dns_restored = _set_service_dns_servers(svc, servers)
    if not _clear_stale_shield_dns_from_all_services(saved_shield):
        dns_restored = False

    # 2. Remove temporary -ifscope routes added by KotAWG
    clean_phys = _sanitize_iface(str(data.get("physical_adapter_name") or fallback_phys_name or ""))
    clean_vpn = _sanitize_iface(str(data.get("external_vpn_name") or fallback_vpn_name or ""))
    if clean_phys and data.get("added_ifscope_phys"):
        _run_root_cmd(["/sbin/route", "-n", "delete", "-ifscope", clean_phys, "default"])
    if clean_vpn and data.get("added_ifscope_vpn"):
        _run_root_cmd(["/sbin/route", "-n", "delete", "-ifscope", clean_vpn, "default"])

    # 3. Remove any leftover dynamic or fallback routes still pointing to our TUN
    tun_name = _sanitize_iface(str(data.get("tun_name") or "utun19"))
    saved_tun_routes = data.get("tun_routes") if isinstance(data.get("tun_routes"), list) else []
    _delete_tun_routes(tun_name, saved_tun_routes)

    # 3. Remove KotAWG-added /32 physical endpoint routes
    added_eps = _sanitize_ipv4_cidrs(
        data.get("added_phys_endpoints") if isinstance(data.get("added_phys_endpoints"), list) else [],
        only_slash32=True,
    )
    for ep in added_eps:
        ip_str = ep.split("/", 1)[0]
        _run_root_cmd(["/sbin/route", "-n", "delete", "-host", ip_str])

    # 4. Remove ONLY KotAWG-added VPN internal DNS routes (never delete pre-existing AmneziaVPN routes!)
    vpn_dns_pfxs = _sanitize_ipv4_cidrs(
        data.get("vpn_dns_prefixes") if isinstance(data.get("vpn_dns_prefixes"), list) else []
    )
    pre_existing_vpn = set(data.get("pre_existing_vpn_routes") or [])
    clean_vpn = _sanitize_iface(str(data.get("external_vpn_name") or fallback_vpn_name or ""))
    if clean_vpn:
        for dpfx in vpn_dns_pfxs:
            if dpfx in pre_existing_vpn:
                continue
            _run_root_cmd(["/sbin/route", "-n", "delete", "-net", dpfx, "-interface", clean_vpn])

    flush_macos_dns_cache()
    if dns_restored:
        bf.unlink(missing_ok=True)
        user_bf = get_app_data_dir() / "intercept_metric_backup.json"
        if user_bf != bf:
            try:
                user_bf.unlink(missing_ok=True)
            except OSError:
                pass
        return True, "Маршруты macOS и системный DNS восстановлены."
    return False, "Маршруты macOS сброшены, но не удалось восстановить DNS (бэкап сохранён)."


def cleanup_stale_tun_routes(device_name: str = "utun19") -> tuple[bool, list[str]]:
    """Remove any leftover macOS routes bound to our utun and restore DNS shield."""
    messages: list[str] = []
    if sys.platform != "darwin":
        return True, messages

    if os.geteuid() == 0:
        remove_nrpt_dns_shield()
        clean_dev = _sanitize_iface(device_name) or "utun19"
        _delete_tun_routes(clean_dev)
        flush_macos_dns_cache()

    if not is_tun_adapter_present(device_name):
        messages.append(f"Адаптер {device_name} отсутствует — таблица маршрутизации macOS чиста.")
        return True, messages

    messages.append(f"Проверка маршрутов {device_name}: OK")
    return True, messages
