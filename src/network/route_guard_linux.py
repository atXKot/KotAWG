"""Linux routing table hygiene, rp_filter loose-mode split-tunneling, and Zero-DNS-Leak shield."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Iterable, Optional

from network.interface_detector import is_tun_adapter_present
from utils.logger import get_app_data_dir

logger = logging.getLogger("netgate.route_guard")

INTERCEPT_VPN_METRIC = 500
NETGATE_TUN_METRIC = 1
SHIELD_HIJACK_DNS = "198.19.0.2"
NRPT_SHIELD_COMMENT = "KotAWG_DNS_Shield"

_SAFE_IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def _backup_file() -> Path:
    if sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
        sys_dir = Path("/var/lib/kotawg")
        try:
            sys_dir.mkdir(parents=True, exist_ok=True)
            return sys_dir / "intercept_metric_backup.json"
        except OSError:
            pass
    return get_app_data_dir() / "intercept_metric_backup.json"


def has_pending_route_backup() -> bool:
    """Return True if an uncleaned route/DNS backup file exists from an abnormal shutdown."""
    candidates = [Path("/var/lib/kotawg/intercept_metric_backup.json"), get_app_data_dir() / "intercept_metric_backup.json"]
    for cand in candidates:
        try:
            if cand.exists():
                return True
        except OSError:
            continue
    return False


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


def _ip_bin() -> str:
    return shutil.which("ip") or "/usr/sbin/ip"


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
        logger.debug("Linux command %s failed: %s", args, exc)
        return False, str(exc)


def flush_linux_dns_cache() -> None:
    """Flush systemd-resolved DNS cache if active."""
    if not sys.platform.startswith("linux"):
        return
    resolvectl = shutil.which("resolvectl")
    if resolvectl:
        _run_root_cmd([resolvectl, "flush-caches"], timeout=3.0)


def flush_windows_dns_cache() -> None:
    """Cross-platform alias kept for API parity."""
    flush_linux_dns_cache()


def _is_systemd_resolved_active() -> bool:
    if not shutil.which("resolvectl"):
        return False
    ok, _ = _run_root_cmd(["resolvectl", "status"], timeout=2.5)
    return ok


def _write_sysctl(key: str, value: str) -> Optional[str]:
    """Write a /proc/sys kernel parameter and return its previous value."""
    path = Path("/proc/sys") / key.replace(".", "/")
    try:
        old_val = path.read_text(encoding="utf-8").strip()
        if old_val != value:
            path.write_text(f"{value}\n", encoding="utf-8")
        return old_val
    except OSError:
        return None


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


def _write_file_atomic(path: Path, text: str, mode: int = 0o644) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp), flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fp.write(text)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _is_valid_kotawg_ip_rule(r_args: object) -> bool:
    if not isinstance(r_args, list) or len(r_args) != 9:
        return False
    toks = [str(x) for x in r_args]
    if toks[0:4] != ["-4", "rule", "add", "pref"]:
        return False
    if toks[4] not in ("8994", "8995"):
        return False
    if toks[5] != "to" or toks[7] != "lookup" or toks[8] not in ("main", "2022"):
        return False
    return bool(_sanitize_ipv4_cidrs([toks[6]]))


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


def remove_nrpt_dns_shield(shield_ip: str = SHIELD_HIJACK_DNS) -> bool:
    """Restore Linux DNS (systemd-resolved or /etc/resolv.conf) cleanly."""
    if not sys.platform.startswith("linux") or (hasattr(os, "geteuid") and os.geteuid() != 0):
        return True

    bf = _backup_file()
    data: dict[str, object] = {}
    if bf.exists():
        try:
            data = json.loads(bf.read_text(encoding="utf-8"))
        except Exception:
            data = {}

    tun_name = _sanitize_iface(str(data.get("tun_name") or "kotawg0"))
    resolvectl = shutil.which("resolvectl")
    if resolvectl and tun_name:
        _run_root_cmd([resolvectl, "revert", tun_name], timeout=3.0)

    # Restore /etc/resolv.conf if we backed it up (non-systemd-resolved systems)
    orig_resolv = data.get("resolv_conf_backup")
    resolv_path = Path("/etc/resolv.conf")
    if isinstance(orig_resolv, str) and orig_resolv and not resolv_path.is_symlink():
        try:
            _write_file_atomic(resolv_path, orig_resolv, mode=0o644)
        except OSError as exc:
            logger.warning("Could not restore /etc/resolv.conf: %s", exc)

    flush_linux_dns_cache()
    return True


def wait_for_tun_creation(
    device_name: str = "kotawg0",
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


def wait_for_tun_removal(device_name: str = "kotawg0", timeout_sec: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if not is_tun_adapter_present(device_name):
            return True
        time.sleep(0.1)
    return not is_tun_adapter_present(device_name)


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
    """Pre-install /32 VPN server bypass routes & loose rp_filter before Mihomo starts."""
    if not sys.platform.startswith("linux") or (hasattr(os, "geteuid") and os.geteuid() != 0):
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

    # Loose rp_filter (2) is required on Linux for multi-interface split tunneling (SO_BINDTODEVICE + TUN)
    rp_backup = dict(existing_backup.get("rp_filter_backup") or {}) if isinstance(existing_backup.get("rp_filter_backup"), dict) else {}
    for target_key in ("net.ipv4.conf.all.rp_filter", *(f"net.ipv4.conf.{i}.rp_filter" for i in (clean_phys, clean_vpn) if i)):
        if target_key not in rp_backup:
            old_v = _write_sysctl(target_key, "2")
            if old_v is not None:
                rp_backup[target_key] = old_v
        else:
            _write_sysctl(target_key, "2")

    added_eps = _sanitize_ipv4_cidrs(
        existing_backup.get("added_phys_endpoints") if isinstance(existing_backup.get("added_phys_endpoints"), list) else [],
        only_slash32=True,
    )
    if clean_phys and clean_gw:
        for ep in ep_cidrs:
            if ep in added_eps:
                _run_root_cmd([_ip_bin(), "-4", "route", "replace", ep, "via", clean_gw, "dev", clean_phys])
            else:
                ok, _ = _run_root_cmd([_ip_bin(), "-4", "route", "add", ep, "via", clean_gw, "dev", clean_phys])
                if ok:
                    added_eps.append(ep)

    added_vpn_dns = _sanitize_ipv4_cidrs(
        existing_backup.get("vpn_dns_prefixes") if isinstance(existing_backup.get("vpn_dns_prefixes"), list) else []
    )
    pre_existing_vpn = set(existing_backup.get("pre_existing_vpn_routes") or [])
    if clean_vpn:
        for dpfx in vpn_dns_prefixes:
            if dpfx in added_vpn_dns:
                _run_root_cmd([_ip_bin(), "-4", "route", "replace", dpfx, "dev", clean_vpn])
            else:
                ok, _ = _run_root_cmd([_ip_bin(), "-4", "route", "add", dpfx, "dev", clean_vpn])
                if ok:
                    added_vpn_dns.append(dpfx)
                else:
                    pre_existing_vpn.add(dpfx)

    existing_backup["external_vpn_name"] = clean_vpn
    existing_backup["physical_adapter_name"] = clean_phys
    existing_backup["physical_gateway"] = clean_gw
    existing_backup["added_phys_endpoints"] = added_eps
    existing_backup["vpn_dns_prefixes"] = added_vpn_dns
    existing_backup["pre_existing_vpn_routes"] = sorted(pre_existing_vpn)
    existing_backup["rp_filter_backup"] = rp_backup
    try:
        _save_backup_atomic(bf, existing_backup)
    except Exception as exc:
        logger.error("Could not write Linux pre-apply route backup: %s", exc)
        return False, f"Не удалось сохранить бэкап маршрутов Linux: {exc}"
    return True, "PRE_OK"


def apply_intercept_metrics(
    external_vpn_name: str,
    original_metric: Optional[int],
    physical_adapter_name: str = "",
    physical_gateway: str = "",
    tun_name: str = "kotawg0",
    external_vpn_dns: Optional[list[str]] = None,
    vpn_endpoint_cidrs: Optional[list[str]] = None,
    use_split_slash1: bool = True,
    smhnr_dns_shield: bool = True,
    enforce_strong_host: bool = True,
    tun_dns_ip: str = SHIELD_HIJACK_DNS,
    fake_ip_cidr: str = "198.19.0.0/16",
) -> tuple[bool, str]:
    """Configure Linux DNS shield (systemd-resolved or /etc/resolv.conf) and split-tunneling routes."""
    if not sys.platform.startswith("linux") or (hasattr(os, "geteuid") and os.geteuid() != 0):
        return True, ""

    clean_phys = _sanitize_iface(physical_adapter_name)
    clean_vpn = _sanitize_iface(external_vpn_name)
    clean_tun = _sanitize_iface(tun_name) or "kotawg0"
    clean_gw = _sanitize_ipv4_addr(physical_gateway)
    clean_tun_dns = _sanitize_ipv4_addr(tun_dns_ip, default=SHIELD_HIJACK_DNS)
    clean_fake_ip_list = _sanitize_ipv4_cidrs([fake_ip_cidr])
    clean_fake_ip_cidr = clean_fake_ip_list[0] if clean_fake_ip_list else "198.19.0.0/16"

    bf = _backup_file()
    existing_backup: dict[str, object] = {}
    if bf.exists():
        try:
            existing_backup = json.loads(bf.read_text(encoding="utf-8"))
        except Exception:
            existing_backup = {}

    _write_sysctl(f"net.ipv4.conf.{clean_tun}.rp_filter", "2")

    dns_shield_applied = False
    dns_mode = "none"
    if smhnr_dns_shield:
        if _is_systemd_resolved_active():
            resolvectl = shutil.which("resolvectl") or "resolvectl"
            ok1, _ = _run_root_cmd([resolvectl, "dns", clean_tun, clean_tun_dns], timeout=4.0)
            ok2, _ = _run_root_cmd([resolvectl, "domain", clean_tun, "~."], timeout=4.0)
            ok3, _ = _run_root_cmd([resolvectl, "default-route", clean_tun, "true"], timeout=4.0)
            dns_shield_applied = ok1 and ok2
            dns_mode = "systemd-resolved"
            if not ok3:
                logger.debug("resolvectl default-route returned non-zero (non-fatal)")
        else:
            resolv_path = Path("/etc/resolv.conf")
            if resolv_path.is_symlink():
                dns_mode = "/etc/resolv.conf (symlink — не изменён)"
                dns_shield_applied = False
                logger.warning(
                    "/etc/resolv.conf is a symlink without active systemd-resolved; "
                    "KotAWG will not overwrite it to avoid breaking NetworkManager/openresolv."
                )
            else:
                if "resolv_conf_backup" not in existing_backup and resolv_path.is_file():
                    try:
                        orig = resolv_path.read_text(encoding="utf-8", errors="replace")
                        if clean_tun_dns not in orig:
                            existing_backup["resolv_conf_backup"] = orig
                    except OSError:
                        pass
                try:
                    _write_file_atomic(resolv_path, f"# Managed by KotAWG\nnameserver {clean_tun_dns}\n", mode=0o644)
                    dns_shield_applied = True
                    dns_mode = "/etc/resolv.conf"
                except OSError as exc:
                    logger.warning("Failed to update /etc/resolv.conf: %s", exc)
    else:
        remove_nrpt_dns_shield(clean_tun_dns)

    # Ensure Linux routes ALL internet & Fake-IP traffic through kotawg0 (table 2022)
    # even when AmneziaVPN installs 0.0.0.0/1 & 128.0.0.0/1 in `table main`!
    # Mihomo's auto-route inserts `9001: not from all dport 53 lookup main suppress_prefixlength 0`,
    # which does NOT suppress /1 routes — short-circuiting non-DNS traffic straight to `amn0`
    # while Fake-IP 198.19.0.0/16 gets blackholed!
    added_ip_rules: list[list[str]] = []
    if use_split_slash1 and clean_vpn:
        # 1. Bypass table 2022 for LAN subnets, ALL VPN server /32 endpoints (incl. pre-existing!), and VPN DNS prefixes
        bypass_to_main = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
            *_sanitize_ipv4_cidrs(vpn_endpoint_cidrs, only_slash32=True),
            *_sanitize_ipv4_cidrs(existing_backup.get("added_phys_endpoints") if isinstance(existing_backup.get("added_phys_endpoints"), list) else [], only_slash32=True),
            *_sanitize_ipv4_cidrs(_collect_vpn_dns_prefixes(external_vpn_dns)),
        ]
        prev_rules_raw = existing_backup.get("added_ip_rules") if isinstance(existing_backup.get("added_ip_rules"), list) else []
        already_installed = {tuple(str(x) for x in r) for r in prev_rules_raw if isinstance(r, list)}
        # Deduplicate while preserving order
        seen_bp: set[str] = set()
        for cidr in bypass_to_main:
            if cidr in seen_bp:
                continue
            seen_bp.add(cidr)
            rule_args = ["-4", "rule", "add", "pref", "8995", "to", cidr, "lookup", "main"]
            if tuple(rule_args) not in already_installed:
                _run_root_cmd([_ip_bin(), *rule_args], timeout=3.0)
            added_ip_rules.append(rule_args)

        # 2. Ensure Fake-IP range ALWAYS enters kotawg0 (table 2022)
        fakeip_rule = ["-4", "rule", "add", "pref", "8994", "to", clean_fake_ip_cidr, "lookup", "2022"]
        if tuple(fakeip_rule) not in already_installed:
            _run_root_cmd([_ip_bin(), *fakeip_rule], timeout=3.0)
        added_ip_rules.append(fakeip_rule)

        # 3. Remove ONLY Mihomo's `suppress_prefixlength 0` rule (pref 9000..9010) so AmneziaVPN's /1
        # routes in `main` never bypass kotawg0, while NEVER deleting wg-quick's pref 32764/32765 rule!
        rules_ok, rules_out = _run_root_cmd([_ip_bin(), "-4", "rule", "show"], timeout=3.0)
        if rules_ok:
            for ln in rules_out.splitlines():
                if "suppress_prefixlength 0" in ln and "lookup main" in ln:
                    m_pref = re.match(r"^\s*(\d+):", ln)
                    if m_pref:
                        pref_num = int(m_pref.group(1))
                        if 9000 <= pref_num <= 9010:
                            _run_root_cmd(
                                [_ip_bin(), "-4", "rule", "del", "pref", str(pref_num), "suppress_prefixlength", "0"],
                                timeout=3.0,
                            )

    # Also persist previously added rules so rapid hot-reloads never leak them
    prev_rules = existing_backup.get("added_ip_rules") if isinstance(existing_backup.get("added_ip_rules"), list) else []
    merged_rules: list[list[str]] = []
    seen_rules: set[tuple[str, ...]] = set()
    for r in (*prev_rules, *added_ip_rules):
        if isinstance(r, list):
            rt = tuple(str(x) for x in r)
            if rt not in seen_rules:
                seen_rules.add(rt)
                merged_rules.append(list(rt))

    existing_backup["external_vpn_name"] = clean_vpn
    existing_backup["physical_adapter_name"] = clean_phys
    existing_backup["physical_gateway"] = clean_gw
    existing_backup["tun_name"] = clean_tun
    existing_backup["tun_dns_ip"] = clean_tun_dns
    existing_backup["dns_shield_active"] = dns_shield_applied
    existing_backup["added_ip_rules"] = merged_rules
    try:
        _save_backup_atomic(bf, existing_backup)
    except Exception as exc:
        logger.warning("Could not write Linux route/DNS backup: %s", exc)

    flush_linux_dns_cache()
    parts = [f"TUN {clean_tun} (rp_filter=2)"]
    if clean_vpn:
        parts.append(f"перехват {clean_vpn}")
    if smhnr_dns_shield:
        parts.append(f"DNS-щит Linux ({dns_mode} → {clean_tun_dns}: {'активен' if dns_shield_applied else 'не применился'})")
    overall_ok = (not smhnr_dns_shield) or dns_shield_applied
    return overall_ok, "Маршруты Linux и защита от DNS-утечек активны: " + ", ".join(parts) + "."


def restore_intercept_metrics(
    fallback_vpn_name: str = "",
    fallback_phys_name: str = "",
    fallback_phys_gateway: str = "",
) -> tuple[bool, str]:
    """Restore Linux DNS, rp_filter, and delete temporary KotAWG routes cleanly."""
    if not sys.platform.startswith("linux"):
        return True, ""

    bf = _backup_file()
    data: dict[str, object] = {}
    if bf.exists():
        try:
            data = json.loads(bf.read_text(encoding="utf-8"))
        except Exception:
            data = {}

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        flush_linux_dns_cache()
        return True, ""

    remove_nrpt_dns_shield(str(data.get("tun_dns_ip") or SHIELD_HIJACK_DNS))

    # Remove KotAWG-added ip rules (pref 8994 / 8995) with strict allowlist validation
    added_rules = data.get("added_ip_rules")
    valid_deleted = False
    if isinstance(added_rules, list):
        for r_args in added_rules:
            if _is_valid_kotawg_ip_rule(r_args):
                del_args = ["del" if tok == "add" else str(tok) for tok in r_args]
                _run_root_cmd([_ip_bin(), *del_args], timeout=3.0)
                valid_deleted = True
    if not valid_deleted:
        for pref in ("8994", "8995"):
            for _ in range(64):
                ok_d, _ = _run_root_cmd([_ip_bin(), "-4", "rule", "del", "pref", pref], timeout=2.5)
                if not ok_d:
                    break

    # Remove KotAWG-added /32 physical endpoint routes
    clean_phys = _sanitize_iface(str(data.get("physical_adapter_name") or fallback_phys_name or ""))
    added_eps = _sanitize_ipv4_cidrs(
        data.get("added_phys_endpoints") if isinstance(data.get("added_phys_endpoints"), list) else [],
        only_slash32=True,
    )
    for ep in added_eps:
        cmd = [_ip_bin(), "-4", "route", "del", ep]
        if clean_phys:
            cmd.extend(["dev", clean_phys])
        _run_root_cmd(cmd)

    # Remove ONLY KotAWG-added VPN DNS routes
    clean_vpn = _sanitize_iface(str(data.get("external_vpn_name") or fallback_vpn_name or ""))
    pre_existing_vpn = set(data.get("pre_existing_vpn_routes") or [])
    vpn_dns_pfxs = _sanitize_ipv4_cidrs(
        data.get("vpn_dns_prefixes") if isinstance(data.get("vpn_dns_prefixes"), list) else []
    )
    if clean_vpn:
        for dpfx in vpn_dns_pfxs:
            if dpfx in pre_existing_vpn:
                continue
            _run_root_cmd([_ip_bin(), "-4", "route", "del", dpfx, "dev", clean_vpn])

    # Restore original rp_filter values
    rp_backup = data.get("rp_filter_backup")
    if isinstance(rp_backup, dict):
        for k, v in rp_backup.items():
            if isinstance(k, str) and k.startswith("net.ipv4.conf.") and str(v) in ("0", "1", "2"):
                _write_sysctl(k, str(v))

    flush_linux_dns_cache()
    bf.unlink(missing_ok=True)
    user_bf = get_app_data_dir() / "intercept_metric_backup.json"
    if user_bf != bf:
        try:
            user_bf.unlink(missing_ok=True)
        except OSError:
            pass
    return True, "Маршруты Linux и системный DNS восстановлены."


def cleanup_stale_tun_routes(device_name: str = "kotawg0") -> tuple[bool, list[str]]:
    """Remove any leftover Linux routes bound to kotawg0 and restore DNS shield."""
    messages: list[str] = []
    if not sys.platform.startswith("linux"):
        return True, messages

    if hasattr(os, "geteuid") and os.geteuid() == 0:
        remove_nrpt_dns_shield()
        clean_dev = _sanitize_iface(device_name) or "kotawg0"
        _run_root_cmd([_ip_bin(), "-4", "route", "flush", "dev", clean_dev])
        flush_linux_dns_cache()

    if not is_tun_adapter_present(device_name):
        messages.append(f"Адаптер {device_name} отсутствует — таблица маршрутизации Linux чиста.")
        return True, messages
    messages.append(f"Проверка маршрутов {device_name}: OK")
    return True, messages
