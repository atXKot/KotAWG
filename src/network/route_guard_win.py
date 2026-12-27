"""Windows routing table hygiene, wireguard-nt-safe /1 metric takeover, and SMHNR Zero-DNS-Leak shield."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Iterable, Optional

from network.interface_detector import encode_powershell_utf8, is_tun_adapter_present
from utils.logger import get_app_data_dir

logger = logging.getLogger("netgate.route_guard")

INTERCEPT_VPN_METRIC = 500
NETGATE_TUN_METRIC = 1
SHIELD_HIJACK_DNS = "198.19.0.2"
NRPT_SHIELD_COMMENT = "KotAWG_DNS_Shield"


def _legacy_backup_file() -> Path:
    return get_app_data_dir() / "intercept_metric_backup.json"


def _programdata_backup_file() -> Optional[Path]:
    if sys.platform != "win32":
        return None
    prog_data = os.environ.get("PROGRAMDATA")
    if not prog_data:
        return None
    return Path(prog_data) / "KotAWG" / "intercept_metric_backup.json"


def _backup_file() -> Path:
    """Store route/metric rollback state in ACL-hardened %PROGRAMDATA%\\KotAWG when running elevated."""
    if sys.platform == "win32":
        from utils.privileges import is_admin

        pd_bf = _programdata_backup_file()
        if pd_bf is not None and is_admin():
            try:
                pd_bf.parent.mkdir(parents=True, exist_ok=True)
                return pd_bf
            except OSError:
                pass
    return _legacy_backup_file()


def _save_backup_atomic(bf: Path, data: dict[str, object]) -> None:
    tmp_bf = bf.with_name(f"{bf.name}.{os.getpid()}.tmp")
    try:
        with tmp_bf.open("w", encoding="utf-8") as fp:
            fp.write(json.dumps(data, ensure_ascii=False, indent=2))
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp_bf, bf)
    except Exception:
        try:
            tmp_bf.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def has_pending_route_backup() -> bool:
    """Return True if an uncleaned route/metric backup file exists from an abnormal shutdown."""
    candidates: list[Path] = []
    pd_bf = _programdata_backup_file()
    if pd_bf is not None:
        candidates.append(pd_bf)
    candidates.append(_legacy_backup_file())
    for cand in candidates:
        try:
            if cand.is_file():
                return True
        except OSError:
            continue
    return False


def _sanitize_iface(raw: str) -> str:
    """Validate network interface name against shell metacharacters."""
    s = str(raw or "").strip()
    if not s or len(s) > 64:
        return ""
    if any(ch in s for ch in (";", "&", "|", "$", "`", "\n", "\r", "'", '"')):
        return ""
    return s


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
    """Validate and canonicalize IPv4 CIDRs so untrusted JSON/strings can NEVER inject into PowerShell."""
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


def _run_ps(
    script: str,
    timeout: float = 7.0,
    env_vars: Optional[dict[str, str]] = None,
) -> tuple[bool, str]:
    """Run a PowerShell script via UTF-16LE -EncodedCommand with UTF-8 output and isolated env vars."""
    if sys.platform != "win32":
        return True, ""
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
        return proc.returncode == 0, proc.stdout.strip().lstrip("\ufeff")
    except Exception as exc:
        logger.warning("PowerShell route command failed: %s", exc)
        return False, str(exc)


def flush_windows_dns_cache() -> None:
    if sys.platform == "win32":
        _run_ps("Clear-DnsClientCache", timeout=4.0)


def remove_nrpt_dns_shield() -> bool:
    """Remove KotAWG's NRPT DNS leak-protection rule cleanly without touching physical NIC settings."""
    if sys.platform != "win32":
        return True
    ok, _ = _run_ps(
        """
$ErrorActionPreference = 'SilentlyContinue'
Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $env:NG_NRPT_COMMENT } |
    Remove-DnsClientNrptRule -Force
Clear-DnsClientCache
Write-Output 'NRPT_OFF'
""",
        timeout=4.0,
        env_vars={"NG_NRPT_COMMENT": NRPT_SHIELD_COMMENT},
    )
    return ok


def wait_for_tun_creation(
    device_name: str = "KotAWG",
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


def wait_for_tun_removal(device_name: str = "KotAWG", timeout_sec: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if not is_tun_adapter_present(device_name):
            return True
        time.sleep(0.1)
    return not is_tun_adapter_present(device_name)


def _collect_vpn_dns_prefixes(external_vpn_dns: Optional[list[str]]) -> list[str]:
    """Build explicit /32 (+ 100.64.0.0/10) prefixes for AmneziaVPN internal DNS servers."""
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


def _ps_ensure_route_helper() -> str:
    """PowerShell helper functions that install/remove routes in ActiveStore safely."""
    return r"""
function Ensure-ActiveRoute {
    param(
        [int]$IfIndex,
        [string]$Prefix,
        [string]$NextHop,
        [int]$Metric
    )
    $existing = Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $IfIndex -DestinationPrefix $Prefix -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($existing) { return $true }
    try {
        New-NetRoute -PolicyStore ActiveStore -InterfaceIndex $IfIndex -DestinationPrefix $Prefix -NextHop $NextHop -RouteMetric $Metric -ErrorAction Stop | Out-Null
        return $true
    } catch {
        # Fallback to Win32 route.exe (CreateIpForwardEntry) — works reliably on ephemeral Wintun adapters
        $parts = $Prefix.Split('/')
        $netIp = $parts[0]
        $plen = [int]$parts[1]
        $maskInt = if ($plen -eq 0) { [uint32]0 } else { ([uint32]::MaxValue -shl (32 - $plen)) -band [uint32]::MaxValue }
        $bytes = [System.BitConverter]::GetBytes($maskInt)
        [Array]::Reverse($bytes)
        $maskStr = ($bytes | ForEach-Object { $_.ToString() }) -join '.'
        $mArg = if ($Metric -lt 1) { 1 } else { $Metric }
        & route.exe ADD $netIp MASK $maskStr $NextHop METRIC $mArg IF $IfIndex 2>$null | Out-Null
        $check = Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $IfIndex -DestinationPrefix $Prefix -AddressFamily IPv4 -ErrorAction SilentlyContinue
        return [bool]$check
    }
}
function Remove-ActiveRoute {
    param(
        [int]$IfIndex,
        [string]$Prefix
    )
    $rts = @(Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $IfIndex -DestinationPrefix $Prefix -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    foreach ($rt in $rts) {
        Remove-NetRoute -PolicyStore ActiveStore -InterfaceIndex $IfIndex -DestinationPrefix $Prefix -NextHop $rt.NextHop -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
    }
}
"""


def _capture_host_model_backup(
    existing_backup: dict[str, object],
    physical_adapter_name: str,
    external_vpn_name: str,
) -> dict[str, dict[str, str]]:
    existing = existing_backup.get("host_model_backup")
    if isinstance(existing, dict) and existing:
        return existing  # type: ignore[return-value]

    ok_hm, hm_json = _run_ps(
        """
$ErrorActionPreference = 'SilentlyContinue'
$res = @{}
foreach ($alias in @($env:NG_PHYS, $env:NG_VPN)) {
    if ($alias) {
        $ipif = Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4
        if ($ipif) {
            $res[$alias] = @{
                Forwarding = [string]$ipif.Forwarding
                WeakHostSend = [string]$ipif.WeakHostSend
                WeakHostReceive = [string]$ipif.WeakHostReceive
            }
        }
    }
}
$res | ConvertTo-Json -Compress
""",
        timeout=4.0,
        env_vars={
            "NG_PHYS": physical_adapter_name or "",
            "NG_VPN": external_vpn_name or "",
        },
    )
    if ok_hm and hm_json:
        try:
            parsed = json.loads(hm_json)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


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
    """Pre-install /1 and internal VPN DNS /32 routes & Strong Host Model BEFORE mihomo.exe starts."""
    if sys.platform != "win32":
        return True, ""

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

    if enforce_strong_host:
        hm_backup = _capture_host_model_backup(existing_backup, physical_adapter_name, external_vpn_name)
        if hm_backup and not existing_backup.get("host_model_backup"):
            existing_backup["host_model_backup"] = hm_backup

    # Capture pre-existing routes and exact metric on external VPN BEFORE KotAWG modifies anything
    if external_vpn_name and (
        existing_backup.get("external_vpn_name") != external_vpn_name
        or "pre_existing_vpn_routes" not in existing_backup
    ):
        ok_vr, vr_json = _run_ps(
            """
$ErrorActionPreference = 'SilentlyContinue'
$vpn = Get-NetIPInterface -InterfaceAlias $env:NG_VPN -AddressFamily IPv4
if ($vpn) {
    $pfxs = @(Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 |
        Select-Object -ExpandProperty DestinationPrefix -Unique)
    [PSCustomObject]@{
        Routes = $pfxs
        Metric = [int]$vpn.InterfaceMetric
        AutoMetric = [string]$vpn.AutomaticMetric
    } | ConvertTo-Json -Depth 3 -Compress
}
""",
            timeout=4.0,
            env_vars={"NG_VPN": external_vpn_name},
        )
        if ok_vr and vr_json:
            try:
                parsed_vr = json.loads(vr_json)
                if isinstance(parsed_vr, dict):
                    raw_r = parsed_vr.get("Routes") or []
                    if isinstance(raw_r, str):
                        raw_r = [raw_r]
                    existing_backup["external_vpn_name"] = external_vpn_name
                    existing_backup["pre_existing_vpn_routes"] = _sanitize_ipv4_cidrs(raw_r)
                    m_val = int(parsed_vr.get("Metric") or 0)
                    if 0 < m_val < INTERCEPT_VPN_METRIC:
                        existing_backup["original_metric"] = m_val
                    existing_backup["original_auto_metric"] = str(parsed_vr.get("AutoMetric") or "Disabled")
            except Exception:
                pass

    # Track which /32 endpoint routes were NOT already on the physical adapter
    if physical_adapter_name and ep_cidrs and "pre_existing_phys_routes" not in existing_backup:
        ok_pr, pr_json = _run_ps(
            """
$ErrorActionPreference = 'SilentlyContinue'
$phys = Get-NetIPInterface -InterfaceAlias $env:NG_PHYS -AddressFamily IPv4
if ($phys) {
    @(Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $phys.ifIndex -AddressFamily IPv4 |
        Select-Object -ExpandProperty DestinationPrefix -Unique) | ConvertTo-Json -Compress
}
""",
            timeout=4.0,
            env_vars={"NG_PHYS": physical_adapter_name},
        )
        if ok_pr and pr_json:
            try:
                parsed_pr = json.loads(pr_json)
                if isinstance(parsed_pr, str):
                    parsed_pr = [parsed_pr]
                if isinstance(parsed_pr, list):
                    existing_backup["pre_existing_phys_routes"] = _sanitize_ipv4_cidrs(parsed_pr)
            except Exception:
                pass

    prev_phys_eps = _sanitize_ipv4_cidrs(
        existing_backup.get("added_phys_endpoints") if isinstance(existing_backup.get("added_phys_endpoints"), list) else [],
        only_slash32=True,
    )
    pre_phys_set = set(
        _sanitize_ipv4_cidrs(
            existing_backup.get("pre_existing_phys_routes") if isinstance(existing_backup.get("pre_existing_phys_routes"), list) else []
        )
    )
    for ep in ep_cidrs:
        if ep not in pre_phys_set and ep not in prev_phys_eps:
            prev_phys_eps.append(ep)
    if prev_phys_eps:
        existing_backup["added_phys_endpoints"] = prev_phys_eps
    if physical_adapter_name:
        existing_backup["physical_adapter_name"] = physical_adapter_name
    if clean_gw:
        existing_backup["physical_gateway"] = clean_gw
    if vpn_dns_prefixes:
        prev_dns = _sanitize_ipv4_cidrs(
            existing_backup.get("vpn_dns_prefixes") if isinstance(existing_backup.get("vpn_dns_prefixes"), list) else []
        )
        existing_backup["vpn_dns_prefixes"] = list(dict.fromkeys(prev_dns + vpn_dns_prefixes))

    try:
        _save_backup_atomic(bf, existing_backup)
    except Exception as exc:
        logger.error("Could not write Windows pre-apply route backup: %s", exc)
        return False, f"Не удалось сохранить бэкап маршрутов перед их изменением: {exc}"

    ps_dns_pfx_arr = "@(" + ",".join(f"'{p}'" for p in vpn_dns_prefixes) + ")"
    ps_ep_arr = "@(" + ",".join(f"'{c}'" for c in ep_cidrs) + ")"
    # Keep IP Forwarding intact on physical NIC so WSL2 / Docker / Hyper-V / Hotspot NAT never breaks!
    ps_strong_phys = (
        "if ($phys.WeakHostSend -eq 'Enabled' -or $phys.WeakHostReceive -eq 'Enabled') { "
        "Set-NetIPInterface -InterfaceIndex $phys.ifIndex -AddressFamily IPv4 "
        "-WeakHostSend Disabled -WeakHostReceive Disabled }"
        if enforce_strong_host
        else ""
    )
    ps_strong_vpn_flags = (
        " -Forwarding Disabled -WeakHostSend Disabled -WeakHostReceive Disabled"
        if enforce_strong_host
        else ""
    )
    ps_slash1_phys = (
        "foreach ($pfx in @('0.0.0.0/1', '128.0.0.0/1')) { "
        "Ensure-ActiveRoute -IfIndex $phys.ifIndex -Prefix $pfx -NextHop $env:NG_GW -Metric 10 | Out-Null }"
        if use_split_slash1
        else ""
    )
    ps_slash1_vpn = (
        "foreach ($pfx in @('0.0.0.0/1', '128.0.0.0/1')) { "
        "Ensure-ActiveRoute -IfIndex $vpn.ifIndex -Prefix $pfx -NextHop $vpnNextHop -Metric 10 | Out-Null }"
        if use_split_slash1
        else ""
    )

    ps_script = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        + _ps_ensure_route_helper()
        + f"""
if ($env:NG_PHYS -and $env:NG_GW) {{
    $phys = Get-NetIPInterface -InterfaceAlias $env:NG_PHYS -AddressFamily IPv4
    if ($phys) {{
        {ps_strong_phys}
        {ps_slash1_phys}
        foreach ($ep in {ps_ep_arr}) {{
            Ensure-ActiveRoute -IfIndex $phys.ifIndex -Prefix $ep -NextHop $env:NG_GW -Metric 1 | Out-Null
        }}
    }}
}}
if ($env:NG_VPN) {{
    $vpn = Get-NetIPInterface -InterfaceAlias $env:NG_VPN -AddressFamily IPv4
    if ($vpn) {{
        $vpnRt = Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 |
            Where-Object {{ $_.DestinationPrefix -in @('0.0.0.0/0', '0.0.0.0/1') }} |
            Select-Object -First 1
        $vpnNextHop = if ($vpnRt -and $vpnRt.NextHop) {{ [string]$vpnRt.NextHop }} else {{ '0.0.0.0' }}
        if ($vpn.Forwarding -eq 'Enabled' -or $vpn.WeakHostSend -eq 'Enabled' -or $vpn.WeakHostReceive -eq 'Enabled') {{
            Set-NetIPInterface -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 -InterfaceMetric {INTERCEPT_VPN_METRIC}{ps_strong_vpn_flags}
        }} else {{
            Set-NetIPInterface -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 -InterfaceMetric {INTERCEPT_VPN_METRIC}
        }}
        {ps_slash1_vpn}
        foreach ($dpfx in {ps_dns_pfx_arr}) {{
            Ensure-ActiveRoute -IfIndex $vpn.ifIndex -Prefix $dpfx -NextHop $vpnNextHop -Metric 1 | Out-Null
        }}
    }}
}}
Write-Output 'PRE_OK'
"""
    )
    ok, out = _run_ps(
        ps_script,
        timeout=6.0,
        env_vars={
            "NG_PHYS": physical_adapter_name or "",
            "NG_GW": clean_gw,
            "NG_VPN": external_vpn_name or "",
        },
    )
    return (ok and "PRE_OK" in out), out


def apply_intercept_metrics(
    external_vpn_name: str,
    original_metric: Optional[int],
    physical_adapter_name: str = "",
    physical_gateway: str = "",
    tun_name: str = "KotAWG",
    external_vpn_dns: Optional[list[str]] = None,
    vpn_endpoint_cidrs: Optional[list[str]] = None,
    use_split_slash1: bool = True,
    smhnr_dns_shield: bool = True,
    enforce_strong_host: bool = True,
    tun_dns_ip: str = SHIELD_HIJACK_DNS,
) -> tuple[bool, str]:
    """Configure Windows ActiveStore routing & NRPT DNS shield cleanly without mutating physical NIC settings."""
    if sys.platform != "win32":
        return True, ""

    existing_backup: dict[str, object] = {}
    bf = _backup_file()
    if bf.exists():
        try:
            existing_backup = json.loads(bf.read_text(encoding="utf-8"))
        except Exception:
            existing_backup = {}

    clean_gw = _sanitize_ipv4_addr(physical_gateway)
    clean_tun_dns = _sanitize_ipv4_addr(tun_dns_ip, default=SHIELD_HIJACK_DNS)
    vpn_dns_prefixes = _sanitize_ipv4_cidrs(_collect_vpn_dns_prefixes(external_vpn_dns))
    ep_cidrs = _sanitize_ipv4_cidrs(vpn_endpoint_cidrs, only_slash32=True)

    ps_dns_pfx_arr = "@(" + ",".join(f"'{p}'" for p in vpn_dns_prefixes) + ")"
    ps_ep_arr = "@(" + ",".join(f"'{c}'" for c in ep_cidrs) + ")"

    host_model_backup = _capture_host_model_backup(existing_backup, physical_adapter_name, external_vpn_name)

    orig_m = existing_backup.get("original_metric")
    if orig_m is None or existing_backup.get("external_vpn_name") != external_vpn_name:
        orig_m = int(original_metric) if (original_metric is not None and original_metric < INTERCEPT_VPN_METRIC) else 5
    try:
        safe_orig_m = int(orig_m)
    except (TypeError, ValueError):
        safe_orig_m = 5

    prev_dns_pfxs = _sanitize_ipv4_cidrs(
        existing_backup.get("vpn_dns_prefixes") if isinstance(existing_backup.get("vpn_dns_prefixes"), list) else []
    )
    merged_dns_pfxs = list(dict.fromkeys(prev_dns_pfxs + vpn_dns_prefixes))

    # Kernel-level LAN supernet bypass on the physical NIC (beats KotAWG /1 routes while preserving
    # any /24 On-Link ICS subnet such as 192.168.137.0/24 on a second NIC by Longest Prefix Match!).
    # Only add the RFC1918 supernet matching physical_gateway AND never colliding with VPN DNS subnets.
    lan_bypass_pfxs: list[str] = []
    if use_split_slash1 and clean_gw:
        try:
            gw_ip = ipaddress.ip_address(clean_gw)
            vpn_dns_objs = []
            for d_raw in (external_vpn_dns or []):
                try:
                    vpn_dns_objs.append(ipaddress.ip_address(str(d_raw).strip()))
                except ValueError:
                    pass
            for supernet_str in ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"):
                snet = ipaddress.ip_network(supernet_str)
                if gw_ip in snet and not any(dip in snet for dip in vpn_dns_objs):
                    lan_bypass_pfxs.append(supernet_str)
                    break
        except ValueError:
            pass
    prev_lan_pfxs = _sanitize_ipv4_cidrs(
        existing_backup.get("added_phys_lan_routes") if isinstance(existing_backup.get("added_phys_lan_routes"), list) else []
    )
    pre_phys_set = set(
        _sanitize_ipv4_cidrs(
            existing_backup.get("pre_existing_phys_routes") if isinstance(existing_backup.get("pre_existing_phys_routes"), list) else []
        )
    )
    merged_lan_pfxs = list(prev_lan_pfxs)
    for lp in lan_bypass_pfxs:
        if lp not in pre_phys_set and lp not in merged_lan_pfxs:
            merged_lan_pfxs.append(lp)
    ps_lan_arr = "@(" + ",".join(f"'{p}'" for p in lan_bypass_pfxs) + ")"

    backup = {
        "external_vpn_name": external_vpn_name,
        "original_metric": safe_orig_m,
        "original_auto_metric": str(existing_backup.get("original_auto_metric") or "Disabled"),
        "pre_existing_vpn_routes": _sanitize_ipv4_cidrs(
            existing_backup.get("pre_existing_vpn_routes") if isinstance(existing_backup.get("pre_existing_vpn_routes"), list) else []
        ),
        "pre_existing_phys_routes": _sanitize_ipv4_cidrs(
            existing_backup.get("pre_existing_phys_routes") if isinstance(existing_backup.get("pre_existing_phys_routes"), list) else []
        ),
        "added_phys_endpoints": _sanitize_ipv4_cidrs(
            existing_backup.get("added_phys_endpoints") if isinstance(existing_backup.get("added_phys_endpoints"), list) else [],
            only_slash32=True,
        ),
        "added_phys_lan_routes": merged_lan_pfxs,
        "physical_adapter_name": physical_adapter_name,
        "physical_gateway": clean_gw or _sanitize_ipv4_addr(str(existing_backup.get("physical_gateway") or "")),
        "vpn_dns_prefixes": merged_dns_pfxs,
        "host_model_backup": host_model_backup,
        "nrpt_shield": bool(smhnr_dns_shield),
        "tun_dns_ip": clean_tun_dns,
    }
    try:
        _save_backup_atomic(bf, backup)
    except Exception as exc:
        logger.warning("Could not write route/DNS backup: %s", exc)

    ps_strong_flags = (
        " -Forwarding Disabled -WeakHostSend Disabled -WeakHostReceive Disabled"
        if enforce_strong_host
        else ""
    )
    # Never disable Forwarding on physical NIC (preserves WSL2/Docker/Hyper-V/Hotspot NAT)
    ps_strong_phys_if_needed = (
        "if ($phys.WeakHostSend -eq 'Enabled' -or $phys.WeakHostReceive -eq 'Enabled') { "
        "Set-NetIPInterface -InterfaceIndex $phys.ifIndex -AddressFamily IPv4 "
        "-WeakHostSend Disabled -WeakHostReceive Disabled }"
        if enforce_strong_host
        else ""
    )
    ps_tun_routes = (
        """foreach ($pfx in @('0.0.0.0/1', '128.0.0.0/1')) {
    if (-not (Ensure-ActiveRoute -IfIndex $tun.ifIndex -Prefix $pfx -NextHop '0.0.0.0' -Metric 0)) {
        $okTun = $false
    }
}
Remove-ActiveRoute -IfIndex $tun.ifIndex -Prefix '0.0.0.0/0'
# Demote multicast on KotAWG (metric=1) so mDNS/SSDP/DLNA/SMB discovery stays on physical & ICS NICs!
$mcRt = Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $tun.ifIndex -DestinationPrefix '224.0.0.0/4' -AddressFamily IPv4 -ErrorAction SilentlyContinue
if ($mcRt) {
    Set-NetRoute -PolicyStore ActiveStore -InterfaceIndex $tun.ifIndex -DestinationPrefix '224.0.0.0/4' -AddressFamily IPv4 -RouteMetric 9999 -ErrorAction SilentlyContinue
}"""
        if use_split_slash1
        else ""
    )
    ps_phys_routes = (
        """foreach ($pfx in @('0.0.0.0/1', '128.0.0.0/1')) {
            if (-not (Ensure-ActiveRoute -IfIndex $phys.ifIndex -Prefix $pfx -NextHop $env:NG_GW -Metric 10)) {
                $okPhys = $false
            }
        }"""
        if use_split_slash1
        else ""
    )
    ps_vpn_routes = (
        """foreach ($pfx in @('0.0.0.0/1', '128.0.0.0/1')) {
            if (-not (Ensure-ActiveRoute -IfIndex $vpn.ifIndex -Prefix $pfx -NextHop $vpnNextHop -Metric 10)) {
                $okVpn = $false
            }
        }"""
        if use_split_slash1
        else ""
    )
    ps_smhnr_block = (
        """$nrptOk = $false
Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $env:NG_NRPT_COMMENT } |
    Remove-DnsClientNrptRule -Force
try {
    Add-DnsClientNrptRule -Namespace '.' -NameServers @($env:NG_TUN_DNS) -Comment $env:NG_NRPT_COMMENT -ErrorAction Stop | Out-Null
    $nrptOk = $true
} catch {
    $nrptOk = $false
}"""
        if smhnr_dns_shield
        else """Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $env:NG_NRPT_COMMENT } |
    Remove-DnsClientNrptRule -Force
$nrptOk = $true"""
    )

    ps_script = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        + _ps_ensure_route_helper()
        + f"""
$tun = Get-NetIPInterface -InterfaceAlias $env:NG_TUN -AddressFamily IPv4
if (-not $tun) {{
    Write-Output 'TUN_NOT_FOUND'
    exit 1
}}
$fixedFlags = @()
# Detect Windows Control Panel ICS (SharedAccess / 192.168.137.1) or router forwarding across ANY non-VPN NIC
$icsActive = $false
$icsSvc = Get-Service -Name 'SharedAccess' -ErrorAction SilentlyContinue
if ($icsSvc -and $icsSvc.Status -eq 'Running') {{
    $icsActive = $true
}}
if (-not $icsActive) {{
    $anyFwd = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {{ $_.Forwarding -eq 'Enabled' -and $_.InterfaceAlias -ne $env:NG_VPN }})
    if ($anyFwd.Count -gt 0) {{
        $icsActive = $true
    }}
}}
if (-not $icsActive) {{
    $icsIp = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {{ $_.IPAddress -eq '192.168.137.1' }})
    if ($icsIp.Count -gt 0) {{
        $icsActive = $true
    }}
}}
$ipRouterPre = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters' -Name 'IPEnableRouter' -ErrorAction SilentlyContinue).IPEnableRouter
if ($ipRouterPre -eq 1) {{
    $icsActive = $true
}}
if ($icsActive) {{
    # ICS / Internet Connection Sharing to a second NIC detected: keep Forwarding Enabled on KotAWG!
    Set-NetIPInterface -InterfaceIndex $tun.ifIndex -AddressFamily IPv4 -InterfaceMetric {NETGATE_TUN_METRIC} -Forwarding Enabled -WeakHostSend Disabled -WeakHostReceive Disabled
}} else {{
    if ($tun.Forwarding -eq 'Enabled' -or $tun.WeakHostSend -eq 'Enabled') {{
        $fixedFlags += ($env:NG_TUN + "(Fwd=" + $tun.Forwarding + ",WHS=" + $tun.WeakHostSend + ")")
    }}
    Set-NetIPInterface -InterfaceIndex $tun.ifIndex -AddressFamily IPv4 -InterfaceMetric {NETGATE_TUN_METRIC}{ps_strong_flags}
}}

$okTun = $true
{ps_tun_routes}

$okPhys = $true
if ($env:NG_PHYS -and $env:NG_GW) {{
    $phys = Get-NetIPInterface -InterfaceAlias $env:NG_PHYS -AddressFamily IPv4
    if ($phys) {{
        if ($phys.WeakHostSend -eq 'Enabled' -or $phys.WeakHostReceive -eq 'Enabled') {{
            $fixedFlags += ($env:NG_PHYS + "(WHS=" + $phys.WeakHostSend + ")")
        }}
        {ps_strong_phys_if_needed}
        {ps_phys_routes}
        foreach ($lpfx in {ps_lan_arr}) {{
            Ensure-ActiveRoute -IfIndex $phys.ifIndex -Prefix $lpfx -NextHop $env:NG_GW -Metric 5 | Out-Null
        }}
        foreach ($ep in {ps_ep_arr}) {{
            Ensure-ActiveRoute -IfIndex $phys.ifIndex -Prefix $ep -NextHop $env:NG_GW -Metric 1 | Out-Null
        }}
    }}
}}

$okVpn = $true
$vpnDiag = ''
if ($env:NG_VPN) {{
    $vpn = Get-NetIPInterface -InterfaceAlias $env:NG_VPN -AddressFamily IPv4
    if ($vpn) {{
        $vpnRt = Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 |
            Where-Object {{ $_.DestinationPrefix -in @('0.0.0.0/0', '0.0.0.0/1') }} |
            Select-Object -First 1
        $vpnNextHop = if ($vpnRt -and $vpnRt.NextHop) {{ [string]$vpnRt.NextHop }} else {{ '0.0.0.0' }}
        if ($vpn.Forwarding -eq 'Enabled' -or $vpn.WeakHostSend -eq 'Enabled') {{
            $fixedFlags += ($env:NG_VPN + "(Fwd=" + $vpn.Forwarding + ",WHS=" + $vpn.WeakHostSend + ")")
            Set-NetIPInterface -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 -InterfaceMetric {INTERCEPT_VPN_METRIC}{ps_strong_flags}
        }} else {{
            Set-NetIPInterface -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 -InterfaceMetric {INTERCEPT_VPN_METRIC}
        }}
        {ps_vpn_routes}
        foreach ($dpfx in {ps_dns_pfx_arr}) {{
            if (-not (Ensure-ActiveRoute -IfIndex $vpn.ifIndex -Prefix $dpfx -NextHop $vpnNextHop -Metric 1)) {{
                $okVpn = $false
            }}
        }}
        $vpnAfter = Get-NetIPInterface -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4
        $vpnRoutes = (Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 |
            Where-Object {{ $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','100.64.0.1/32','100.64.0.0/10') }} |
            ForEach-Object {{ "$($_.DestinationPrefix)->$($_.NextHop)(m$($_.RouteMetric))" }}) -join ','
        $vpnDiag = "if$($vpn.ifIndex):Fwd=$($vpnAfter.Forwarding),WHS=$($vpnAfter.WeakHostSend),routes=[$vpnRoutes]"
    }}
}}

{ps_smhnr_block}

$ipRouter = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters' -Name 'IPEnableRouter' -ErrorAction SilentlyContinue).IPEnableRouter
Clear-DnsClientCache
$fixStr = $fixedFlags -join ';'
Write-Output "OK|TUN=$okTun|PHYS=$okPhys|VPN=$okVpn|NRPT=$nrptOk|ROUTER=$ipRouter|FIXED=$fixStr|DIAG=$vpnDiag"
"""
    )
    ok, out = _run_ps(
        ps_script,
        timeout=8.0,
        env_vars={
            "NG_TUN": tun_name,
            "NG_PHYS": physical_adapter_name or "",
            "NG_GW": clean_gw,
            "NG_VPN": external_vpn_name or "",
            "NG_TUN_DNS": clean_tun_dns,
            "NG_NRPT_COMMENT": NRPT_SHIELD_COMMENT,
        },
    )
    if ok and "OK|" in out:
        ok_line = next((ln for ln in reversed(out.splitlines()) if "OK|" in ln), out.splitlines()[-1])
        all_routes_ok = "TUN=True" in ok_line and "PHYS=True" in ok_line and "VPN=True" in ok_line
        fields: dict[str, str] = {}
        for part in ok_line.split("|"):
            if "=" in part:
                k, v = part.split("=", 1)
                fields[k.strip()] = v.strip()

        parts = [f"{tun_name} (/1 метрика {NETGATE_TUN_METRIC}, без 0.0.0.0/0)"]
        if external_vpn_name:
            dns_note = f", DNS-маршруты {', '.join(vpn_dns_prefixes)}" if vpn_dns_prefixes else ""
            parts.append(f"перехват {external_vpn_name} (/1 метрика {INTERCEPT_VPN_METRIC}{dns_note})")
        if smhnr_dns_shield:
            nrpt_state = "активен" if fields.get("NRPT") == "True" else "не применился"
            parts.append(f"DNS-щит NRPT ({clean_tun_dns}: {nrpt_state}, без изменения {physical_adapter_name or 'NIC'})")
        if fields.get("FIXED"):
            parts.append(f"защита WeakHost: {fields['FIXED']}")
        if fields.get("ROUTER") == "1":
            parts.append("ВНИМАНИЕ: в реестре включён IPEnableRouter=1 (может вызывать loopback!)")
        if fields.get("DIAG"):
            parts.append(f"[{fields['DIAG']}]")
        status_prefix = (
            "Маршруты (ActiveStore) и защита от DNS-утечек активны: "
            if all_routes_ok
            else f"Внимание — часть маршрутов не применилась ({out}): "
        )
        return all_routes_ok, status_prefix + ", ".join(parts) + "."
    return False, f"Предупреждение при настройке маршрутов/DNS-щита: {out}"


def restore_intercept_metrics(
    fallback_vpn_name: str = "",
    fallback_phys_name: str = "",
    fallback_phys_gateway: str = "",
) -> tuple[bool, str]:
    """Remove NRPT DNS shield and temporary ActiveStore /1 & VPN DNS routes cleanly without disturbing physical NIC."""
    if sys.platform != "win32":
        return True, ""

    bf = _backup_file()
    legacy_bf = _legacy_backup_file()
    read_bf = bf if bf.exists() else (legacy_bf if legacy_bf.exists() else bf)
    data: dict[str, object] = {}
    if read_bf.exists():
        try:
            data = json.loads(read_bf.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    elif not fallback_vpn_name and not fallback_phys_name:
        remove_nrpt_dns_shield()
        return True, ""

    vpn_name = str(data.get("external_vpn_name") or fallback_vpn_name or "").strip()
    try:
        orig_metric = max(1, int(data.get("original_metric", 5) or 5))
    except (TypeError, ValueError):
        orig_metric = 5
    orig_auto_metric = str(data.get("original_auto_metric") or "Disabled").strip()

    pre_existing_vpn_routes = set(
        _sanitize_ipv4_cidrs(
            data.get("pre_existing_vpn_routes") if isinstance(data.get("pre_existing_vpn_routes"), list) else []
        )
    )
    added_phys_endpoints = _sanitize_ipv4_cidrs(
        data.get("added_phys_endpoints") if isinstance(data.get("added_phys_endpoints"), list) else [],
        only_slash32=True,
    )
    added_phys_lan_routes = _sanitize_ipv4_cidrs(
        data.get("added_phys_lan_routes") if isinstance(data.get("added_phys_lan_routes"), list) else []
    )
    phys_backup = data.get("physical_dns_backup") or {}
    phys_name = str(
        (phys_backup.get("Adapter") if isinstance(phys_backup, dict) else "")
        or data.get("physical_adapter_name")
        or fallback_phys_name
        or ""
    ).strip()
    phys_gw = _sanitize_ipv4_addr(str(data.get("physical_gateway") or fallback_phys_gateway or ""))
    vpn_dns_prefixes = _sanitize_ipv4_cidrs(
        data.get("vpn_dns_prefixes") if isinstance(data.get("vpn_dns_prefixes"), list) else []
    )
    host_model_backup = data.get("host_model_backup") or {}

    candidate_vpn_rm = list(
        dict.fromkeys(["0.0.0.0/1", "128.0.0.0/1", "100.64.0.1/32", "100.64.0.0/10"] + vpn_dns_prefixes)
    )
    vpn_remove_pfxs = [p for p in candidate_vpn_rm if p not in pre_existing_vpn_routes]
    ps_vpn_rm_arr = "@(" + ",".join(f"'{p}'" for p in vpn_remove_pfxs) + ")"
    phys_remove_pfxs = list(dict.fromkeys(["0.0.0.0/1", "128.0.0.0/1"] + added_phys_endpoints + added_phys_lan_routes))
    ps_phys_rm_arr = "@(" + ",".join(f"'{p}'" for p in phys_remove_pfxs) + ")"
    ps_restore_vpn_metric = (
        "Set-NetIPInterface -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 -AutomaticMetric Enabled"
        if orig_auto_metric.lower() == "enabled"
        else f"Set-NetIPInterface -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4 -InterfaceMetric {orig_metric}"
    )

    hm_entries: list[dict[str, str]] = []
    if isinstance(host_model_backup, dict):
        for alias, vals in host_model_backup.items():
            if not alias or not isinstance(vals, dict):
                continue
            fwd = "Enabled" if str(vals.get("Forwarding")) == "Enabled" else "Disabled"
            whs = "Enabled" if str(vals.get("WeakHostSend")) == "Enabled" else "Disabled"
            whr = "Enabled" if str(vals.get("WeakHostReceive")) == "Enabled" else "Disabled"
            if "Enabled" in (fwd, whs, whr):
                hm_entries.append({"Alias": str(alias), "Fwd": fwd, "Whs": whs, "Whr": whr})
    hm_json_str = json.dumps(hm_entries, ensure_ascii=False)

    ps_script = (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        + _ps_ensure_route_helper()
        + f"""
$bounced = $false

# 1. Remove KotAWG NRPT DNS shield rule (zero-touch on physical NIC)
Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq $env:NG_NRPT_COMMENT }} |
    Remove-DnsClientNrptRule -Force

# 2. Clean ONLY temporary ActiveStore /1 (+ KotAWG-added /32) routes on physical adapter
if ($env:NG_PHYS) {{
    $phys = Get-NetIPInterface -InterfaceAlias $env:NG_PHYS -AddressFamily IPv4
    if ($phys) {{
        foreach ($pfx in {ps_phys_rm_arr}) {{
            Remove-ActiveRoute -IfIndex $phys.ifIndex -Prefix $pfx
        }}
        if ($env:NG_GW) {{
            $defRt = Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $phys.ifIndex -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4
            if (-not $defRt) {{
                New-NetRoute -PolicyStore ActiveStore -InterfaceIndex $phys.ifIndex -DestinationPrefix '0.0.0.0/0' -NextHop $env:NG_GW -RouteMetric 0 | Out-Null
            }}
        }}
    }}
    $curDns = @((Get-DnsClientServerAddress -InterfaceAlias $env:NG_PHYS -AddressFamily IPv4).ServerAddresses)
    if ($curDns -contains '{SHIELD_HIJACK_DNS}') {{
        Set-DnsClientServerAddress -InterfaceAlias $env:NG_PHYS -ResetServerAddresses
    }}
}}

# 3. Remove ONLY KotAWG-added temporary ActiveStore routes from external VPN and restore its original priority metric
$vpnActive = $false
$vpnDiag = 'none'
if ($env:NG_VPN) {{
    $vpn = Get-NetIPInterface -InterfaceAlias $env:NG_VPN -AddressFamily IPv4
    if ($vpn) {{
        $vpnAd = Get-NetAdapter -InterfaceIndex $vpn.ifIndex -ErrorAction SilentlyContinue
        if ($vpnAd -and $vpnAd.Status -eq 'Up') {{
            $vpnActive = $true
        }}
        $rmList = {ps_vpn_rm_arr}
        if ($rmList.Count -gt 0) {{
            $vpnHasDefault = [bool](Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $vpn.ifIndex -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4)
            $safeRm = if ($vpnHasDefault) {{ $rmList }} else {{ @($rmList | Where-Object {{ $_ -notin @('0.0.0.0/1', '128.0.0.0/1') }}) }}
            foreach ($pfx in $safeRm) {{
                Remove-ActiveRoute -IfIndex $vpn.ifIndex -Prefix $pfx
            }}
        }}
        {ps_restore_vpn_metric}
        $vpnAfter = Get-NetIPInterface -InterfaceIndex $vpn.ifIndex -AddressFamily IPv4
        $vpnDiag = ($env:NG_VPN + "(up=" + $vpnActive + ",m=" + $vpnAfter.InterfaceMetric + ")")
    }}
}}

# 4. Restore original Forwarding/WeakHost settings safely from JSON env payload
if ($env:NG_HM_JSON) {{
    $hmList = @($env:NG_HM_JSON | ConvertFrom-Json)
    foreach ($item in $hmList) {{
        if ($item -and $item.Alias) {{
            Set-NetIPInterface -InterfaceAlias ([string]$item.Alias) -AddressFamily IPv4 `
                -Forwarding ([string]$item.Fwd) -WeakHostSend ([string]$item.Whs) -WeakHostReceive ([string]$item.Whr)
        }}
    }}
}}
Clear-DnsClientCache

# 5. Fast safety net: if an UP physical adapter lost ALL active IPv4 routes, auto-restart it cleanly
if ($env:NG_PHYS) {{
    $physAd = Get-NetAdapter -Name $env:NG_PHYS -ErrorAction SilentlyContinue
    $physNow = if ($physAd -and $physAd.Status -eq 'Up') {{ Get-NetIPInterface -InterfaceAlias $env:NG_PHYS -AddressFamily IPv4 }} else {{ $null }}
    if ($physNow) {{
        $allIfRoutes = @(Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $physNow.ifIndex -AddressFamily IPv4 |
            Where-Object {{ $_.DestinationPrefix -notlike '224.*' -and $_.DestinationPrefix -ne '255.255.255.255/32' -and $_.DestinationPrefix -notlike '127.*' }})
        if ($allIfRoutes.Count -eq 0) {{
            $bounced = $true
            Restart-NetAdapter -Name $env:NG_PHYS -Confirm:$false
            for ($i = 0; $i -lt 10; $i++) {{
                Start-Sleep -Milliseconds 350
                $ad = Get-NetAdapter -Name $env:NG_PHYS -ErrorAction SilentlyContinue
                if ($ad -and $ad.Status -eq 'Up') {{
                    $ip = Get-NetIPAddress -InterfaceAlias $env:NG_PHYS -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                        Where-Object {{ $_.IPAddress -notlike '169.254.*' }}
                    if ($ip) {{ break }}
                }}
            }}
            Clear-DnsClientCache
        }}
    }}
}}

Write-Output "RESTORED|BOUNCED=$bounced|VPN=$vpnDiag"
"""
    )
    ok, out = _run_ps(
        ps_script,
        timeout=12.0,
        env_vars={
            "NG_PHYS": phys_name,
            "NG_GW": phys_gw,
            "NG_VPN": vpn_name,
            "NG_HM_JSON": hm_json_str,
            "NG_NRPT_COMMENT": NRPT_SHIELD_COMMENT,
        },
    )
    if ok and "RESTORED|" in out:
        bf.unlink(missing_ok=True)
        if legacy_bf != bf:
            try:
                legacy_bf.unlink(missing_ok=True)
            except OSError:
                pass
        last_line = next((ln for ln in reversed(out.splitlines()) if "RESTORED|" in ln), out.splitlines()[-1])
        if "BOUNCED=True" in last_line:
            return True, f"Маршруты восстановлены; выполнен авто-перезапуск адаптера {phys_name}."
        return True, f"Маршруты и DNS-щит восстановлены ({last_line})."
    logger.warning("restore_intercept_metrics did not confirm RESTORED (ok=%s, out=%s)", ok, out)
    return False, f"Предупреждение при восстановлении маршрутов/DNS: {out}"


def cleanup_stale_tun_routes(device_name: str = "KotAWG") -> tuple[bool, list[str]]:
    """Remove any leftover Windows IPv4/IPv6 routes bound to KotAWG and any stale NRPT shield after an abnormal exit."""
    messages: list[str] = []
    if sys.platform != "win32":
        return True, messages

    remove_nrpt_dns_shield()
    ps_script = """
$ErrorActionPreference = 'SilentlyContinue'
$adapter = Get-NetAdapter -Name $env:NG_DEV
if ($adapter) {
    $idx = [int]$adapter.ifIndex
    $routes = @(Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $idx)
    if ($routes.Count -gt 0) {
        foreach ($rt in $routes) {
            Remove-NetRoute -PolicyStore ActiveStore -InterfaceIndex $idx -DestinationPrefix $rt.DestinationPrefix -NextHop $rt.NextHop -Confirm:$false -ErrorAction SilentlyContinue
        }
        Write-Output "REMOVED_ROUTES:$($routes.Count)"
    } else {
        Write-Output "NO_ROUTES"
    }
} else {
    Write-Output "ADAPTER_ABSENT"
}
"""
    ok, out = _run_ps(ps_script, timeout=6.0, env_vars={"NG_DEV": device_name})
    if "ADAPTER_ABSENT" in out:
        messages.append(f"Адаптер {device_name} отсутствует — таблица маршрутизации Windows чиста.")
        return True, messages
    if "REMOVED_ROUTES:" in out:
        messages.append(f"Очищены остаточные маршруты {device_name}: {out}")
        return not is_tun_adapter_present(device_name), messages
    messages.append(f"Проверка маршрутов {device_name}: {out or 'OK'}")
    return ok and (not is_tun_adapter_present(device_name)), messages
