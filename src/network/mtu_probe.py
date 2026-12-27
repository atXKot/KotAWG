"""Path MTU Discovery (PMTUD) utility using ICMP Don't Fragment binary search across multiple hosts."""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass, field
from typing import Callable, Optional

# Public endpoints routed through the VPN tunnel for PMTU measurement
DEFAULT_MTU_HOSTS: tuple[str, ...] = (
    "1.1.1.1",
    "8.8.8.8",
)

# IPv4 (20 bytes) + ICMP echo header (8 bytes)
_IPV4_ICMP_OVERHEAD = 28
# IPv6 minimum MTU is 1280; standard Ethernet maximum is 1500
MIN_PAYLOAD = 1280 - _IPV4_ICMP_OVERHEAD  # 1252
MAX_PAYLOAD = 1500 - _IPV4_ICMP_OVERHEAD  # 1472


@dataclass
class MtuHostMeasurement:
    host: str
    mtu: Optional[int]
    ok: bool


@dataclass
class MtuProbeResult:
    current_mtu: int
    recommended_mtu: Optional[int]
    status: str  # "optimal" | "too_high" | "too_low" | "icmp_blocked"
    measurements: list[MtuHostMeasurement] = field(default_factory=list)


def _ping_df(host: str, payload: int, timeout_ms: int = 800) -> bool:
    """Send a single ICMP echo packet with Don't Fragment bit set. Return True if received unfragmented."""
    if sys.platform == "win32":
        cmd = ["ping", "-f", "-l", str(payload), "-n", "1", "-w", str(timeout_ms), host]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        cmd = ["ping", "-D", "-s", str(payload), "-c", "1", "-W", str(timeout_ms), host]
        creationflags = 0

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(2.0, timeout_ms / 1000.0 + 1.5),
            creationflags=creationflags,
            errors="ignore",
        )
    except (OSError, subprocess.TimeoutExpired):
        return False

    if proc.returncode != 0:
        return False

    out_low = f"{proc.stdout}\n{proc.stderr}".lower()
    # Guard against localized Windows/macOS messages reporting fragmentation or oversized packets
    bad_markers = (
        "fragment",
        "фрагмент",
        "too big",
        "too long",
        "message too",
        "100% loss",
        "100% потер",
        "100.0% packet loss",
        "unreachable",
        "недоступен",
        "timed out",
        "превышен интервал",
    )
    if any(marker in out_low for marker in bad_markers):
        return False

    # Require positive TTL reply marker so unrelated returncode==0 quirks don't produce false positives
    return "ttl=" in out_low


def probe_host_pmtu(
    host: str,
    progress_cb: Optional[Callable[[str], None]] = None,
    timeout_ms: int = 800,
) -> Optional[int]:
    """Find the largest unfragmented IPv4 MTU (1280..1500) to `host` via binary search."""
    # Fast path: check standard 1500 first
    if progress_cb:
        progress_cb(f"{host}: 1500")
    if _ping_df(host, MAX_PAYLOAD, timeout_ms=timeout_ms):
        return 1500

    # Quick check: if minimum 1280 fails, ICMP is likely blocked or host is unreachable
    if progress_cb:
        progress_cb(f"{host}: 1280")
    if not _ping_df(host, MIN_PAYLOAD, timeout_ms=timeout_ms):
        return None

    low = MIN_PAYLOAD
    high = MAX_PAYLOAD - 1
    best = MIN_PAYLOAD

    while low <= high:
        mid = (low + high) // 2
        if progress_cb:
            progress_cb(f"{host}: {mid + _IPV4_ICMP_OVERHEAD}")
        if _ping_df(host, mid, timeout_ms=timeout_ms):
            best = mid
            low = mid + 1
        else:
            high = mid - 1

    return best + _IPV4_ICMP_OVERHEAD


def probe_recommended_mtu(
    current_mtu: int,
    hosts: tuple[str, ...] = DEFAULT_MTU_HOSTS,
    progress_cb: Optional[Callable[[str], None]] = None,
    timeout_ms: int = 800,
) -> MtuProbeResult:
    """Measure PMTU across multiple hosts and compare the safe minimum against `current_mtu`."""
    measurements: list[MtuHostMeasurement] = []
    valid_mtus: list[int] = []

    for host in hosts:
        mtu = probe_host_pmtu(host, progress_cb=progress_cb, timeout_ms=timeout_ms)
        if mtu is not None:
            measurements.append(MtuHostMeasurement(host=host, mtu=mtu, ok=True))
            valid_mtus.append(mtu)
        else:
            measurements.append(MtuHostMeasurement(host=host, mtu=None, ok=False))

    if not valid_mtus:
        return MtuProbeResult(
            current_mtu=current_mtu,
            recommended_mtu=None,
            status="icmp_blocked",
            measurements=measurements,
        )

    recommended = min(valid_mtus)
    diff = current_mtu - recommended

    if abs(diff) <= 8:
        status = "optimal"
    elif diff > 8:
        status = "too_high"
    else:
        status = "too_low"

    return MtuProbeResult(
        current_mtu=current_mtu,
        recommended_mtu=recommended,
        status=status,
        measurements=measurements,
    )
