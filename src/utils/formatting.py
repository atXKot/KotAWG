"""Formatting and validation utilities for domains, CIDRs, processes, and telemetry."""

from __future__ import annotations

import ipaddress
import re
from typing import Optional
from urllib.parse import urlparse


DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def format_speed(bytes_per_sec: float) -> str:
    """Format byte rate into human-readable speed string."""
    rate = max(0.0, float(bytes_per_sec))
    if rate < 1024:
        return f"{rate:.0f} B/s"
    if rate < 1024 * 1024:
        return f"{rate / 1024:.1f} KB/s"
    if rate < 1024 * 1024 * 1024:
        return f"{rate / (1024 * 1024):.2f} MB/s"
    return f"{rate / (1024 * 1024 * 1024):.2f} GB/s"


def format_bytes(num_bytes: int) -> str:
    """Format total byte count into human-readable size."""
    val = max(0.0, float(num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{val:.1f} TB"


def format_traffic_mb_gb_tb(num_bytes: int) -> str:
    """Format traffic volume starting at MB (0 МБ, 500 МБ, 1.42 ГБ, 2 ТБ)."""
    b = max(0, int(num_bytes))
    if b == 0:
        return "0 МБ"
    mb = b / (1024.0 * 1024.0)
    if mb < 0.1:
        return "< 0.1 МБ"
    if round(mb) < 1024:
        if mb < 10.0 and mb != int(mb):
            s = f"{mb:.1f}".rstrip("0").rstrip(".")
            return f"{s or '0.1'} МБ"
        return f"{round(mb)} МБ"
    gb = mb / 1024.0
    if gb < 1024.0:
        s = f"{gb:.2f}".rstrip("0").rstrip(".")
        return f"{s} ГБ"
    tb = gb / 1024.0
    s = f"{tb:.2f}".rstrip("0").rstrip(".")
    return f"{s} ТБ"


def format_latency(ms: Optional[int]) -> str:
    """Format ping latency in milliseconds."""
    if ms is None or ms < 0:
        return "—"
    return f"{ms} ms"


def is_ip_address(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value.strip().strip("[]"))
        return True
    except ValueError:
        return False


def is_cidr(value: str) -> bool:
    """Return True if value is a valid IPv4/IPv6 CIDR network."""
    try:
        ipaddress.ip_network(value.strip(), strict=False)
        return "/" in value
    except ValueError:
        return False


def normalize_cidr(value: str) -> str:
    """Normalize an IP or CIDR string into canonical CIDR notation."""
    raw = value.strip()
    if "/" not in raw:
        ip = ipaddress.ip_address(raw.strip("[]"))
        prefix = 32 if ip.version == 4 else 128
        return f"{ip}/{prefix}"
    net = ipaddress.ip_network(raw, strict=False)
    return str(net)


def sanitize_domain(raw: str) -> str:
    """Normalize user domain input into a flat, wildcard-free ASCII/IDNA domain.

    Removes protocols, paths, ports, wildcard prefixes ('*.'), and leading/trailing dots.
    Raises ValueError if the input is not a valid domain.
    """
    text = raw.strip()
    if not text:
        raise ValueError("Пустое значение домена")

    if text.startswith("//"):
        text = "https:" + text

    if "://" in text:
        parsed = urlparse(text)
        text = parsed.hostname or ""
    else:
        # Strip path, query, or fragment if pasted without scheme (e.g. youtube.com?a=1, example.com#top)
        text = re.split(r"[/?#]", text, maxsplit=1)[0]
        # Reject bare IPv4/IPv6 before splitting on ':' so IPv6 isn't truncated to its first hextet
        if is_ip_address(text):
            raise ValueError(f"Ожидался домен, получен IP-адрес: {raw}")
        # Strip port if present
        if ":" in text and not text.startswith("["):
            text = text.split(":")[0]

    text = text.strip().lower()
    # Reject or clean wildcards to guarantee flat domain rules without '*'
    while text.startswith("*."):
        text = text[2:]
    text = text.lstrip(".").rstrip(".")

    if "*" in text:
        raise ValueError(f"Wildcard-символы '*' не допускаются в плоских правилах: {raw}")

    if not text or is_ip_address(text):
        raise ValueError(f"Некорректный домен: {raw}")

    try:
        ascii_domain = text.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"Некорректное IDN-имя домена: {raw}") from exc

    labels = ascii_domain.split(".")
    if len(labels) < 2 or len(ascii_domain) > 253 or any(not DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError(f"Некорректный формат домена: {raw}")

    return ascii_domain


def _validate_process_basename(name: str) -> str:
    clean = name.strip()
    if not clean or any(ch in clean for ch in (",", "\r", "\n", "\x00")):
        raise ValueError(f"Недопустимые символы в имени процесса: {name!r}")
    return clean


def normalize_process_name(raw: str) -> str:
    """Extract and validate a process executable name (supports macOS .app bundles, Unix binaries, and .exe)."""
    import plistlib
    import sys
    from pathlib import Path

    text = raw.strip().strip('"').strip("'")
    if not text:
        raise ValueError("Пустое имя процесса")

    # On macOS, if the user picked or pasted a .app bundle path, resolve CFBundleExecutable
    if text.rstrip("/").lower().endswith(".app"):
        app_path = Path(text.rstrip("/"))
        plist_path = app_path / "Contents" / "Info.plist"
        if plist_path.is_file():
            try:
                with open(plist_path, "rb") as fp:
                    info = plistlib.load(fp)
                exe_name = str(info.get("CFBundleExecutable") or "").strip()
                if exe_name:
                    return _validate_process_basename(exe_name)
            except Exception:
                pass
        macos_dir = app_path / "Contents" / "MacOS"
        if macos_dir.is_dir():
            for child in sorted(macos_dir.iterdir()):
                if child.is_file():
                    return _validate_process_basename(child.name)
        return _validate_process_basename(app_path.stem)

    # If full path was provided, take basename
    if "\\" in text or "/" in text:
        text = text.replace("\\", "/").rsplit("/", 1)[-1]

    if sys.platform == "win32" and not text.lower().endswith(".exe"):
        text = f"{text}.exe"
    return _validate_process_basename(text)
