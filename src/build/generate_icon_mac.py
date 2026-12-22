"""Generate a crisp multi-resolution macOS .icns icon (16..1024 px Retina) for KotAWG (ginger cat in peace cap)."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from PySide6.QtCore import QBuffer, QIODevice, Qt
from PySide6.QtGui import QGuiApplication, QImage, QPainter

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ui.theme import paint_cat_cap_icon


def _render_png(size: int) -> bytes:
    img = QImage(size, size, QImage.Format.Format_ARGB32)
    img.fill(Qt.GlobalColor.transparent)

    painter = QPainter(img)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    paint_cat_cap_icon(painter, float(size), active=False)
    painter.end()

    buf = QBuffer()
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    ok = img.save(buf, "PNG")
    if not ok:
        raise RuntimeError(f"Failed to encode {size}x{size} PNG")
    return bytes(buf.data())


def build_icns(output_path: Path) -> None:
    """Write standard macOS ICNS container with embedded PNGs for all Retina & standard sizes."""
    # Standard macOS ICNS PNG chunk types
    chunks_spec = [
        (b"icp4", 16),    # 16x16
        (b"icp5", 32),    # 32x32
        (b"icp6", 64),    # 64x64
        (b"ic07", 128),   # 128x128
        (b"ic08", 256),   # 256x256
        (b"ic09", 512),   # 512x512
        (b"ic10", 1024),  # 1024x1024 (512x512@2x)
        (b"ic11", 32),    # 16x16@2x
        (b"ic12", 64),    # 32x32@2x
        (b"ic13", 256),   # 128x128@2x
        (b"ic14", 512),   # 256x256@2x
    ]

    png_cache: dict[int, bytes] = {}
    body = bytearray()
    for ostype, px in chunks_spec:
        if px not in png_cache:
            png_cache[px] = _render_png(px)
        blob = png_cache[px]
        body.extend(ostype)
        body.extend(struct.pack(">I", 8 + len(blob)))
        body.extend(blob)

    header = b"icns" + struct.pack(">I", 8 + len(body))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(header + bytes(body))


def main() -> int:
    app = QGuiApplication(sys.argv)
    _ = app
    out = ROOT / "assets" / "icons" / "kotawg.icns"
    build_icns(out)
    print(f"Generated macOS icon: {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
