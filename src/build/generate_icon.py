"""Generate a crisp multi-resolution Windows .ico file (16/32/48/64/128/256 px) for KotAWG (ginger cat in peace cap)."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from PySide6.QtCore import QBuffer, QIODevice, Qt
from PySide6.QtGui import QGuiApplication, QPainter, QPixmap

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ui.theme import paint_cat_cap_icon


def _render_png(size: int) -> bytes:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    paint_cat_cap_icon(painter, float(size), active=False)
    painter.end()

    buf = QBuffer()
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    pixmap.save(buf, "PNG")
    return bytes(buf.data())


def write_ico(output_path: Path) -> None:
    sizes = [16, 32, 48, 64, 128, 256]
    png_blobs = [(sz, _render_png(sz)) for sz in sizes]

    header = struct.pack("<HHH", 0, 1, len(png_blobs))
    entries = bytearray()
    data = bytearray()
    offset = 6 + 16 * len(png_blobs)

    for sz, blob in png_blobs:
        dim = 0 if sz >= 256 else sz
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset))
        data.extend(blob)
        offset += len(blob)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(header + bytes(entries) + bytes(data))


def main() -> int:
    app = QGuiApplication(sys.argv)
    _ = app
    out = ROOT / "assets" / "icons" / "kotawg.ico"
    write_ico(out)
    print(f"Generated icon: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
