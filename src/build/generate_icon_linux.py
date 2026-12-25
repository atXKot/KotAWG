"""Generate a crisp 256x256 PNG application icon for KotAWG on Linux (ginger cat in peace cap)."""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication, QImage, QPainter

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ui.theme import paint_cat_cap_icon


def build_png(output_path: Path, size: int = 256) -> None:
    img = QImage(size, size, QImage.Format.Format_ARGB32)
    img.fill(Qt.GlobalColor.transparent)

    painter = QPainter(img)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    paint_cat_cap_icon(painter, float(size), active=False)
    painter.end()

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if not img.save(str(output_path), "PNG"):
        raise RuntimeError(f"Failed to save {size}x{size} PNG icon to {output_path}")


def main() -> int:
    app = QGuiApplication(sys.argv)
    _ = app
    out = ROOT / "assets" / "icons" / "kotawg.png"
    build_png(out, 256)
    print(f"Generated Linux icon: {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
