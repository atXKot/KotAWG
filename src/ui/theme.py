"""Amnezia-inspired Obsidian Dark (with luminous edge glints) & Light themes, readable typography, and crisp vector icons."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QColor,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPalette,
    QPen,
    QPixmap,
    QPolygonF,
    QRadialGradient,
)
from PySide6.QtWidgets import QWidget

from utils.logger import get_app_data_dir


@dataclass(frozen=True)
class ThemePalette:
    name: str
    bg_window: str
    bg_sidebar: str
    bg_card: str
    bg_card_alt: str
    bg_input: str
    border: str
    border_strong: str
    border_glint: str
    text_primary: str
    text_secondary: str
    text_muted: str
    accent: str
    accent_hover: str
    accent_text: str
    direct_color: str
    direct_bg: str
    tunnel1_color: str
    tunnel1_bg: str
    tunnel2_color: str
    tunnel2_bg: str
    danger: str
    danger_bg: str
    warning: str
    warning_bg: str
    success: str


DARK_PALETTE = ThemePalette(
    name="dark",
    bg_window="#0B0C0F",
    bg_sidebar="#101217",
    bg_card="#15171E",
    bg_card_alt="#1B1E27",
    bg_input="#111319",
    border="rgba(255, 255, 255, 0.09)",
    border_strong="rgba(255, 255, 255, 0.18)",
    border_glint="rgba(255, 255, 255, 0.24)",
    text_primary="#F8FAFC",
    text_secondary="#E2E8F0",
    text_muted="#B0BCCB",
    accent="#FF9F43",
    accent_hover="#FFB366",
    accent_text="#0C0D10",
    direct_color="#34D399",
    direct_bg="rgba(52, 211, 153, 0.15)",
    tunnel1_color="#FF9F43",
    tunnel1_bg="rgba(255, 159, 67, 0.16)",
    tunnel2_color="#A78BFA",
    tunnel2_bg="rgba(167, 139, 250, 0.17)",
    danger="#F87171",
    danger_bg="rgba(248, 113, 113, 0.16)",
    warning="#FBBF24",
    warning_bg="rgba(251, 191, 36, 0.16)",
    success="#34D399",
)

LIGHT_PALETTE = ThemePalette(
    name="light",
    bg_window="#F3F5F9",
    bg_sidebar="#EAEEF5",
    bg_card="#FFFFFF",
    bg_card_alt="#F7F9FC",
    bg_input="#FFFFFF",
    border="#DCE2EC",
    border_strong="#C3CDDC",
    border_glint="#FFFFFF",
    text_primary="#0F172A",
    text_secondary="#1E293B",
    text_muted="#475569",
    accent="#EA580C",
    accent_hover="#C2410C",
    accent_text="#FFFFFF",
    direct_color="#059669",
    direct_bg="rgba(5, 150, 105, 0.12)",
    tunnel1_color="#EA580C",
    tunnel1_bg="rgba(234, 88, 12, 0.12)",
    tunnel2_color="#7C3AED",
    tunnel2_bg="rgba(124, 58, 237, 0.12)",
    danger="#DC2626",
    danger_bg="rgba(220, 38, 38, 0.10)",
    warning="#D97706",
    warning_bg="rgba(217, 119, 6, 0.12)",
    success="#059669",
)


def _ensure_checkmark_png(is_dark: bool) -> str:
    """Render a crisp antialiased PNG checkmark icon on disk once and return its QSS-safe forward-slash path."""
    assets_dir = get_app_data_dir() / "ui_assets"
    filename = "check_dark_v2.png" if is_dark else "check_light_v2.png"
    png_path = assets_dir / filename
    try:
        if png_path.is_file() and png_path.stat().st_size > 0:
            return png_path.resolve().as_posix()
        assets_dir.mkdir(parents=True, exist_ok=True)
        pm = QPixmap(20, 20)
        pm.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pm)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        stroke = QColor("#0B0C0F") if is_dark else QColor("#FFFFFF")
        pen = QPen(stroke, 2.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        painter.drawLine(QPointF(4.5, 10.4), QPointF(8.3, 14.2))
        painter.drawLine(QPointF(8.3, 14.2), QPointF(15.6, 5.8))
        painter.end()
        pm.save(str(png_path), "PNG")
    except Exception:
        return ""
    return png_path.resolve().as_posix()


def detect_windows_theme() -> str:
    """Detect system light/dark mode (macOS AppleInterfaceStyle / Linux desktop); defaults to 'dark'."""
    if sys.platform == "darwin":
        try:
            import subprocess

            proc = subprocess.run(
                ["/usr/bin/defaults", "read", "-g", "AppleInterfaceStyle"],
                capture_output=True,
                text=True,
                timeout=2.0,
            )
            return "dark" if proc.returncode == 0 and "dark" in proc.stdout.lower() else "light"
        except Exception:
            return "dark"
    if sys.platform.startswith("linux"):
        try:
            import os
            import subprocess

            proc = subprocess.run(
                ["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"],
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            if proc.returncode == 0:
                out = proc.stdout.lower()
                if "light" in out:
                    return "light"
                if "dark" in out:
                    return "dark"
            gtk_theme = os.environ.get("GTK_THEME", "").lower()
            if "light" in gtk_theme:
                return "light"
        except Exception:
            pass
        return "dark"
    return "dark"


def resolve_palette(theme_pref: str) -> ThemePalette:
    """Resolve theme palette. Defaults to Dark theme."""
    if theme_pref == "light":
        return LIGHT_PALETTE
    return DARK_PALETTE


def build_qt_palette(p: ThemePalette) -> QPalette:
    """Build an explicit QPalette so Fusion popups (QComboBox/QMenu/QToolTip) never inherit OS light/dark glare."""
    pal = QPalette()
    is_dark = p.name == "dark"
    hover_bg = QColor("#222736" if is_dark else "#F1F5F9")
    pal.setColor(QPalette.ColorRole.Window, QColor(p.bg_window))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(p.text_primary))
    pal.setColor(QPalette.ColorRole.Base, QColor(p.bg_card))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(p.bg_card_alt))
    pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(p.bg_card))
    pal.setColor(QPalette.ColorRole.ToolTipText, QColor(p.text_primary))
    pal.setColor(QPalette.ColorRole.Text, QColor(p.text_primary))
    pal.setColor(QPalette.ColorRole.Button, QColor(p.bg_card))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(p.text_primary))
    pal.setColor(QPalette.ColorRole.Highlight, hover_bg)
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor(p.text_primary))
    return pal


class AmbientGlowShell(QWidget):
    """Root container painting deep obsidian surface with cached luminous edge glints (zero per-frame gradient overhead)."""

    def __init__(self, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self._palette = palette
        self._bg_cache: QPixmap | None = None
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def apply_theme(self, palette: ThemePalette) -> None:
        self._palette = palette
        self._bg_cache = None
        self.update()

    def resizeEvent(self, event) -> None:
        self._bg_cache = None
        super().resizeEvent(event)

    def _render_background_cache(self) -> QPixmap:
        dpr = max(1.0, self.devicePixelRatioF())
        px_w = max(1, int(round(self.width() * dpr)))
        px_h = max(1, int(round(self.height() * dpr)))
        pm = QPixmap(px_w, px_h)
        pm.setDevicePixelRatio(dpr)

        painter = QPainter(pm)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w = float(self.width())
        h = float(self.height())
        logical_rect = QRectF(0.0, 0.0, w, h)

        painter.fillRect(logical_rect, QColor(self._palette.bg_window))

        if self._palette.name == "dark" and w > 0 and h > 0:
            top_glow = QRadialGradient(QPointF(w * 0.58, -h * 0.06), max(w, h) * 0.56)
            top_glow.setColorAt(0.0, QColor(255, 255, 255, 34))
            top_glow.setColorAt(0.45, QColor(200, 214, 240, 13))
            top_glow.setColorAt(1.0, QColor(0, 0, 0, 0))
            painter.fillRect(logical_rect, top_glow)

            right_glow = QRadialGradient(QPointF(w * 1.0, h * 0.30), max(w, h) * 0.46)
            right_glow.setColorAt(0.0, QColor(255, 159, 67, 46))
            right_glow.setColorAt(0.5, QColor(249, 115, 22, 16))
            right_glow.setColorAt(1.0, QColor(0, 0, 0, 0))
            painter.fillRect(logical_rect, right_glow)

            left_glow = QRadialGradient(QPointF(w * 0.16, h * 0.96), max(w, h) * 0.44)
            left_glow.setColorAt(0.0, QColor(52, 211, 153, 38))
            left_glow.setColorAt(0.5, QColor(56, 189, 248, 12))
            left_glow.setColorAt(1.0, QColor(0, 0, 0, 0))
            painter.fillRect(logical_rect, left_glow)

            top_edge = QLinearGradient(0, 0, w, 0)
            top_edge.setColorAt(0.0, QColor(255, 255, 255, 18))
            top_edge.setColorAt(0.35, QColor(255, 255, 255, 76))
            top_edge.setColorAt(0.75, QColor(255, 178, 102, 64))
            top_edge.setColorAt(1.0, QColor(255, 255, 255, 22))
            painter.setPen(QPen(top_edge, 1.8))
            painter.drawLine(QPointF(0, 0.9), QPointF(w, 0.9))

            right_edge = QLinearGradient(0, 0, 0, h)
            right_edge.setColorAt(0.0, QColor(255, 178, 102, 26))
            right_edge.setColorAt(0.3, QColor(255, 159, 67, 72))
            right_edge.setColorAt(0.75, QColor(255, 255, 255, 32))
            right_edge.setColorAt(1.0, QColor(255, 255, 255, 14))
            painter.setPen(QPen(right_edge, 1.8))
            painter.drawLine(QPointF(w - 0.9, 0), QPointF(w - 0.9, h))

            left_edge = QLinearGradient(0, 0, 0, h)
            left_edge.setColorAt(0.0, QColor(255, 255, 255, 26))
            left_edge.setColorAt(0.55, QColor(255, 255, 255, 16))
            left_edge.setColorAt(0.88, QColor(52, 211, 153, 58))
            left_edge.setColorAt(1.0, QColor(52, 211, 153, 22))
            painter.setPen(QPen(left_edge, 1.8))
            painter.drawLine(QPointF(0.9, 0), QPointF(0.9, h))

            bottom_edge = QLinearGradient(0, 0, w, 0)
            bottom_edge.setColorAt(0.0, QColor(52, 211, 153, 62))
            bottom_edge.setColorAt(0.5, QColor(255, 255, 255, 34))
            bottom_edge.setColorAt(1.0, QColor(255, 159, 67, 42))
            painter.setPen(QPen(bottom_edge, 1.8))
            painter.drawLine(QPointF(0, h - 0.9), QPointF(w, h - 0.9))

        painter.end()
        return pm

    def paintEvent(self, event) -> None:
        if self._bg_cache is None:
            self._bg_cache = self._render_background_cache()
        painter = QPainter(self)
        painter.drawPixmap(0, 0, self._bg_cache)
        painter.end()


def build_stylesheet(p: ThemePalette) -> str:
    """Return complete Obsidian Dark / Light QSS stylesheet with crisp, readable larger typography."""
    is_dark = p.name == "dark"
    check_png = _ensure_checkmark_png(is_dark)
    check_img_css = f'image: url("{check_png}");' if check_png else ""

    if is_dark:
        card_bg = (
            "qlineargradient(x1:0, y1:0, x2:1, y2:1, "
            "stop:0 rgba(28, 31, 40, 232), stop:0.55 rgba(21, 23, 30, 235), stop:1 rgba(18, 20, 26, 240))"
        )
        card_alt_bg = "rgba(255, 255, 255, 0.04)"
        sidebar_bg = (
            "qlineargradient(x1:0, y1:0, x2:0, y2:1, "
            "stop:0 rgba(20, 22, 29, 240), stop:0.5 rgba(15, 17, 22, 244), stop:1 rgba(13, 16, 21, 246))"
        )
        card_border = (
            "border-top: 1px solid rgba(255, 255, 255, 0.16); "
            "border-left: 1px solid rgba(255, 255, 255, 0.09); "
            "border-right: 1px solid rgba(255, 255, 255, 0.09); "
            "border-bottom: 1px solid rgba(255, 255, 255, 0.06);"
        )
        nav_active_bg = "rgba(255, 159, 67, 0.14)"
        nav_active_border = "1px solid rgba(255, 159, 67, 0.44)"
        btn_bg = "rgba(255, 255, 255, 0.055)"
        btn_hover_bg = "rgba(255, 255, 255, 0.11)"
        input_bg = "rgba(12, 14, 19, 0.88)"
    else:
        card_bg = p.bg_card
        card_alt_bg = p.bg_card_alt
        sidebar_bg = p.bg_sidebar
        card_border = f"border: 1px solid {p.border};"
        nav_active_bg = p.bg_card
        nav_active_border = f"1px solid {p.border};"
        btn_bg = p.bg_card_alt
        btn_hover_bg = p.bg_card
        input_bg = p.bg_input

    popup_hover = "#222736" if is_dark else "#F1F5F9"
    return f"""
    QMainWindow, QDialog, QMessageBox {{
        background-color: {p.bg_window};
        color: {p.text_primary};
        font-family: "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", sans-serif;
        font-size: 14px;
        font-weight: 400;
    }}
    QMessageBox QLabel {{
        background: transparent;
        color: {p.text_primary};
    }}
    QToolTip {{
        background-color: {p.bg_card};
        color: {p.text_primary};
        border: 1px solid {p.border_strong};
        border-radius: 6px;
        padding: 5px 9px;
        font-size: 13px;
    }}
    QWidget {{
        color: {p.text_primary};
        font-family: "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", sans-serif;
        font-size: 14px;
        font-weight: 400;
    }}
    QWidget#PageCanvas, QWidget#DashboardScrollBody {{
        background: transparent;
    }}
    QFrame#Sidebar {{
        background: {sidebar_bg};
        border-right: 1px solid {p.border_strong};
    }}
    QLabel#AppTitle {{
        font-size: 22px;
        font-weight: 700;
        color: {p.text_primary};
        letter-spacing: 0.3px;
    }}
    QLabel#AppSubtitle {{
        font-size: 13px;
        font-weight: 500;
        color: {p.text_muted};
    }}
    QLabel#PageTitle {{
        font-size: 24px;
        font-weight: 700;
        color: {p.text_primary};
    }}
    QLabel#SectionTitle {{
        font-size: 16px;
        font-weight: 600;
        color: {p.text_primary};
    }}
    QLabel#MutedLabel {{
        color: {p.text_muted};
        font-size: 13px;
        font-weight: 500;
    }}
    QPushButton#NavButton {{
        text-align: left;
        padding: 12px 14px;
        border-radius: 10px;
        border: 1px solid transparent;
        background-color: transparent;
        color: {p.text_secondary};
        font-size: 15px;
        font-weight: 600;
    }}
    QPushButton#NavButton:hover {{
        background-color: {btn_bg};
        border: 1px solid {p.border};
        color: {p.text_primary};
    }}
    QPushButton#NavButton[active="true"] {{
        background-color: {nav_active_bg};
        border: {nav_active_border};
        color: {p.accent};
        font-weight: 700;
    }}
    QFrame#Card {{
        background: {card_bg};
        {card_border}
        border-radius: 16px;
    }}
    QFrame#CardAlt {{
        background-color: {card_alt_bg};
        border: 1px solid {p.border};
        border-radius: 12px;
    }}
    QFrame#WarningBanner {{
        background-color: {p.warning_bg};
        border: 1px solid {p.warning};
        border-radius: 12px;
    }}
    QFrame#DangerBanner {{
        background-color: {p.danger_bg};
        border: 1px solid {p.danger};
        border-radius: 12px;
    }}
    QPushButton {{
        background-color: {btn_bg};
        border: 1px solid {p.border_strong};
        border-radius: 9px;
        padding: 7px 14px;
        color: {p.text_primary};
        font-size: 14px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        border-color: {p.accent};
        background-color: {btn_hover_bg};
    }}
    QPushButton:disabled {{
        color: {p.text_muted};
        border-color: {p.border};
    }}
    QPushButton#PrimaryButton {{
        background-color: {"#D97706" if is_dark else "#EA580C"};
        color: #FFFFFF;
        border: 1px solid {p.accent};
        font-size: 14px;
        font-weight: 700;
    }}
    QPushButton#PrimaryButton:hover {{
        background-color: {"#EA580C" if is_dark else "#C2410C"};
        border-color: {p.accent_hover};
    }}
    QPushButton#DangerButton {{
        background-color: {p.danger_bg};
        color: {p.danger};
        border: 1px solid {p.danger};
        font-weight: 600;
    }}
    QPushButton#DangerButton:hover {{
        background-color: {p.danger};
        color: #FFFFFF;
    }}
    QLineEdit, QPlainTextEdit, QTextEdit, QComboBox, QSpinBox {{
        background-color: {input_bg};
        border: 1px solid {p.border_strong};
        border-radius: 9px;
        padding: 7px 10px;
        color: {p.text_primary};
        font-size: 14px;
        selection-background-color: {p.accent};
        selection-color: {p.accent_text};
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus {{
        border: 1.5px solid {p.accent};
    }}
    QComboBox::drop-down {{
        border: none;
        width: 24px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p.bg_card};
        color: {p.text_primary};
        border: 1px solid {p.border_strong};
        font-size: 14px;
        selection-background-color: {p.bg_card};
        selection-color: {p.text_primary};
        outline: 0;
    }}
    QComboBox QAbstractItemView::item,
    QComboBox QAbstractItemView::item:selected {{
        background-color: {p.bg_card};
        color: {p.text_primary};
        padding: 6px 10px;
        min-height: 26px;
    }}
    QComboBox QAbstractItemView::item:hover {{
        background-color: {popup_hover};
        color: {p.text_primary};
    }}
    QMenu {{
        background-color: {p.bg_card};
        color: {p.text_primary};
        border: 1px solid {p.border_strong};
        border-radius: 10px;
        padding: 6px 4px;
        font-family: "SF Pro Text", "Helvetica Neue", "Segoe UI", sans-serif;
        font-size: 14px;
    }}
    QMenu::item {{
        background-color: transparent;
        color: {p.text_primary};
        padding: 8px 20px;
        border-radius: 6px;
        margin: 1px 4px;
    }}
    QMenu::item:selected {{
        background-color: {popup_hover};
        color: {p.text_primary};
    }}
    QMenu::item:disabled {{
        color: {p.text_muted};
        font-weight: 600;
    }}
    QMenu::separator {{
        height: 1px;
        background: {p.border_strong};
        margin: 5px 10px;
    }}
    QCheckBox {{
        spacing: 9px;
        color: {p.text_primary};
        font-size: 14px;
        font-weight: 500;
    }}
    QCheckBox::indicator {{
        width: 20px;
        height: 20px;
        border-radius: 6px;
        border: 1.5px solid {p.border_strong};
        background-color: {input_bg};
    }}
    QCheckBox::indicator:hover {{
        border-color: {p.accent};
    }}
    QCheckBox::indicator:checked {{
        background-color: {p.accent};
        border-color: {p.accent};
        {check_img_css}
    }}
    QScrollArea, QWidget#qt_scrollarea_viewport {{
        border: none;
        background-color: transparent;
    }}
    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical {{
        background: {p.border_strong};
        border-radius: 4px;
        min-height: 28px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: {p.text_muted};
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    """


def paint_paw_emblem(painter: QPainter, center: QPointF, radius: float, color: QColor | None = None) -> None:
    """Draw the glowing green-and-orange split-route Y-arrow emblem centered at `center`."""
    cx, cy = center.x(), center.y()
    r = float(radius)

    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    left_path = QPainterPath()
    left_path.moveTo(cx - r * 0.09, cy + r * 0.62)
    left_path.quadTo(cx - r * 0.10, cy + r * 0.05, cx - r * 0.56, cy - r * 0.36)

    right_path = QPainterPath()
    right_path.moveTo(cx + r * 0.09, cy + r * 0.62)
    right_path.quadTo(cx + r * 0.10, cy + r * 0.05, cx + r * 0.56, cy - r * 0.36)

    left_head = QPainterPath()
    left_head.moveTo(cx - r * 0.66, cy - r * 0.06)
    left_head.lineTo(cx - r * 0.62, cy - r * 0.44)
    left_head.lineTo(cx - r * 0.24, cy - r * 0.42)

    right_head = QPainterPath()
    right_head.moveTo(cx + r * 0.24, cy - r * 0.42)
    right_head.lineTo(cx + r * 0.62, cy - r * 0.44)
    right_head.lineTo(cx + r * 0.66, cy - r * 0.06)

    stroke_w = max(1.4, r * 0.20)
    glow_w = stroke_w * 2.2

    for path, head, glow_c, core_c in (
        (left_path, left_head, QColor(16, 185, 129, 95), QColor("#10B981")),
        (right_path, right_head, QColor(249, 115, 22, 95), QColor("#FF9233")),
    ):
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(QPen(glow_c, glow_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawPath(path)
        painter.drawPath(head)

        painter.setPen(QPen(core_c, stroke_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawPath(path)
        painter.drawPath(head)

    painter.restore()


def paint_cat_cap_icon(painter: QPainter, size: float, active: bool = False) -> None:
    """Render the KotAWG tuxedo cat in a straight blue paw-print cap onto a frameless dark squircle (Amnezia-style)."""
    s = float(size)
    cx = s * 0.50
    cy = s * 0.50

    # Frameless dark squircle background (like AmneziaVPN, no thick orange border)
    margin = s * 0.04
    radius = s * 0.24
    bg_grad = QRadialGradient(QPointF(cx, cy * 0.68), s * 0.72)
    bg_grad.setColorAt(0.0, QColor("#252936"))
    bg_grad.setColorAt(1.0, QColor("#11131A"))
    painter.setBrush(bg_grad)
    painter.setPen(QPen(QColor(255, 255, 255, 22), max(1.0, s * 0.015)))
    painter.drawRoundedRect(QRectF(margin, margin, s - 2 * margin, s - 2 * margin), radius, radius)

    # Scale vector tuxedo cat head + straight blue paw-print cap cleanly into the squircle
    painter.save()
    painter.translate(cx, cy + s * 0.14)
    sc = s / 62.0
    painter.scale(sc, sc)

    # Ears (charcoal-black with silver-grey rim highlight so they pop on dark background)
    for side in (-1.0, 1.0):
        outer = QPolygonF([
            QPointF(side * 7.5, -11.0),
            QPointF(side * 19.5, -24.5),
            QPointF(side * 19.2, -5.5),
        ])
        painter.setBrush(QColor("#1E222D"))
        painter.setPen(QPen(QColor("#94A3B8"), 1.3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawPolygon(outer)
        inner = QPolygonF([
            QPointF(side * 10.0, -11.5),
            QPointF(side * 17.0, -20.5),
            QPointF(side * 16.8, -8.5),
        ])
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#FDA4AF"))
        painter.drawPolygon(inner)

    # Charcoal-black tuxedo head with subtle cool-grey highlight & silver rim
    head_grad = QRadialGradient(QPointF(-4.0, -4.0), 22.0)
    head_grad.setColorAt(0.0, QColor("#333A4D"))
    head_grad.setColorAt(0.55, QColor("#1E222D"))
    head_grad.setColorAt(1.0, QColor("#11141B"))
    painter.setBrush(head_grad)
    painter.setPen(QPen(QColor("#94A3B8"), 1.35))
    painter.drawEllipse(QPointF(0.0, 0.0), 19.5, 16.5)

    # White tuxedo muzzle & blaze
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#F8FAFC"))
    painter.drawEllipse(QPointF(0.0, 1.2), 3.6, 5.2)
    painter.drawEllipse(QPointF(-4.2, 6.4), 5.6, 4.4)
    painter.drawEllipse(QPointF(4.2, 6.4), 5.6, 4.4)
    painter.drawEllipse(QPointF(0.0, 7.6), 5.2, 3.8)

    # Golden-amber eyes
    for side in (-1.0, 1.0):
        ex, ey = side * 7.2, -1.0
        painter.setPen(QPen(QColor("#0F172A"), 1.1))
        painter.setBrush(QColor("#FBBF24"))
        painter.drawEllipse(QPointF(ex, ey), 4.1, 4.3)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#111318"))
        painter.drawEllipse(QPointF(ex, ey), 2.1, 2.5)
        painter.setBrush(QColor("#FFFFFF"))
        painter.drawEllipse(QPointF(ex - 1.2, ey - 1.4), 1.2, 1.2)

    # Pink nose
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#FB7185"))
    painter.drawPolygon(QPolygonF([QPointF(-2.3, 3.6), QPointF(2.3, 3.6), QPointF(0.0, 6.1)]))

    # Happy smile
    smile_pen = QPen(QColor("#334155"), 1.25, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    painter.setPen(smile_pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    smile_l = QPainterPath()
    smile_l.moveTo(0.0, 6.1)
    smile_l.quadTo(-2.4, 9.2, -5.2, 7.6)
    painter.drawPath(smile_l)
    smile_r = QPainterPath()
    smile_r.moveTo(0.0, 6.1)
    smile_r.quadTo(2.4, 9.2, 5.2, 7.6)
    painter.drawPath(smile_r)

    # Straight front-facing blue baseball cap with white cat paw print
    crown = QPainterPath()
    crown.moveTo(-14.2, -10.2)
    crown.cubicTo(-14.6, -21.2, -7.8, -25.0, 0.0, -25.0)
    crown.cubicTo(7.8, -25.0, 14.6, -21.2, 14.2, -10.2)
    crown.quadTo(0.0, -12.4, -14.2, -10.2)
    crown.closeSubpath()
    crown_grad = QLinearGradient(-11.0, -25.0, 11.0, -10.0)
    crown_grad.setColorAt(0.0, QColor("#3B82F6"))
    crown_grad.setColorAt(0.55, QColor("#2563EB"))
    crown_grad.setColorAt(1.0, QColor("#1E3A8A"))
    painter.setBrush(crown_grad)
    painter.setPen(QPen(QColor("#172554"), 1.2))
    painter.drawPath(crown)

    visor = QPainterPath()
    visor.moveTo(-15.8, -10.0)
    visor.quadTo(0.0, -14.8, 15.8, -10.0)
    visor.quadTo(0.0, -7.2, -15.8, -10.0)
    visor.closeSubpath()
    painter.setBrush(QColor("#1D4ED8"))
    painter.drawPath(visor)

    # White cat paw print on cap
    paint_paw_emblem(painter, QPointF(0.0, -17.4), 4.6)

    painter.restore()


_APP_ICON_CACHE: dict[bool, QIcon] = {}


def build_app_icon(active: bool = False) -> QIcon:
    """Render and cache a crisp HiDPI KotAWG icon (ginger cat in blue peace-sign cap) for window, taskbar & tray."""
    key = bool(active)
    cached = _APP_ICON_CACHE.get(key)
    if cached is not None:
        return cached
    icon = QIcon()
    for sz in (16, 24, 32, 48, 64, 128):
        pixmap = QPixmap(sz, sz)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        paint_cat_cap_icon(painter, float(sz), active=key)
        painter.end()
        icon.addPixmap(pixmap)
    _APP_ICON_CACHE[key] = icon
    return icon
