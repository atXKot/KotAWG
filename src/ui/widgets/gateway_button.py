"""Amnezia-inspired circular glowing gateway button with an animated ginger tabby cat in a peace cap distributing traffic from a main stream into RU and VPN streams."""

from __future__ import annotations

import math
from typing import Optional

from PySide6.QtCore import QEvent, QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import (
    QColor,
    QFont,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QPolygonF,
    QRadialGradient,
)
from PySide6.QtWidgets import QApplication, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from config_builder.models import RoutingMode
from core.engine import GatewayState
from ui.theme import ThemePalette, paint_paw_emblem
from utils.i18n import get_language, tr


def _lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def _smoothstep(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return t * t * (3.0 - 2.0 * t)


def _lerp_color(c1: QColor, c2: QColor, t: float) -> QColor:
    u = max(0.0, min(1.0, t))
    return QColor(
        int(_lerp(c1.red(), c2.red(), u)),
        int(_lerp(c1.green(), c2.green(), u)),
        int(_lerp(c1.blue(), c2.blue(), u)),
        int(_lerp(c1.alpha(), c2.alpha(), u)),
    )


def _cubic_bezier_point(
    p0: QPointF,
    p1: QPointF,
    p2: QPointF,
    p3: QPointF,
    u: float,
) -> QPointF:
    t = max(0.0, min(1.0, u))
    mt = 1.0 - t
    x = (
        mt * mt * mt * p0.x()
        + 3.0 * mt * mt * t * p1.x()
        + 3.0 * mt * t * t * p2.x()
        + t * t * t * p3.x()
    )
    y = (
        mt * mt * mt * p0.y()
        + 3.0 * mt * mt * t * p1.y()
        + 3.0 * mt * t * t * p2.y()
        + t * t * t * p3.y()
    )
    return QPointF(x, y)


class CatGatewayCircleButton(QWidget):
    """Circular glowing power button with an animated ginger cat (in a peace cap) splitting a main traffic stream into RU & VPN."""

    clicked = Signal()

    def __init__(self, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self._palette = palette
        self._state = GatewayState.STOPPED
        self._routing_mode = RoutingMode.SPLIT_RU_VPN
        self._hovered = False
        self._pressed = False
        self._time = 0.0
        self._win_filter_installed = False
        self._app_state_connected = False
        self._mascot_scaled_pm: Optional[QPixmap] = None
        self._bg_cache_key: Optional[tuple] = None
        self._bg_cache_pm: Optional[QPixmap] = None
        self._status_font = QFont("SF Pro Text", 10, QFont.Weight.Bold)
        self._lbl_font = QFont("Segoe UI Variable Text", 8, QFont.Weight.Bold)

        self.setFixedSize(228, 228)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMouseTracking(True)
        self.setToolTip("KotAWG")

        self._timer = QTimer(self)
        self._timer.setInterval(50)  # Smooth 20 FPS ONLY when running/hovering & window focused (0% idle CPU!)
        self._timer.timeout.connect(self._on_tick)

    def _ensure_window_filter(self) -> None:
        if not self._win_filter_installed:
            win = self.window()
            if win is not None and win is not self:
                win.installEventFilter(self)
                self._win_filter_installed = True
        if not self._app_state_connected:
            app = QApplication.instance()
            if app is not None:
                app.applicationStateChanged.connect(self._on_app_state_changed)
                self._app_state_connected = True

    def _on_app_state_changed(self, _state) -> None:
        self._sync_timer()

    def eventFilter(self, watched, event) -> bool:
        if watched is self.window() and event.type() in (
            QEvent.Type.WindowActivate,
            QEvent.Type.WindowDeactivate,
            QEvent.Type.WindowStateChange,
            QEvent.Type.Hide,
            QEvent.Type.Show,
        ):
            self._sync_timer()
        return super().eventFilter(watched, event)

    def _is_window_foreground(self) -> bool:
        if not self.isVisible():
            return False
        win = self.window()
        if win is None or not win.isVisible() or win.isMinimized() or not win.isActiveWindow():
            return False
        app = QApplication.instance()
        if app is not None and app.applicationState() != Qt.ApplicationState.ApplicationActive:
            return False
        return True

    def _sync_timer(self) -> None:
        should_animate = self._is_window_foreground() and (
            self._state in (GatewayState.STARTING, GatewayState.RUNNING, GatewayState.STOPPING)
            or self._hovered
            or self._pressed
        )
        if should_animate:
            if not self._timer.isActive():
                self._timer.start()
        else:
            if self._timer.isActive():
                self._timer.stop()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._ensure_window_filter()
        self._sync_timer()

    def hideEvent(self, event) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def apply_theme(self, palette: ThemePalette) -> None:
        self._palette = palette
        self._bg_cache_key = None
        self._bg_cache_pm = None
        self.update()

    def set_state(self, state: GatewayState) -> None:
        self._state = state
        busy = state in (GatewayState.STARTING, GatewayState.STOPPING)
        self.setCursor(
            Qt.CursorShape.BusyCursor if busy else Qt.CursorShape.PointingHandCursor
        )
        self._sync_timer()
        self.update()

    def set_routing_mode(self, mode: RoutingMode) -> None:
        self._routing_mode = mode
        self._bg_cache_key = None
        self.update()

    def _on_tick(self) -> None:
        if not self._is_window_foreground():
            self._timer.stop()
            return
        self._time += 0.05
        self.update()

    def enterEvent(self, event) -> None:
        self._hovered = True
        self._sync_timer()
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._hovered = False
        self._pressed = False
        self._sync_timer()
        self.update()
        super().leaveEvent(event)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            cx, cy = self.width() / 2.0, self.height() / 2.0
            dist = math.hypot(event.position().x() - cx, event.position().y() - cy)
            if dist <= 94.0:
                self._pressed = True
                self.update()
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        was_pressed = self._pressed
        self._pressed = False
        self.update()
        if was_pressed and event.button() == Qt.MouseButton.LeftButton:
            cx, cy = self.width() / 2.0, self.height() / 2.0
            dist = math.hypot(event.position().x() - cx, event.position().y() - cy)
            if dist <= 96.0 and self._state not in (GatewayState.STOPPING,):
                self.clicked.emit()
        super().mouseReleaseEvent(event)

    # ------------------------------------------------------------------
    # Stream Geometry Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _stream_curves(
        cx: float,
        cy: float,
        radius: float,
    ) -> tuple[
        tuple[QPointF, QPointF, QPointF, QPointF],
        tuple[QPointF, QPointF, QPointF, QPointF],
        tuple[QPointF, QPointF, QPointF, QPointF],
    ]:
        """Return cubic Bezier control points for (main_in, ru_out, vpn_out)."""
        hub = QPointF(cx, cy + 17.5)

        # Stream 1 (Main incoming): bottom center -> straight up into sorting hub
        main_curve = (
            QPointF(cx, cy + radius + 3.0),
            QPointF(cx, cy + 54.0),
            QPointF(cx, cy + 34.0),
            hub,
        )
        # Stream 2 (RU / Direct): sorting hub -> smooth arc to left edge
        ru_curve = (
            hub,
            QPointF(cx - 28.0, cy + 16.5),
            QPointF(cx - 56.0, cy + 13.5),
            QPointF(cx - radius - 3.0, cy + 8.0),
        )
        # Stream 3 (VPN / Amnezia): sorting hub -> smooth arc to right edge
        vpn_curve = (
            hub,
            QPointF(cx + 28.0, cy + 16.5),
            QPointF(cx + 56.0, cy + 13.5),
            QPointF(cx + radius + 3.0, cy + 8.0),
        )
        return main_curve, ru_curve, vpn_curve

    @staticmethod
    def _path_from_curve(curve: tuple[QPointF, QPointF, QPointF, QPointF]) -> QPainterPath:
        path = QPainterPath()
        path.moveTo(curve[0])
        path.cubicTo(curve[1], curve[2], curve[3])
        return path

    # ------------------------------------------------------------------
    # Vector Painting
    # ------------------------------------------------------------------

    def _get_static_backdrop(
        self,
        cx: float,
        cy: float,
        radius: float,
        is_running: bool,
        is_dark: bool,
    ) -> QPixmap:
        """Render and cache the static inner disc, radial auras, stream tubes, and RU/VPN labels."""
        dpr = max(1.0, self.devicePixelRatioF())
        key = (self.width(), self.height(), round(dpr, 2), radius, is_running, is_dark, self._hovered, self._routing_mode)
        if self._bg_cache_pm is not None and self._bg_cache_key == key:
            return self._bg_cache_pm

        pm = QPixmap(int(round(self.width() * dpr)), int(round(self.height() * dpr)))
        pm.setDevicePixelRatio(dpr)
        pm.fill(Qt.GlobalColor.transparent)

        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)

        circle_path = QPainterPath()
        circle_path.addEllipse(QPointF(cx, cy), radius - 1.5, radius - 1.5)

        bg_grad = QRadialGradient(QPointF(cx, cy - radius * 0.25), radius * 1.25)
        if is_dark:
            if is_running:
                bg_grad.setColorAt(0.0, QColor("#1D202A"))
                bg_grad.setColorAt(0.65, QColor("#11131A"))
                bg_grad.setColorAt(1.0, QColor("#090A0E"))
            else:
                bg_grad.setColorAt(0.0, QColor("#171920"))
                bg_grad.setColorAt(0.7, QColor("#0E1015"))
                bg_grad.setColorAt(1.0, QColor("#08090C"))
        else:
            if is_running:
                bg_grad.setColorAt(0.0, QColor("#FFFFFF"))
                bg_grad.setColorAt(0.60, QColor("#F5FAF6"))
                bg_grad.setColorAt(1.0, QColor("#E4F2E8"))
            else:
                bg_grad.setColorAt(0.0, QColor("#FFFFFF"))
                bg_grad.setColorAt(0.60, QColor("#FBF5EE"))
                bg_grad.setColorAt(1.0, QColor("#F1E3D3"))

        p.fillPath(circle_path, bg_grad)
        p.setClipPath(circle_path)

        full_rect = QRectF(cx - radius, cy - radius, radius * 2, radius * 2)
        top_sheen = QRadialGradient(QPointF(cx, cy - radius * 0.88), radius * 0.78)
        top_sheen.setColorAt(0.0, QColor(255, 255, 255, 38 if self._hovered else 24))
        top_sheen.setColorAt(1.0, QColor(255, 255, 255, 0))
        p.fillRect(full_rect, top_sheen)

        left_aura = QRadialGradient(QPointF(cx - radius * 0.9, cy + 8), radius * 0.62)
        left_aura.setColorAt(0.0, QColor(52, 211, 153, 46 if is_running else 20))
        left_aura.setColorAt(1.0, QColor(52, 211, 153, 0))
        p.fillRect(full_rect, left_aura)

        right_aura = QRadialGradient(QPointF(cx + radius * 0.9, cy + 8), radius * 0.62)
        right_aura.setColorAt(0.0, QColor(255, 159, 67, 52 if is_running else 22))
        right_aura.setColorAt(1.0, QColor(255, 159, 67, 0))
        p.fillRect(full_rect, right_aura)

        bottom_aura = QRadialGradient(QPointF(cx, cy + radius * 0.92), radius * 0.65)
        bottom_aura.setColorAt(0.0, QColor(56, 189, 248, 52 if is_running else 24))
        bottom_aura.setColorAt(1.0, QColor(56, 189, 248, 0))
        p.fillRect(full_rect, bottom_aura)

        # Static glowing stream tubes & cores
        main_curve, ru_curve, vpn_curve = self._stream_curves(cx, cy, radius)
        main_path = self._path_from_curve(main_curve)
        ru_path = self._path_from_curve(ru_curve)
        vpn_path = self._path_from_curve(vpn_curve)

        ru_active = is_running and self._routing_mode != RoutingMode.ALL_VPN
        vpn_active = is_running and self._routing_mode != RoutingMode.ALL_DIRECT

        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor(56, 189, 248, 92 if is_running else 40), 9.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawPath(main_path)
        p.setPen(QPen(QColor(52, 211, 153, 88 if ru_active else 28), 9.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawPath(ru_path)
        p.setPen(QPen(QColor(255, 159, 67, 94 if vpn_active else 28), 9.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawPath(vpn_path)

        p.setPen(QPen(QColor(186, 230, 253, 225 if is_running else 112), 2.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawPath(main_path)
        p.setPen(QPen(QColor(110, 231, 183, 218 if ru_active else 82), 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawPath(ru_path)
        p.setPen(QPen(QColor(253, 186, 116, 225 if vpn_active else 84), 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawPath(vpn_path)

        p.setFont(self._lbl_font)
        if is_dark:
            p.setPen(QColor(110, 231, 183, 225 if ru_active else 115))
        else:
            p.setPen(QColor(5, 150, 105, 235 if ru_active else 175))
        p.drawText(QRectF(cx - 75, cy + 16, 30, 14), Qt.AlignmentFlag.AlignCenter, "RU")
        if is_dark:
            p.setPen(QColor(253, 186, 116, 230 if vpn_active else 115))
        else:
            p.setPen(QColor(234, 88, 12, 235 if vpn_active else 175))
        p.drawText(QRectF(cx + 45, cy + 16, 32, 14), Qt.AlignmentFlag.AlignCenter, "VPN")

        p.end()
        self._bg_cache_key = key
        self._bg_cache_pm = pm
        return pm

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)

        w = float(self.width())
        h = float(self.height())
        cx = w / 2.0
        cy = h / 2.0
        radius = 85.0 if not self._pressed else 82.5

        t = self._time
        is_running = self._state == GatewayState.RUNNING
        is_busy = self._state in (GatewayState.STARTING, GatewayState.STOPPING)
        is_error = self._state == GatewayState.ERROR
        is_dark = self._palette.name == "dark"

        # 1. Multi-layer soft luminous halo (Amnezia circular glow)
        self._draw_glow_ring(painter, cx, cy, radius, t, is_running, is_busy, is_error, is_dark)

        # 2. Cached static backdrop (inner disc, radial auras, stream tubes & labels)
        painter.drawPixmap(0, 0, self._get_static_backdrop(cx, cy, radius, is_running, is_dark))

        # Clip animated foreground inside circle
        circle_path = QPainterPath()
        circle_path.addEllipse(QPointF(cx, cy), radius - 1.5, radius - 1.5)
        painter.save()
        painter.setClipPath(circle_path)

        # 3. Compute 3-stream packet distribution state (Main -> Cat -> RU / VPN)
        pkt_info = self._compute_packet_state(cx, cy, radius, t, is_running, is_busy)

        # 4. Draw animated micro-pulses & nexus on top of cached stream tubes
        self._draw_streams(painter, cx, cy, radius, t, is_running, pkt_info)

        # 5. Draw the animated cat wearing a cap with the paw emblem
        self._draw_ginger_cat(painter, cx, cy, t, is_running, is_busy, pkt_info)

        # 6. Draw incoming/carried packets, sparkle trails & cat's front paws directing them
        self._draw_packet_and_paws(painter, cx, cy, t, is_running, is_busy, pkt_info)

        # 7. Crisp action text inside bottom arc (with subtle translucent pill over the lower main stream)
        self._draw_status_text(painter, cx, cy, radius, is_running, is_busy, is_error)

        painter.restore()

        # 8. Final crisp luminous ring stroke on top
        self._draw_crisp_border_ring(painter, cx, cy, radius, t, is_running, is_busy, is_error)

        painter.end()

    def _draw_glow_ring(
        self,
        painter: QPainter,
        cx: float,
        cy: float,
        radius: float,
        t: float,
        is_running: bool,
        is_busy: bool,
        is_error: bool,
        is_dark: bool,
    ) -> None:
        breath = 0.5 + 0.5 * math.sin(t * (3.0 if is_running else 1.7))
        hover_boost = 1.28 if self._hovered else 1.0

        if is_error:
            base_rgb = (248, 113, 113)
        elif is_running:
            base_rgb = (255, 174, 82)
        elif is_busy:
            base_rgb = (255, 159, 67)
        else:
            base_rgb = (245, 248, 255) if is_dark else (234, 88, 12)

        layers = [
            (22.0, 10),
            (17.0, 16),
            (13.0, 24),
            (9.5, 36),
            (6.5, 55),
            (4.2, 82),
        ]
        for width_px, alpha_base in layers:
            alpha = int(min(230, alpha_base * (0.76 + 0.24 * breath) * hover_boost))
            pen = QPen(QColor(base_rgb[0], base_rgb[1], base_rgb[2], alpha), width_px)
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(QPointF(cx, cy), radius, radius)

        if is_running:
            rect = QRectF(cx - radius, cy - radius, radius * 2.0, radius * 2.0)
            # Emerald glow on left arc (RU)
            em_alpha = int(min(130, (44 + 22 * breath) * hover_boost))
            em_pen = QPen(QColor(52, 211, 153, em_alpha), 10.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
            painter.setPen(em_pen)
            painter.drawArc(rect, 125 * 16, 110 * 16)

            # Sky-blue glow on bottom arc (Main incoming stream)
            sky_alpha = int(min(125, (42 + 20 * breath) * hover_boost))
            sky_pen = QPen(QColor(56, 189, 248, sky_alpha), 9.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
            painter.setPen(sky_pen)
            painter.drawArc(rect, 240 * 16, 60 * 16)

    def _draw_crisp_border_ring(
        self,
        painter: QPainter,
        cx: float,
        cy: float,
        radius: float,
        t: float,
        is_running: bool,
        is_busy: bool,
        is_error: bool,
    ) -> None:
        rect = QRectF(cx - radius, cy - radius, radius * 2.0, radius * 2.0)

        if is_error:
            painter.setPen(QPen(QColor("#FCA5A5"), 2.4))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(QPointF(cx, cy), radius, radius)
            return

        if is_running:
            ring_grad = QLinearGradient(cx - radius, cy, cx + radius, cy)
            ring_grad.setColorAt(0.0, QColor("#34D399"))
            ring_grad.setColorAt(0.45, QColor("#E0F2FE"))
            ring_grad.setColorAt(1.0, QColor("#FF9F43"))
            painter.setPen(QPen(ring_grad, 2.7))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(QPointF(cx, cy), radius, radius)

            angle_deg = (t * 48.0) % 360.0
            glint_pen = QPen(QColor(255, 255, 255, 190), 3.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
            painter.setPen(glint_pen)
            painter.drawArc(rect, int((-angle_deg) * 16), 38 * 16)
        elif is_busy:
            painter.setPen(QPen(QColor(255, 255, 255, 75), 2.0))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(QPointF(cx, cy), radius, radius)

            angle_deg = (t * 240.0) % 360.0
            comet_pen = QPen(QColor("#FFB84D"), 3.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
            painter.setPen(comet_pen)
            painter.drawArc(rect, int((-angle_deg) * 16), 95 * 16)
        else:
            ring_grad = QLinearGradient(cx, cy - radius, cx, cy + radius)
            ring_grad.setColorAt(0.0, QColor(255, 255, 255, 248))
            ring_grad.setColorAt(0.5, QColor(232, 238, 248, 215))
            ring_grad.setColorAt(1.0, QColor(255, 255, 255, 240))
            painter.setPen(QPen(ring_grad, 2.5))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(QPointF(cx, cy), radius, radius)

    def _draw_streams(
        self,
        painter: QPainter,
        cx: float,
        cy: float,
        radius: float,
        t: float,
        is_running: bool,
        pkt_info: dict[str, object],
    ) -> None:
        main_curve, ru_curve, vpn_curve = self._stream_curves(cx, cy, radius)
        ru_active = is_running and self._routing_mode != RoutingMode.ALL_VPN
        vpn_active = is_running and self._routing_mode != RoutingMode.ALL_DIRECT

        # Subtle rising direction chevron pulses along the visible main stream segment (above status pill)
        chevron_speed = 0.95 if is_running else 0.28
        for k in range(2):
            cu = (t * chevron_speed + k * 0.5) % 1.0
            cy_pos = _lerp(cy + 46.0, cy + 23.0, cu)
            c_alpha = int(math.sin(cu * math.pi) * (205 if is_running else 95))
            if c_alpha > 10:
                painter.setPen(
                    QPen(
                        QColor(224, 242, 254, c_alpha),
                        1.5,
                        Qt.PenStyle.SolidLine,
                        Qt.PenCapStyle.RoundCap,
                        Qt.PenJoinStyle.RoundJoin,
                    )
                )
                painter.drawLine(QPointF(cx - 4.2, cy_pos + 2.6), QPointF(cx, cy_pos - 1.4))
                painter.drawLine(QPointF(cx + 4.2, cy_pos + 2.6), QPointF(cx, cy_pos - 1.4))

        # Animated micro data-dots gliding along ALL 3 streams
        speed = 0.92 if is_running else 0.24
        painter.setPen(Qt.PenStyle.NoPen)
        for i in range(4):
            u = (t * speed + i / 4.0) % 1.0
            pt_m = _cubic_bezier_point(*main_curve, u)
            a_m = int(math.sin(u * math.pi) * (240 if is_running else 115))
            painter.setBrush(QColor(224, 242, 254, a_m))
            r_m = 2.4 if is_running else 1.7
            painter.drawEllipse(pt_m, r_m, r_m)

        for i in range(3):
            u = (t * speed + i / 3.0) % 1.0
            pt_l = _cubic_bezier_point(*ru_curve, u)
            a_l = int(math.sin(u * math.pi) * (235 if ru_active else 90))
            painter.setBrush(QColor(167, 243, 208, a_l))
            r_l = 2.3 if ru_active else 1.6
            painter.drawEllipse(pt_l, r_l, r_l)

            pt_r = _cubic_bezier_point(*vpn_curve, u)
            a_r = int(math.sin(u * math.pi) * (235 if vpn_active else 90))
            painter.setBrush(QColor(254, 215, 170, a_r))
            r_r = 2.3 if vpn_active else 1.6
            painter.drawEllipse(pt_r, r_r, r_r)

        # Glowing 3-way splitter nexus right at the junction under the cat's paws
        hub_pt = main_curve[3]
        hub_color = QColor(pkt_info["color"]) if is_running else QColor("#38BDF8")  # type: ignore[arg-type]
        pulse = 0.5 + 0.5 * math.sin(t * (5.2 if is_running else 2.2))
        hub_glow = QColor(hub_color)
        hub_glow.setAlpha(int((85 + 55 * pulse) if is_running else 48))
        painter.setBrush(hub_glow)
        painter.drawEllipse(hub_pt, 8.5 + 1.5 * pulse, 6.0 + 1.0 * pulse)

        hub_core = QColor(240, 249, 255, 225 if is_running else 135)
        painter.setBrush(hub_core)
        painter.drawEllipse(hub_pt, 3.2, 2.5)

    def _compute_packet_state(
        self,
        cx: float,
        cy: float,
        radius: float,
        t: float,
        is_running: bool,
        is_busy: bool,
    ) -> dict[str, object]:
        main_curve, ru_curve, vpn_curve = self._stream_curves(cx, cy, radius)
        hub = main_curve[3]
        neutral_col = QColor("#38BDF8")
        neutral_glow = QColor(56, 189, 248, 155)

        if not is_running and not is_busy:
            bob = math.sin(t * 2.2) * 1.4
            return {
                "active": False,
                "x": hub.x(),
                "y": hub.y() + 1.0 + bob,
                "holding": False,
                "lean": 0.0,
                "color": neutral_col,
                "glow": neutral_glow,
                "label": "PKT",
                "alpha": 205,
                "tilt": math.sin(t * 1.6) * 4.0,
                "trail": [],
                "next_pkt": None,
            }

        cycle_dur = 1.65 if is_running else 1.15
        raw = t / cycle_dur
        cycle_idx = int(raw)
        phase = raw - cycle_idx  # 0.0 .. 1.0

        # Determine destination branch from routing mode
        if self._routing_mode == RoutingMode.ALL_VPN:
            to_right = True
        elif self._routing_mode == RoutingMode.ALL_DIRECT:
            to_right = False
        else:
            # Split mode: cat alternates distributing main traffic between VPN (right) and RU (left)
            to_right = (cycle_idx % 2) == 0

        direction = 1.0 if to_right else -1.0
        target_curve = vpn_curve if to_right else ru_curve
        target_color = QColor("#FF9F43") if to_right else QColor("#34D399")
        target_glow = QColor(255, 159, 67, 175) if to_right else QColor(52, 211, 153, 175)
        pkt_label = "VPN" if to_right else "RU"

        trail: list[tuple[float, float, int, QColor]] = []
        next_pkt: Optional[tuple[float, float, int]] = None

        if phase < 0.28:
            # Phase 1: Neutral packet rides UP the main stream from bottom -> hub
            u = _smoothstep(phase / 0.28)
            pt = _cubic_bezier_point(*main_curve, _lerp(0.18, 1.0, u))
            px, py = pt.x(), pt.y()
            lean = 0.0
            holding = u > 0.78
            pkt_color = _lerp_color(neutral_col, target_color, max(0.0, (u - 0.72) / 0.28))
            pkt_glow = _lerp_color(neutral_glow, target_glow, max(0.0, (u - 0.72) / 0.28))
            alpha = int(255 * min(1.0, u * 2.2))
            tilt = math.sin(u * math.pi) * 5.0 * direction

            for k in range(1, 4):
                tu = max(0.0, u - k * 0.09)
                tpt = _cubic_bezier_point(*main_curve, _lerp(0.18, 1.0, tu))
                trail.append((tpt.x(), tpt.y(), int(175 * (1.0 - k / 4.0)), neutral_col))
        elif phase < 0.72:
            # Phase 2: Cat holds packet at center and distributes it into RU (left) or VPN (right)!
            u = _smoothstep((phase - 0.28) / 0.44)
            end_pt = _cubic_bezier_point(*target_curve, 0.56)
            px = _lerp(hub.x(), end_pt.x(), u)
            arc = math.sin(u * math.pi) * 15.0
            py = _lerp(hub.y(), end_pt.y(), u) - arc
            lean = direction * u
            holding = True
            pkt_color = _lerp_color(neutral_col, target_color, min(1.0, u * 2.4))
            pkt_glow = _lerp_color(neutral_glow, target_glow, min(1.0, u * 2.4))
            alpha = 255
            tilt = math.sin(u * math.pi) * 14.0 * direction

            for k in range(1, 5):
                tu = max(0.0, u - k * 0.075)
                tx = _lerp(hub.x(), end_pt.x(), tu)
                ty = _lerp(hub.y(), end_pt.y(), tu) - math.sin(tu * math.pi) * 15.0
                trail.append((tx, ty, int(195 * (1.0 - k / 5.0)), target_color))

            # Next incoming packet already peeks onto the lower main stream near the end of Phase 2
            if u > 0.65:
                nu = (u - 0.65) / 0.35
                npt = _cubic_bezier_point(*main_curve, _lerp(0.10, 0.30, nu))
                next_pkt = (npt.x(), npt.y(), int(190 * nu))
        else:
            # Phase 3: Packet zips outward along RU or VPN stream; next packet rises up main stream!
            u = _smoothstep((phase - 0.72) / 0.28)
            pt = _cubic_bezier_point(*target_curve, _lerp(0.56, 1.0, u))
            px, py = pt.x(), pt.y()
            lean = direction * (1.0 - u)
            holding = False
            pkt_color = target_color
            pkt_glow = target_glow
            alpha = int(255 * (1.0 - u * 0.88))
            tilt = 10.0 * direction

            for k in range(1, 4):
                tu = max(0.0, u - k * 0.09)
                tpt = _cubic_bezier_point(*target_curve, _lerp(0.56, 1.0, tu))
                trail.append((tpt.x(), tpt.y(), int(160 * (1.0 - u) * (1.0 - k / 4.0)), target_color))

            # Lookahead packet visibly riding up the bottom main stream so all 3 streams stay alive!
            npt = _cubic_bezier_point(*main_curve, _lerp(0.30, 0.56, u))
            next_pkt = (npt.x(), npt.y(), int(195 + 45 * u))

        return {
            "active": True,
            "x": px,
            "y": py,
            "holding": holding,
            "lean": lean,
            "color": pkt_color,
            "glow": pkt_glow,
            "label": pkt_label,
            "alpha": max(0, min(255, alpha)),
            "tilt": tilt,
            "trail": trail,
            "next_pkt": next_pkt,
        }

    def _draw_ginger_cat(
        self,
        painter: QPainter,
        cx: float,
        cy: float,
        t: float,
        is_running: bool,
        is_busy: bool,
        pkt_info: dict[str, object],
    ) -> None:
        lean = float(pkt_info["lean"])  # -1..1
        px = float(pkt_info["x"])
        py = float(pkt_info["y"])

        if is_running:
            bob = -abs(math.sin(t * 4.4)) * 2.6
            shift_x = lean * 8.0
            head_tilt = lean * 8.5
            tail_wag = math.sin(t * 7.2) * 11.0
        elif is_busy:
            bob = -abs(math.sin(t * 6.0)) * 2.2
            shift_x = lean * 5.0
            head_tilt = lean * 6.0
            tail_wag = math.sin(t * 9.0) * 12.0
        else:
            bob = math.sin(t * 2.2) * 1.3
            shift_x = 0.0
            head_tilt = math.sin(t * 1.1) * 2.2
            tail_wag = math.sin(t * 2.4) * 7.0

        # Positioned slightly higher to frame the 3-stream Y-junction cleanly below
        cat_x = cx + shift_x
        cat_y = cy - 12.0 + bob

        # Draw new atXKot tuxedo cat mascot if present in assets/
        if not hasattr(self, "_mascot_pm"):
            from utils.logger import get_executable_dir, get_project_root
            pm = QPixmap()
            for base in (get_executable_dir(), get_project_root()):
                for fname in ("atxkot_mascot.png", "atxkot_mascot.jpg", "cat_mascot.png"):
                    cand = base / "assets" / fname
                    if cand.is_file():
                        loaded = QPixmap(str(cand))
                        if not loaded.isNull():
                            pm = loaded
                            break
                if not pm.isNull():
                    break
            self._mascot_pm = pm
        if not self._mascot_pm.isNull():
            diam = 92
            if self._mascot_scaled_pm is None:
                self._mascot_scaled_pm = self._mascot_pm.scaled(
                    diam,
                    diam,
                    Qt.AspectRatioMode.KeepAspectRatioByExpanding,
                    Qt.TransformationMode.SmoothTransformation,
                )
            scaled = self._mascot_scaled_pm
            clip = QPainterPath()
            clip.addEllipse(QPointF(cat_x, cat_y + 6.0), diam * 0.46, diam * 0.46)
            painter.save()
            painter.setClipPath(clip)
            painter.translate(cat_x, cat_y + 6.0)
            painter.rotate(head_tilt * 0.45)
            painter.drawPixmap(QPointF(-scaled.width() / 2.0, -scaled.height() / 2.0), scaled)
            painter.restore()
            return

        # 1. Fluffy striped ginger tail curling up behind body
        tail_side = -1.0 if lean >= 0 else 1.0
        tail_path = QPainterPath()
        tail_start = QPointF(cat_x + 14.0 * tail_side, cat_y + 20.0)
        tail_c1 = QPointF(cat_x + (31.0 * tail_side), cat_y + 20.0)
        tail_c2 = QPointF(cat_x + (35.0 * tail_side) + tail_wag * 0.4, cat_y + 3.0)
        tail_tip = QPointF(cat_x + (25.0 * tail_side) + tail_wag, cat_y - 6.0)
        tail_path.moveTo(tail_start)
        tail_path.cubicTo(tail_c1, tail_c2, tail_tip)

        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(QPen(QColor("#94A3B8"), 8.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawPath(tail_path)
        painter.setPen(QPen(QColor("#1E222D"), 6.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawPath(tail_path)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#F8FAFC"))
        painter.drawEllipse(tail_tip, 3.5, 3.5)

        # 2. Plump tuxedo body (dark charcoal with silver rim highlight so it pops on black)
        body_rect = QRectF(cat_x - 19.5, cat_y - 1.0, 39.0, 32.0)
        body_grad = QRadialGradient(QPointF(cat_x - 4.0, cat_y + 7.0), 25.0)
        body_grad.setColorAt(0.0, QColor("#333A4D"))
        body_grad.setColorAt(0.55, QColor("#1E222D"))
        body_grad.setColorAt(1.0, QColor("#11141B"))
        painter.setBrush(body_grad)
        painter.setPen(QPen(QColor("#94A3B8"), 1.25))
        painter.drawRoundedRect(body_rect, 16.5, 15.5)

        # Fluffy white tuxedo chest/belly bib
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#F8FAFC"))
        painter.drawEllipse(QPointF(cat_x, cat_y + 13.5), 11.5, 12.2)

        # Little seated white hind paws
        painter.setBrush(QColor("#F8FAFC"))
        painter.setPen(QPen(QColor("#94A3B8"), 0.8))
        painter.drawEllipse(QPointF(cat_x - 11.0, cat_y + 28.0), 5.2, 3.6)
        painter.drawEllipse(QPointF(cat_x + 11.0, cat_y + 28.0), 5.2, 3.6)

        # 3. Head group (tilted slightly with movement)
        painter.save()
        head_cx = cat_x
        head_cy = cat_y - 17.0
        painter.translate(head_cx, head_cy)
        painter.rotate(head_tilt)

        ear_twitch = 2.0 * math.sin(t * 5.0) if (is_running or self._hovered) else 0.0

        # Left & Right pointed ears (peek out cleanly on both sides of the cap!)
        for side in (-1.0, 1.0):
            painter.save()
            painter.rotate(ear_twitch * side)
            outer_ear = QPolygonF([
                QPointF(side * 8.5, -13.0),
                QPointF(side * 22.0, -27.5),
                QPointF(side * 21.8, -6.5),
            ])
            painter.setBrush(QColor("#1E222D"))
            painter.setPen(
                QPen(
                    QColor("#94A3B8"),
                    1.2,
                    Qt.PenStyle.SolidLine,
                    Qt.PenCapStyle.RoundCap,
                    Qt.PenJoinStyle.RoundJoin,
                )
            )
            painter.drawPolygon(outer_ear)

            inner_ear = QPolygonF([
                QPointF(side * 11.2, -13.5),
                QPointF(side * 19.4, -23.0),
                QPointF(side * 19.2, -10.0),
            ])
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#FDA4AF"))
            painter.drawPolygon(inner_ear)
            painter.restore()

        # Round cute tuxedo cat head
        head_grad = QRadialGradient(QPointF(-5.0, -5.0), 25.0)
        head_grad.setColorAt(0.0, QColor("#333A4D"))
        head_grad.setColorAt(0.55, QColor("#1E222D"))
        head_grad.setColorAt(1.0, QColor("#11141B"))
        painter.setBrush(head_grad)
        painter.setPen(QPen(QColor("#94A3B8"), 1.25))
        painter.drawEllipse(QPointF(0.0, 0.0), 22.0, 18.5)

        # White tuxedo blaze & soft muzzle cheeks
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#F8FAFC"))
        painter.drawEllipse(QPointF(0.0, 1.0), 3.9, 5.5)
        painter.drawEllipse(QPointF(-4.6, 7.3), 6.2, 4.8)
        painter.drawEllipse(QPointF(4.6, 7.3), 6.2, 4.8)
        painter.drawEllipse(QPointF(0.0, 8.6), 5.6, 4.0)

        # Expressive eyes (natural blink + pupil tracking the moving packet!)
        blink_cycle = t % 3.6
        is_blinking = blink_cycle > 3.44

        dx = px - head_cx
        dy = py - head_cy
        dist = max(1.0, math.hypot(dx, dy))
        look_x = (dx / dist) * 1.9
        look_y = (dy / dist) * 1.6

        for side in (-1.0, 1.0):
            ex = side * 8.0
            ey = -1.2
            if is_blinking:
                painter.setPen(QPen(QColor("#431407"), 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                arc_r = QRectF(ex - 4.0, ey - 2.0, 8.0, 5.0)
                painter.drawArc(arc_r, 15 * 16, 150 * 16)
            else:
                painter.setPen(QPen(QColor("#0F172A"), 1.1))
                iris_grad = QRadialGradient(QPointF(ex, ey), 5.0)
                iris_grad.setColorAt(0.0, QColor("#FEF08A"))
                iris_grad.setColorAt(0.7, QColor("#FBBF24"))
                iris_grad.setColorAt(1.0, QColor("#D97706"))
                painter.setBrush(iris_grad)
                painter.drawEllipse(QPointF(ex, ey), 4.5, 4.8)

                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QColor("#111318"))
                painter.drawEllipse(QPointF(ex + look_x, ey + look_y), 2.2, 2.7)

                painter.setBrush(QColor("#FFFFFF"))
                painter.drawEllipse(QPointF(ex - 1.4, ey - 1.7), 1.3, 1.3)
                painter.drawEllipse(QPointF(ex + 1.4, ey + 1.3), 0.65, 0.65)

        # Cute pink nose
        nose = QPolygonF([
            QPointF(-2.5, 4.2),
            QPointF(2.5, 4.2),
            QPointF(0.0, 6.9),
        ])
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#FB7185"))
        painter.drawPolygon(nose)

        # Happy smile mouth
        painter.setPen(QPen(QColor("#334155"), 1.35, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        smile_l = QPainterPath()
        smile_l.moveTo(0.0, 6.9)
        smile_l.quadTo(-2.7, 10.2, -5.8, 8.4)
        painter.drawPath(smile_l)
        smile_r = QPainterPath()
        smile_r.moveTo(0.0, 6.9)
        smile_r.quadTo(2.7, 10.2, 5.8, 8.4)
        painter.drawPath(smile_r)

        # Delicate whiskers
        whisker_pen = QPen(QColor(255, 244, 230, 195), 0.95, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(whisker_pen)
        for side in (-1.0, 1.0):
            painter.drawLine(QPointF(side * 10.8, 5.6), QPointF(side * 24.5, 3.6))
            painter.drawLine(QPointF(side * 11.2, 7.6), QPointF(side * 25.0, 7.9))
            painter.drawLine(QPointF(side * 10.8, 9.5), QPointF(side * 23.0, 11.8))

        # 4. Stylish baseball cap with anti-war / peace symbol (☮) perched neatly between the ears!
        self._draw_peace_cap(painter)

        painter.restore()

    def _draw_peace_cap(self, painter: QPainter) -> None:
        """Draw a cute baseball cap with a crisp anti-war / peace symbol (☮) in head-local coordinates."""
        # Top cap button
        painter.setPen(QPen(QColor("#172554"), 0.9))
        painter.setBrush(QColor("#60A5FA"))
        painter.drawEllipse(QPointF(0.0, -28.0), 2.3, 1.6)

        # Cap crown dome (fits neatly between the cat's ears so both ears stay clearly visible)
        crown = QPainterPath()
        crown.moveTo(-15.8, -11.8)
        crown.cubicTo(-16.2, -23.5, -8.5, -27.8, 0.0, -27.8)
        crown.cubicTo(8.5, -27.8, 16.2, -23.5, 15.8, -11.8)
        crown.quadTo(0.0, -14.2, -15.8, -11.8)
        crown.closeSubpath()

        crown_grad = QLinearGradient(-12.0, -27.0, 12.0, -11.0)
        crown_grad.setColorAt(0.0, QColor("#3B82F6"))
        crown_grad.setColorAt(0.55, QColor("#2563EB"))
        crown_grad.setColorAt(1.0, QColor("#1E3A8A"))
        painter.setBrush(crown_grad)
        painter.setPen(QPen(QColor("#172554"), 1.15, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.drawPath(crown)

        # Subtle curved baseball-cap panel seams
        seam_pen = QPen(QColor(147, 197, 253, 80), 0.85)
        painter.setPen(seam_pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        left_seam = QPainterPath()
        left_seam.moveTo(-2.2, -27.3)
        left_seam.quadTo(-10.0, -22.5, -10.5, -12.6)
        painter.drawPath(left_seam)
        right_seam = QPainterPath()
        right_seam.moveTo(2.2, -27.3)
        right_seam.quadTo(10.0, -22.5, 10.5, -12.6)
        painter.drawPath(right_seam)

        # Curved visor / brim (sits cleanly above the eyes without covering them)
        visor = QPainterPath()
        visor.moveTo(-17.4, -11.6)
        visor.quadTo(0.0, -15.2, 17.4, -11.6)
        visor.quadTo(18.6, -9.8, 15.6, -9.2)
        visor.quadTo(0.0, -11.4, -15.6, -9.2)
        visor.quadTo(-18.6, -9.8, -17.4, -11.6)
        visor.closeSubpath()

        visor_grad = QLinearGradient(0.0, -14.5, 0.0, -8.8)
        visor_grad.setColorAt(0.0, QColor("#1D4ED8"))
        visor_grad.setColorAt(1.0, QColor("#0F172A"))
        painter.setBrush(visor_grad)
        painter.setPen(QPen(QColor("#0F172A"), 1.0))
        painter.drawPath(visor)

        # Crisp specular highlight along top edge of visor
        rim_highlight = QPainterPath()
        rim_highlight.moveTo(-14.2, -10.1)
        rim_highlight.quadTo(0.0, -12.4, 14.2, -10.1)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(QPen(QColor(147, 197, 253, 170), 0.9, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawPath(rim_highlight)

        # Anti-war / Peace symbol (☮) emblem centered on the front crown panel
        pcx = 0.0
        pcy = -19.8
        pr = 5.3

        # Subtle dark circular badge backing for ultra-crisp contrast
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(15, 23, 42, 135))
        painter.drawEllipse(QPointF(pcx, pcy), pr + 1.15, pr + 1.15)

        # Crisp white cat paw print emblem centered on the front crown panel
        paint_paw_emblem(painter, QPointF(pcx, pcy), pr * 0.92)

    def _draw_mini_packet(
        self,
        painter: QPainter,
        px: float,
        py: float,
        tilt: float,
        alpha: int,
        pkt_color: QColor,
        pkt_glow: QColor,
        scale: float = 1.0,
    ) -> None:
        if alpha <= 8:
            return
        painter.save()
        painter.translate(px, py)
        painter.rotate(tilt)
        painter.scale(scale, scale)

        glow_c = QColor(pkt_glow)
        glow_c.setAlpha(int(glow_c.alpha() * (alpha / 255.0)))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(glow_c)
        painter.drawRoundedRect(QRectF(-11.5, -9.5, 23.0, 19.0), 6.5, 6.5)

        fill_c = QColor(pkt_color)
        fill_c.setAlpha(alpha)
        painter.setBrush(fill_c)
        painter.setPen(QPen(QColor(255, 255, 255, int(alpha * 0.92)), 1.25))
        painter.drawRoundedRect(QRectF(-8.2, -6.2, 16.4, 12.4), 3.8, 3.8)

        painter.setPen(
            QPen(QColor(12, 14, 18, int(alpha * 0.72)), 1.15, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        )
        painter.drawLine(QPointF(-6.4, -4.1), QPointF(0.0, 0.5))
        painter.drawLine(QPointF(6.4, -4.1), QPointF(0.0, 0.5))

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(255, 255, 255, int(alpha * 0.85)))
        painter.drawEllipse(QPointF(-5.0, -3.2), 1.05, 1.05)

        painter.restore()

    def _draw_packet_and_paws(
        self,
        painter: QPainter,
        cx: float,
        cy: float,
        t: float,
        is_running: bool,
        is_busy: bool,
        pkt_info: dict[str, object],
    ) -> None:
        px = float(pkt_info["x"])
        py = float(pkt_info["y"])
        holding = bool(pkt_info["holding"])
        lean = float(pkt_info["lean"])
        alpha = int(pkt_info["alpha"])
        tilt = float(pkt_info["tilt"])
        pkt_color: QColor = pkt_info["color"]  # type: ignore[assignment]
        pkt_glow: QColor = pkt_info["glow"]  # type: ignore[assignment]
        trail: list[tuple[float, float, int, QColor]] = pkt_info["trail"]  # type: ignore[assignment]
        next_pkt = pkt_info.get("next_pkt")

        # 1. Lookahead incoming packet already riding UP the main bottom stream
        if isinstance(next_pkt, tuple):
            nx, ny, na = next_pkt
            self._draw_mini_packet(
                painter,
                float(nx),
                float(ny),
                0.0,
                int(na),
                QColor("#38BDF8"),
                QColor(56, 189, 248, 130),
                scale=0.82,
            )

        # 2. Sparkle trail behind active packet
        for tx, ty, ta, tc in trail:
            painter.setPen(Qt.PenStyle.NoPen)
            c = QColor(tc)
            c.setAlpha(ta)
            painter.setBrush(c)
            painter.drawEllipse(QPointF(tx, ty), 2.5, 2.5)

        # 3. Main active glowing data packet
        self._draw_mini_packet(painter, px, py, tilt, alpha, pkt_color, pkt_glow, scale=1.0)

        # 4. Animated cute ginger paws (catching from main stream & guiding to RU / VPN!)
        if is_running:
            bob = -abs(math.sin(t * 4.4)) * 2.6
            shift_x = lean * 8.0
        elif is_busy:
            bob = -abs(math.sin(t * 6.0)) * 2.2
            shift_x = lean * 5.0
        else:
            bob = math.sin(t * 2.2) * 1.3
            shift_x = 0.0

        cat_x = cx + shift_x
        cat_y = cy - 12.0 + bob

        if holding:
            lp_x = _lerp(cat_x - 9.5, px - 7.8, 0.84)
            lp_y = _lerp(cat_y + 11.0, py + 1.8, 0.84)
            rp_x = _lerp(cat_x + 9.5, px + 7.8, 0.84)
            rp_y = _lerp(cat_y + 11.0, py + 1.8, 0.84)
        elif is_running or is_busy:
            # Paws reach gently downward toward the incoming main stream hub
            reach = math.sin(t * 6.0) * 1.8
            lp_x, lp_y = cat_x - 9.0, cat_y + 17.5 - reach
            rp_x, rp_y = cat_x + 9.0, cat_y + 17.5 + reach
        else:
            lp_x, lp_y = cat_x - 9.5, cat_y + 15.5
            rp_x, rp_y = cat_x + 9.5, cat_y + 15.5

        for px_i, py_i, shoulder_x in ((lp_x, lp_y, cat_x - 10.5), (rp_x, rp_y, cat_x + 10.5)):
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(QColor("#94A3B8"), 6.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawLine(QPointF(shoulder_x, cat_y + 9.5), QPointF(px_i, py_i))
            painter.setPen(QPen(QColor("#1E222D"), 4.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawLine(QPointF(shoulder_x, cat_y + 9.5), QPointF(px_i, py_i))
            painter.setPen(QPen(QColor("#94A3B8"), 0.8))
            painter.setBrush(QColor("#F8FAFC"))
            painter.drawEllipse(QPointF(px_i, py_i), 4.3, 3.6)

    def _draw_status_text(
        self,
        painter: QPainter,
        cx: float,
        cy: float,
        radius: float,
        is_running: bool,
        is_busy: bool,
        is_error: bool,
    ) -> None:
        en = get_language() == "en"
        if is_running:
            if en:
                text = "Disconnect" if self._hovered else "Connected"
            else:
                text = "Отключить" if self._hovered else "Подключено"
            color = QColor("#FCA5A5") if self._hovered else QColor("#D1FAE5")
        elif self._state == GatewayState.STARTING:
            text = "Starting..." if en else "Запуск..."
            color = QColor("#FDBA74")
        elif self._state == GatewayState.STOPPING:
            text = "Stopping..." if en else "Остановка..."
            color = QColor("#FDBA74")
        elif is_error:
            text = "Retry" if en else "Повторить"
            color = QColor("#FCA5A5")
        else:
            text = "Connect" if en else "Подключиться"
            color = QColor("#FFFFFF")

        painter.setFont(self._status_font)

        # Subtle dark glass capsule behind text so the bottom main stream stays visible above & below it
        fm = painter.fontMetrics()
        tw = float(fm.horizontalAdvance(text))
        pill_w = min(radius * 1.48, tw + 22.0)
        pill_h = 22.0
        pill_rect = QRectF(cx - pill_w / 2.0, cy + 48.0, pill_w, pill_h)

        painter.setPen(QPen(QColor(255, 255, 255, 28), 0.9))
        painter.setBrush(QColor(11, 13, 19, 206))
        painter.drawRoundedRect(pill_rect, 11.0, 11.0)

        painter.setPen(color)
        painter.drawText(pill_rect, Qt.AlignmentFlag.AlignCenter, text)


class GatewayHeroWidget(QWidget):
    """Centered Amnezia-style circular glowing cat button + sleek status readout underneath."""

    toggle_clicked = Signal()

    def __init__(self, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self._palette = palette
        self._state = GatewayState.STOPPED
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        root = QVBoxLayout(self)
        root.setContentsMargins(4, 2, 4, 6)
        root.setSpacing(6)
        root.setAlignment(Qt.AlignmentFlag.AlignHCenter)

        # Centerpiece: Circular glowing button with animated ginger cat
        self._circle_btn = CatGatewayCircleButton(palette, self)
        self._circle_btn.clicked.connect(self.toggle_clicked.emit)
        root.addWidget(self._circle_btn, 0, Qt.AlignmentFlag.AlignHCenter)

        # Centered status row underneath the circle (no KotAWG pill)
        status_row = QHBoxLayout()
        status_row.setSpacing(8)
        status_row.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._dot = QLabel("●")
        self._dot.setStyleSheet(f"font-size: 14px; color: {palette.text_muted};")
        status_row.addWidget(self._dot)

        self._status_title = QLabel("Шлюз остановлен")
        self._status_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._status_title.setStyleSheet("font-size: 18px; font-weight: 700;")
        status_row.addWidget(self._status_title)

        root.addLayout(status_row)

        self._detail_label = QLabel(
            "Нажмите на круглую кнопку, чтобы запустить разделение RU-трафика и AmneziaVPN."
        )
        self._detail_label.setObjectName("MutedLabel")
        self._detail_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._detail_label.setWordWrap(True)
        self._detail_label.setMinimumWidth(0)
        self._detail_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        root.addWidget(self._detail_label)

        self.apply_theme(palette)
        self.set_state(GatewayState.STOPPED)

    def apply_theme(self, palette: ThemePalette) -> None:
        self._palette = palette
        self._circle_btn.apply_theme(palette)
        self._refresh_visuals()

    def set_routing_mode(self, mode: RoutingMode) -> None:
        self._circle_btn.set_routing_mode(mode)

    def set_state(self, state: GatewayState, detail: str = "") -> None:
        self._state = state
        self._circle_btn.set_state(state)
        if detail:
            self._detail_label.setText(detail)
        self._refresh_visuals()

    def retranslate_ui(self) -> None:
        self._refresh_visuals()
        if self._state == GatewayState.STOPPED:
            self._detail_label.setText(tr("dash_sub_stopped"))

    def _refresh_visuals(self) -> None:
        p = self._palette
        if self._state == GatewayState.RUNNING:
            self._dot.setStyleSheet(f"font-size: 14px; color: {p.success};")
            self._status_title.setText(tr("status_active"))
            self._status_title.setStyleSheet(f"font-size: 18px; font-weight: 700; color: {p.success};")
        elif self._state == GatewayState.STARTING:
            self._dot.setStyleSheet(f"font-size: 14px; color: {p.warning};")
            self._status_title.setText(tr("status_starting_full"))
            self._status_title.setStyleSheet(f"font-size: 18px; font-weight: 700; color: {p.warning};")
        elif self._state == GatewayState.STOPPING:
            self._dot.setStyleSheet(f"font-size: 14px; color: {p.warning};")
            self._status_title.setText(tr("status_stopping_full"))
            self._status_title.setStyleSheet(f"font-size: 18px; font-weight: 700; color: {p.warning};")
        elif self._state == GatewayState.ERROR:
            self._dot.setStyleSheet(f"font-size: 14px; color: {p.danger};")
            self._status_title.setText(tr("status_error"))
            self._status_title.setStyleSheet(f"font-size: 18px; font-weight: 700; color: {p.danger};")
        else:
            self._dot.setStyleSheet(f"font-size: 14px; color: {p.text_muted};")
            self._status_title.setText(tr("status_stopped_full"))
            self._status_title.setStyleSheet(f"font-size: 18px; font-weight: 700; color: {p.text_primary};")
