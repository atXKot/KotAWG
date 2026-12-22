"""Live telemetry card for DIRECT, TUNNEL-1, and TUNNEL-2 streams."""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QEvent, Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout

from config_builder.models import StreamType
from ui.theme import ThemePalette
from utils.formatting import format_latency, format_speed
from utils.i18n import get_language


def _format_speed_bits(bytes_per_sec: float, en: bool = False) -> str:
    """Format bytes/sec as bits/sec (bps / Kbps / Mbps)."""
    bps = max(0.0, float(bytes_per_sec)) * 8.0
    if bps < 1000.0:
        return f"{int(bps)} bps" if en else f"{int(bps)} бит/с"
    kbps = bps / 1000.0
    if kbps < 1000.0:
        return f"{kbps:.1f} Kbps" if en else f"{kbps:.1f} Кбит/с"
    mbps = kbps / 1000.0
    return f"{mbps:.1f} Mbps" if en else f"{mbps:.1f} Мбит/с"


class StreamCard(QFrame):
    """Displays real-time latency, download/upload speeds, and active node for one stream."""

    ping_requested = Signal(object)  # StreamType
    speed_unit_clicked = Signal()

    def __init__(self, stream: StreamType, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self.stream = stream
        self._palette = palette
        self._latency_ms: Optional[int] = None
        self._use_bits: bool = False
        self._last_rx_bps: float = 0.0
        self._last_tx_bps: float = 0.0
        self._last_dl_text: str = "0 B/s"
        self._last_ul_text: str = "0 B/s"
        self._last_conn_text: str = "Соединений: 0"
        self.setObjectName("Card")
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        # Header: stream badge + latency pill
        header = QHBoxLayout()
        header.setSpacing(8)

        badge_labels = {
            StreamType.DIRECT: "RU / DIRECT",
            StreamType.TUNNEL_1: "AMNEZIA VPN",
            StreamType.TUNNEL_2: "TUNNEL-2",
        }
        self._badge = QLabel(badge_labels[stream])
        header.addWidget(self._badge)
        header.addStretch()

        self._latency_btn = QPushButton("⚡ Пинг")
        self._latency_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._latency_btn.setToolTip("Нажмите, чтобы проверить пинг")
        self._latency_btn.clicked.connect(lambda: self.ping_requested.emit(self.stream))
        header.addWidget(self._latency_btn)

        layout.addLayout(header)

        # Title & endpoint subtitle
        titles = {
            StreamType.DIRECT: "RU",
            StreamType.TUNNEL_1: "AmneziaVPN",
            StreamType.TUNNEL_2: "Туннель 2",
        }
        self._title = QLabel(titles[stream])
        self._title.setStyleSheet("font-size: 16px; font-weight: 700;")
        self._title.setWordWrap(True)
        self._title.setMinimumWidth(0)
        layout.addWidget(self._title)

        self._node_label = QLabel("Не настроен" if stream != StreamType.DIRECT else "Физический адаптер")
        self._node_label.setObjectName("MutedLabel")
        self._node_label.setWordWrap(True)
        self._node_label.setMinimumWidth(0)
        layout.addWidget(self._node_label)

        # Speeds grid (Download / Upload) — clickable to switch MB/s <-> Mbps
        self._speed_box = QFrame()
        self._speed_box.setObjectName("CardAlt")
        self._speed_box.setCursor(Qt.CursorShape.PointingHandCursor)
        self._speed_box.installEventFilter(self)
        speed_layout = QHBoxLayout(self._speed_box)
        speed_layout.setContentsMargins(12, 10, 12, 10)
        speed_layout.setSpacing(12)

        dl_col = QVBoxLayout()
        dl_col.setSpacing(2)
        self._dl_cap = QLabel("↓ Скачивание")
        self._dl_cap.setObjectName("MutedLabel")
        self._dl_val = QLabel("0 B/s")
        self._dl_val.setStyleSheet("font-size: 17px; font-weight: 700;")
        dl_col.addWidget(self._dl_cap)
        dl_col.addWidget(self._dl_val)

        ul_col = QVBoxLayout()
        ul_col.setSpacing(2)
        self._ul_cap = QLabel("↑ Отдача")
        self._ul_cap.setObjectName("MutedLabel")
        self._ul_val = QLabel("0 B/s")
        self._ul_val.setStyleSheet("font-size: 17px; font-weight: 700;")
        ul_col.addWidget(self._ul_cap)
        ul_col.addWidget(self._ul_val)

        speed_layout.addLayout(dl_col, 1)
        speed_layout.addLayout(ul_col, 1)
        layout.addWidget(self._speed_box)

        # Footer: active connections & role hint
        footer = QHBoxLayout()
        footer.setSpacing(8)
        self._conn_count = 0
        self._conn_label = QLabel("Соединений: 0")
        self._conn_label.setObjectName("MutedLabel")
        footer.addWidget(self._conn_label)
        footer.addStretch()
        self._role_label = QLabel("")
        self._role_label.setObjectName("MutedLabel")
        self._role_label.setWordWrap(True)
        self._role_label.setMinimumWidth(0)
        self._role_label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        footer.addWidget(self._role_label, 1)
        layout.addLayout(footer)

        self.apply_theme(palette)
        self.retranslate_ui()

    def retranslate_ui(self) -> None:
        en = get_language() == "en"
        titles = {
            StreamType.DIRECT: "RU",
            StreamType.TUNNEL_1: "AmneziaVPN",
            StreamType.TUNNEL_2: "Tunnel 2" if en else "Туннель 2",
        }
        self._title.setText(titles[self.stream])
        self._dl_cap.setText("↓ Download" if en else "↓ Скачивание")
        self._ul_cap.setText("↑ Upload" if en else "↑ Отдача")
        conn_txt = f"Connections: {self._conn_count}" if en else f"Соединений: {self._conn_count}"
        self._last_conn_text = conn_txt
        self._conn_label.setText(conn_txt)
        self._latency_btn.setToolTip(
            "Click to measure ping" if en else "Нажмите, чтобы проверить пинг"
        )
        self._speed_box.setToolTip(
            "Click to switch B/s ↔ Mbps" if en else "Нажмите, чтобы переключить МБ/с ⇄ Мбит/с"
        )
        self._refresh_speeds()
        self.set_latency(self._latency_ms)

    def eventFilter(self, watched, event) -> bool:
        if watched is self._speed_box and event.type() == QEvent.Type.MouseButtonRelease:
            if event.button() == Qt.MouseButton.LeftButton:
                self.speed_unit_clicked.emit()
                return True
        return super().eventFilter(watched, event)

    def set_use_bits(self, use_bits: bool) -> None:
        self._use_bits = bool(use_bits)
        self._refresh_speeds()

    def _refresh_speeds(self) -> None:
        en = get_language() == "en"
        if self._use_bits:
            dl_txt = _format_speed_bits(self._last_rx_bps, en=en)
            ul_txt = _format_speed_bits(self._last_tx_bps, en=en)
        else:
            dl_txt = format_speed(self._last_rx_bps)
            ul_txt = format_speed(self._last_tx_bps)
        if dl_txt != self._last_dl_text:
            self._last_dl_text = dl_txt
            self._dl_val.setText(dl_txt)
        if ul_txt != self._last_ul_text:
            self._last_ul_text = ul_txt
            self._ul_val.setText(ul_txt)

    def _stream_colors(self) -> tuple[str, str]:
        p = self._palette
        if self.stream == StreamType.DIRECT:
            return p.direct_color, p.direct_bg
        if self.stream == StreamType.TUNNEL_1:
            return p.tunnel1_color, p.tunnel1_bg
        return p.tunnel2_color, p.tunnel2_bg

    def apply_theme(self, palette: ThemePalette) -> None:
        self._palette = palette
        fg, bg = self._stream_colors()
        self._badge.setStyleSheet(
            f"background-color: {bg}; color: {fg}; padding: 4px 11px; "
            "border-radius: 8px; font-size: 12px; font-weight: 700;"
        )
        self.set_latency(self._latency_ms)

    def set_node_info(self, subtitle: str, role_hint: str = "") -> None:
        self._node_label.setText(subtitle)
        self._role_label.setText(role_hint)

    def set_traffic(self, rx_bps: float, tx_bps: float, connections: int) -> None:
        en = get_language() == "en"
        self._conn_count = connections
        self._last_rx_bps = rx_bps
        self._last_tx_bps = tx_bps
        self._refresh_speeds()
        conn_txt = f"Connections: {connections}" if en else f"Соединений: {connections}"
        if conn_txt != self._last_conn_text:
            self._last_conn_text = conn_txt
            self._conn_label.setText(conn_txt)

    def set_latency_probing(self) -> None:
        p = self._palette
        self._latency_btn.setText("⚡ ...")
        self._latency_btn.setStyleSheet(
            f"QPushButton {{ background-color: {p.bg_card_alt}; color: {p.text_muted}; border: none; "
            "border-radius: 10px; padding: 3px 10px; font-size: 12px; font-weight: 700; }}"
        )

    def set_latency(self, ms: Optional[int]) -> None:
        self._latency_ms = ms
        p = self._palette
        text = format_latency(ms)
        if ms is None or ms < 0:
            fg, bg = p.text_muted, p.bg_card_alt
        elif ms <= 90:
            fg, bg = p.direct_color, p.direct_bg
        elif ms <= 190:
            fg, bg = p.warning, p.warning_bg
        else:
            fg, bg = p.danger, p.danger_bg

        en = get_language() == "en"
        self._latency_btn.setText(
            f"⚡ {text}" if ms is not None else ("⚡ Ping" if en else "⚡ Пинг")
        )
        self._latency_btn.setStyleSheet(
            f"QPushButton {{ background-color: {bg}; color: {fg}; border: none; "
            "border-radius: 10px; padding: 4px 11px; font-size: 13px; font-weight: 700; }}"
            f"QPushButton:hover {{ border: 1px solid {fg}; }}"
        )

    def reset_live_metrics(self) -> None:
        self.set_traffic(0.0, 0.0, 0)
        self.set_latency(None)
