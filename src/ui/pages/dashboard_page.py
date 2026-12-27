"""Dashboard page: Circular glowing cat gateway button, 3-mode switcher, AmneziaVPN interceptor, MTU, GeoData, Mihomo updater, and 2 live stream cards."""

from __future__ import annotations

import sys
from typing import Optional

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, QThread, Signal
from PySide6.QtGui import QColor, QIcon, QIntValidator, QPainter, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLayout,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from config_builder.models import (
    AppConfig,
    DEFAULT_GEOIP_URL,
    DEFAULT_GEOSITE_URL,
    RoutingMode,
    StreamType,
)
from core.engine import GatewayState
from core.ws_streams import StreamTrafficSnapshot
from network.interface_detector import NetworkAdapterInfo
from network.mtu_probe import MtuProbeResult, probe_recommended_mtu
from utils.i18n import get_language, tr
from version import APP_GITHUB_REPO, APP_VERSION
from ui.theme import ThemePalette
from ui.widgets.flow_layout import FlowLayout
from ui.widgets.gateway_button import GatewayHeroWidget
from ui.widgets.stream_card import StreamCard
from utils.formatting import format_bytes, format_traffic_mb_gb_tb


def _make_reset_icon(color_hex: str, size: int = 18) -> QIcon:
    """Draw a crisp vector circular reset arrow icon at 2x DPI."""
    scale = 2
    px = QPixmap(size * scale, size * scale)
    px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.scale(scale, scale)

    pen = QPen(
        QColor(color_hex),
        2.1,
        Qt.PenStyle.SolidLine,
        Qt.PenCapStyle.RoundCap,
        Qt.PenJoinStyle.RoundJoin,
    )
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)

    m = 3.0
    rect = QRectF(m, m, size - 2 * m, size - 2 * m)
    p.drawArc(rect, 40 * 16, 285 * 16)

    tip = QPointF(size - m - 0.6, m + 4.3)
    p.setBrush(QColor(color_hex))
    p.setPen(Qt.PenStyle.NoPen)
    arrow = QPolygonF([
        QPointF(tip.x() + 0.8, tip.y() + 0.8),
        QPointF(tip.x() - 4.8, tip.y() - 0.3),
        QPointF(tip.x() - 0.6, tip.y() - 4.7),
    ])
    p.drawPolygon(arrow)
    p.end()
    px.setDevicePixelRatio(scale)
    return QIcon(px)


def _detach_layout_items(layout: QLayout) -> None:
    """Remove all widgets and nested layouts from `layout` without deleting any QWidget instances."""
    while layout.count():
        item = layout.takeAt(0)
        if item is None:
            break
        child_layout = item.layout()
        if child_layout is not None:
            _detach_layout_items(child_layout)
            child_layout.deleteLater()


class GeoSourcesDialog(QDialog):
    """Modal dialog to view and edit HTTPS GeoIP / GeoSite download URLs."""

    def __init__(self, geoip_url: str, geosite_url: str, parent=None) -> None:
        super().__init__(parent)
        en = get_language() == "en"
        self.setWindowTitle(
            "Rule Database Sources (GeoIP & GeoSite)" if en else "Источники баз правил (GeoIP и GeoSite)"
        )
        self.resize(620, 240)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)

        info = QLabel(
            "Specify direct HTTPS URLs for downloading geoip.dat and geosite.dat "
            "(defaults to the official MetaCubeX/meta-rules-dat repository):"
            if en
            else "Укажите прямые HTTPS-ссылки для загрузки geoip.dat и geosite.dat "
            "(по умолчанию используется официальный репозиторий MetaCubeX/meta-rules-dat):"
        )
        info.setObjectName("MutedLabel")
        info.setWordWrap(True)
        layout.addWidget(info)

        layout.addWidget(QLabel("geoip.dat URL:" if en else "Ссылка на geoip.dat:"))
        self._geoip_edit = QLineEdit(geoip_url or DEFAULT_GEOIP_URL)
        self._geoip_edit.setPlaceholderText(DEFAULT_GEOIP_URL)
        layout.addWidget(self._geoip_edit)

        layout.addWidget(QLabel("geosite.dat URL:" if en else "Ссылка на geosite.dat:"))
        self._geosite_edit = QLineEdit(geosite_url or DEFAULT_GEOSITE_URL)
        self._geosite_edit.setPlaceholderText(DEFAULT_GEOSITE_URL)
        layout.addWidget(self._geosite_edit)

        layout.addStretch()

        btns = QHBoxLayout()
        reset_btn = QPushButton("↩ Reset defaults" if en else "↩ По умолчанию")
        reset_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        reset_btn.clicked.connect(self._reset_defaults)
        btns.addWidget(reset_btn)

        btns.addStretch()

        cancel_btn = QPushButton("Cancel" if en else "Отмена")
        cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        cancel_btn.clicked.connect(self.reject)
        btns.addWidget(cancel_btn)

        save_btn = QPushButton("Save URLs" if en else "Сохранить ссылки")
        save_btn.setObjectName("PrimaryButton")
        save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        save_btn.clicked.connect(self._save)
        btns.addWidget(save_btn)

        layout.addLayout(btns)

    def _reset_defaults(self) -> None:
        self._geoip_edit.setText(DEFAULT_GEOIP_URL)
        self._geosite_edit.setText(DEFAULT_GEOSITE_URL)

    def _save(self) -> None:
        import ipaddress
        from urllib.parse import urlparse

        en = get_language() == "en"
        u1 = self._geoip_edit.text().strip()
        u2 = self._geosite_edit.text().strip()

        def _is_valid_https(u: str) -> bool:
            p = urlparse(u)
            host = (p.hostname or "").strip().lower()
            if p.scheme != "https" or not host:
                return False
            if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal")):
                return False
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved:
                    return False
            except ValueError:
                pass
            return True

        if not _is_valid_https(u1) or not _is_valid_https(u2):
            QMessageBox.warning(
                self,
                "Invalid URL" if en else "Некорректная ссылка",
                "Both URLs must be valid public https:// addresses."
                if en
                else "Обе ссылки должны быть корректными публичными https:// адресами.",
            )
            return
        self.accept()

    def get_urls(self) -> tuple[str, str]:
        return self._geoip_edit.text().strip(), self._geosite_edit.text().strip()


class _MtuProbeWorker(QThread):
    """Background worker that measures real Path MTU across multiple public hosts without blocking UI."""

    progress = Signal(str)
    finished_probe = Signal(object)

    def __init__(self, current_mtu: int, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._current_mtu = current_mtu

    def run(self) -> None:
        result = probe_recommended_mtu(
            self._current_mtu,
            progress_cb=lambda msg: self.progress.emit(msg),
        )
        self.finished_probe.emit(result)


class DashboardPage(QWidget):
    """Main control screen: circular glowing cat button, 3 modes, AmneziaVPN monitor, MTU, GeoData, Mihomo updater & stream cards."""

    toggle_gateway_requested = Signal()
    mode_changed = Signal(object)  # RoutingMode
    interface_changed = Signal(str)
    external_vpn_changed = Signal(str)
    refresh_adapters_requested = Signal()
    ping_requested = Signal(object)  # StreamType
    elevate_requested = Signal()
    mtu_edited = Signal(int)
    mtu_changed = Signal(int)
    update_geodata_requested = Signal()
    geodata_urls_changed = Signal(str, str)
    update_core_requested = Signal()
    update_app_requested = Signal()
    stats_period_changed = Signal(str)
    stats_reset_requested = Signal(str)

    def __init__(self, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("PageCanvas")
        self.setMinimumWidth(0)
        self._palette = palette
        self._updating_combos = False
        self._current_mode = RoutingMode.SPLIT_RU_VPN
        self._last_applied_mtu = 1500
        self._mtu_worker: Optional[_MtuProbeWorker] = None
        self._last_mtu_probe_result: Optional[MtuProbeResult] = None
        self._geoip_url = DEFAULT_GEOIP_URL
        self._geosite_url = DEFAULT_GEOSITE_URL
        self._core_version = "—"
        self._core_path = ""
        self._stats_period = "1m"

        # Responsive layout breakpoint state flags
        self._compact_margins: Optional[bool] = None
        self._compact_modes: Optional[bool] = None
        self._compact_cards: Optional[bool] = None
        self._compact_net: Optional[bool] = None
        self._compact_geo: Optional[bool] = None
        self._compact_core: Optional[bool] = None
        self._compact_app: Optional[bool] = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        self._scroll.viewport().installEventFilter(self)

        self._body = QWidget()
        self._body.setObjectName("DashboardScrollBody")
        self._body.setMinimumWidth(0)
        self._root = QVBoxLayout(self._body)
        self._root.setContentsMargins(24, 16, 24, 22)
        self._root.setSpacing(12)

        # Critical warning banner (missing admin or mihomo.exe)
        self._alert_banner = QFrame()
        self._alert_banner.setObjectName("DangerBanner")
        alert_layout = QHBoxLayout(self._alert_banner)
        alert_layout.setContentsMargins(14, 10, 14, 10)
        alert_layout.setSpacing(12)
        self._alert_label = QLabel("")
        self._alert_label.setWordWrap(True)
        self._alert_label.setMinimumWidth(0)
        alert_layout.addWidget(self._alert_label, 1)
        self._elevate_btn = QPushButton("Перезапустить от Администратора")
        self._elevate_btn.setObjectName("PrimaryButton")
        self._elevate_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._elevate_btn.clicked.connect(self.elevate_requested.emit)
        self._elevate_btn.hide()
        alert_layout.addWidget(self._elevate_btn)
        self._alert_banner.hide()
        self._root.addWidget(self._alert_banner)

        # Optional KillSwitch hint banner
        self._killswitch_banner = QFrame()
        self._killswitch_banner.setObjectName("WarningBanner")
        ks_layout = QHBoxLayout(self._killswitch_banner)
        ks_layout.setContentsMargins(14, 9, 14, 9)
        self._ks_label = QLabel(
            "⚠  Нет отклика через физический адаптер при включённой AmneziaVPN. "
            "Откройте настройки AmneziaVPN → «Соединение» и убедитесь, что выключен KillSwitch."
        )
        self._ks_label.setWordWrap(True)
        self._ks_label.setMinimumWidth(0)
        ks_layout.addWidget(self._ks_label)
        self._killswitch_banner.hide()
        self._root.addWidget(self._killswitch_banner)

        # Centerpiece: Circular glowing gateway button with animated ginger cat
        self._hero = GatewayHeroWidget(palette)
        self._hero.toggle_clicked.connect(self.toggle_gateway_requested.emit)
        self._root.addWidget(self._hero)

        # Quick 3-Mode Switcher Card (switches between 1-row horizontal and stacked vertical)
        self._mode_card = QFrame()
        self._mode_card.setObjectName("Card")
        self._mode_card.setMinimumWidth(0)
        self._mode_grid = QGridLayout(self._mode_card)
        self._mode_grid.setContentsMargins(16, 11, 16, 11)
        self._mode_grid.setHorizontalSpacing(10)
        self._mode_grid.setVerticalSpacing(8)

        self._mode_lbl = QLabel("Трафик пойдёт как:")
        self._mode_lbl.setStyleSheet("font-weight: 700;")

        self._mode_buttons: dict[RoutingMode, QPushButton] = {}
        for mode, label in (
            (RoutingMode.SPLIT_RU_VPN, "1. AmneziaVPN + RU"),
            (RoutingMode.ALL_VPN, "2. AmneziaVPN + маршруты"),
            (RoutingMode.ALL_DIRECT, "3. RU + маршруты"),
        ):
            btn = QPushButton(label)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setFixedHeight(38)
            btn.setMinimumWidth(0)
            btn.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            btn.clicked.connect(lambda _c=False, m=mode: self._on_mode_btn_clicked(m))
            self._mode_buttons[mode] = btn

        self._root.addWidget(self._mode_card)

        # 2 crisp live stream cards: RU / DIRECT and AmneziaVPN / Foreign (2 cols on wide, 1 col on narrow)
        self._cards_grid = QGridLayout()
        self._cards_grid.setHorizontalSpacing(14)
        self._cards_grid.setVerticalSpacing(12)
        self._cards: dict[StreamType, StreamCard] = {}

        self._use_bits_speed = False
        direct_card = StreamCard(StreamType.DIRECT, palette)
        direct_card.ping_requested.connect(self.ping_requested.emit)
        direct_card.speed_unit_clicked.connect(self._toggle_speed_units)
        self._cards[StreamType.DIRECT] = direct_card

        vpn_card = StreamCard(StreamType.TUNNEL_1, palette)
        vpn_card.ping_requested.connect(self.ping_requested.emit)
        vpn_card.speed_unit_clicked.connect(self._toggle_speed_units)
        self._cards[StreamType.TUNNEL_1] = vpn_card

        self._root.addLayout(self._cards_grid)

        # Traffic Statistics Card (1h / 1d / 1m per interface: RU and AmneziaVPN)
        self._stats_card = QFrame()
        self._stats_card.setObjectName("Card")
        self._stats_card.setMinimumWidth(0)
        stats_vbox = QVBoxLayout(self._stats_card)
        stats_vbox.setContentsMargins(16, 13, 16, 13)
        stats_vbox.setSpacing(10)

        stats_hdr = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
        self._stats_title = QLabel("Статистика трафика")
        self._stats_title.setStyleSheet("font-size: 15px; font-weight: 700;")
        stats_hdr.addWidget(self._stats_title)

        self._stats_period_btns: dict[str, QPushButton] = {}
        for pkey, plabel in (("1h", "За час"), ("1d", "За день"), ("1m", "За месяц")):
            pbtn = QPushButton(plabel)
            pbtn.setCursor(Qt.CursorShape.PointingHandCursor)
            pbtn.setFixedHeight(28)
            pbtn.clicked.connect(lambda _c=False, pk=pkey: self._on_stats_period_clicked(pk))
            self._stats_period_btns[pkey] = pbtn
            stats_hdr.addWidget(pbtn)

        self._stats_reset_all_btn = QPushButton("")
        self._stats_reset_all_btn.setFixedSize(32, 32)
        self._stats_reset_all_btn.setIconSize(QSize(18, 18))
        self._stats_reset_all_btn.setIcon(_make_reset_icon(palette.text_primary))
        self._stats_reset_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._stats_reset_all_btn.setToolTip("Сбросить статистику за выбранный период")
        self._stats_reset_all_btn.clicked.connect(lambda: self.stats_reset_requested.emit(self._stats_period))
        stats_hdr.addWidget(self._stats_reset_all_btn)
        stats_vbox.addLayout(stats_hdr)

        self._stats_grid = QGridLayout()
        self._stats_grid.setHorizontalSpacing(12)
        self._stats_grid.setVerticalSpacing(10)

        def _make_stat_subcard(title_text: str) -> tuple[QFrame, QLabel, QLabel, QProgressBar, QLabel]:
            box = QFrame()
            box.setObjectName("CardAlt")
            box.setMinimumWidth(0)
            vbox = QVBoxLayout(box)
            vbox.setContentsMargins(12, 10, 12, 10)
            vbox.setSpacing(6)

            top = QHBoxLayout()
            top.setSpacing(6)
            name_lbl = QLabel(title_text)
            name_lbl.setStyleSheet("font-weight: 700; font-size: 13px; background: transparent;")
            top.addWidget(name_lbl)
            top.addStretch(1)

            tot_lbl = QLabel("Всего: 0 МБ")
            top.addWidget(tot_lbl)
            vbox.addLayout(top)

            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(0)
            bar.setTextVisible(False)
            bar.setFixedHeight(6)
            vbox.addWidget(bar)

            dl_ul_lbl = QLabel("↓ 0 МБ  •  ↑ 0 МБ")
            dl_ul_lbl.setMinimumWidth(0)
            dl_ul_lbl.setStyleSheet("font-size: 12px; background: transparent;")
            vbox.addWidget(dl_ul_lbl)
            return box, name_lbl, tot_lbl, bar, dl_ul_lbl

        (
            self._ru_stat_box,
            self._ru_stat_name,
            self._ru_stat_total,
            self._ru_stat_bar,
            self._ru_stat_dlul,
        ) = _make_stat_subcard("RU")
        (
            self._vpn_stat_box,
            self._vpn_stat_name,
            self._vpn_stat_total,
            self._vpn_stat_bar,
            self._vpn_stat_dlul,
        ) = _make_stat_subcard("AmneziaVPN")

        stats_vbox.addLayout(self._stats_grid)
        self._root.addWidget(self._stats_card)

        # External VPN Interception & Physical Adapter Binding Card
        self._net_card = QFrame()
        self._net_card.setObjectName("Card")
        self._net_card.setMinimumWidth(0)
        self._net_vbox = QVBoxLayout(self._net_card)
        self._net_vbox.setContentsMargins(16, 13, 16, 13)
        self._net_vbox.setSpacing(9)

        self._ext_lbl = QLabel("Внешний VPN:")
        self._ext_lbl.setStyleSheet("font-weight: 700;")

        self._ext_vpn_badge = QLabel("○ Ожидание AmneziaVPN...")
        self._ext_vpn_badge.setMinimumWidth(0)

        self._ext_combo = QComboBox()
        self._ext_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self._ext_combo.setMinimumContentsLength(10)
        self._ext_combo.setMinimumWidth(90)
        self._ext_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._ext_combo.currentIndexChanged.connect(self._on_ext_changed)

        self._nic_lbl = QLabel("Адаптер RU (DIRECT):")
        self._nic_lbl.setStyleSheet("font-weight: 600;")

        self._nic_combo = QComboBox()
        self._nic_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self._nic_combo.setMinimumContentsLength(10)
        self._nic_combo.setMinimumWidth(90)
        self._nic_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._nic_combo.currentIndexChanged.connect(self._on_nic_changed)

        self._refresh_btn = QPushButton("↻ Обновить")
        self._refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._refresh_btn.clicked.connect(self.refresh_adapters_requested.emit)

        self._session_totals = QLabel("Сессия: ↓ 0 B  ↑ 0 B")
        self._session_totals.setObjectName("MutedLabel")
        self._session_totals.hide()

        self._root.addWidget(self._net_card)

        # System Tools Card: YAML MTU + GeoIP/GeoSite + Mihomo Core Version & GitHub Updater
        self._tools_card = QFrame()
        self._tools_card.setObjectName("Card")
        self._tools_card.setMinimumWidth(0)
        tools_vbox = QVBoxLayout(self._tools_card)
        tools_vbox.setContentsMargins(16, 13, 16, 13)
        tools_vbox.setSpacing(10)

        # Row 1: YAML MTU quick control (automatically wraps via FlowLayout on narrow widths)
        mtu_flow = FlowLayout(margin=0, h_spacing=8, v_spacing=8)

        mtu_lbl = QLabel("MTU (tun.mtu):")
        mtu_lbl.setStyleSheet("font-weight: 700;")
        mtu_flow.addWidget(mtu_lbl)

        self._mtu_edit = QLineEdit("1500")
        self._mtu_edit.setValidator(QIntValidator(576, 9000, self))
        self._mtu_edit.setMaxLength(4)
        self._mtu_edit.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._mtu_edit.setPlaceholderText("1500")
        self._mtu_edit.setFixedWidth(84)
        self._mtu_edit.setToolTip(
            "Введите значение MTU с клавиатуры (576–9000, по умолчанию 1500). Колёсико мыши отключено."
        )
        self._mtu_edit.textEdited.connect(self._on_mtu_text_edited)
        self._mtu_edit.editingFinished.connect(self._on_mtu_editing_finished)
        self._mtu_edit.returnPressed.connect(self._on_apply_mtu_btn_clicked)
        mtu_flow.addWidget(self._mtu_edit)

        self._mtu_unit_lbl = QLabel("байт")
        self._mtu_unit_lbl.setObjectName("MutedLabel")
        mtu_flow.addWidget(self._mtu_unit_lbl)

        for preset_val in (1280, 1376, 1400, 1500):
            p_btn = QPushButton(str(preset_val))
            p_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            p_btn.setFixedWidth(66)
            p_btn.setToolTip(f"Установить MTU = {preset_val}")
            p_btn.clicked.connect(lambda _c=False, v=preset_val: self._apply_mtu_value(v))
            mtu_flow.addWidget(p_btn)

        self._mtu_apply_btn = QPushButton("Применить MTU")
        self._mtu_apply_btn.setObjectName("PrimaryButton")
        self._mtu_apply_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._mtu_apply_btn.clicked.connect(self._on_apply_mtu_btn_clicked)
        mtu_flow.addWidget(self._mtu_apply_btn)

        self._mtu_check_btn = QPushButton(tr("dash_mtu_check"))
        self._mtu_check_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._mtu_check_btn.setToolTip(
            "Замерить максимальный размер пакета без фрагментации (PMTUD) и получить рекомендацию"
        )
        self._mtu_check_btn.clicked.connect(self._on_check_mtu_clicked)
        mtu_flow.addWidget(self._mtu_check_btn)

        tools_vbox.addLayout(mtu_flow)

        # Compact inline MTU probe result banner (hidden until user clicks "Проверить MTU")
        self._mtu_probe_frame = QFrame()
        self._mtu_probe_frame.setObjectName("CardAlt")
        self._mtu_probe_frame.setVisible(False)
        probe_row = QHBoxLayout(self._mtu_probe_frame)
        probe_row.setContentsMargins(12, 8, 12, 8)
        probe_row.setSpacing(10)

        self._mtu_probe_lbl = QLabel("")
        self._mtu_probe_lbl.setWordWrap(True)
        self._mtu_probe_lbl.setMinimumWidth(0)
        probe_row.addWidget(self._mtu_probe_lbl, 1)

        self._mtu_use_rec_btn = QPushButton("")
        self._mtu_use_rec_btn.setObjectName("PrimaryButton")
        self._mtu_use_rec_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._mtu_use_rec_btn.setVisible(False)
        self._mtu_use_rec_btn.clicked.connect(self._on_use_recommended_mtu_clicked)
        probe_row.addWidget(self._mtu_use_rec_btn, 0)

        tools_vbox.addWidget(self._mtu_probe_frame)

        # Row 2: GeoIP / GeoSite Updater + Sources URL button (responsive single-row / 2-row)
        self._geo_container = QVBoxLayout()
        self._geo_container.setContentsMargins(0, 0, 0, 0)
        self._geo_container.setSpacing(6)

        self._geo_lbl = QLabel("Базы GeoIP / GeoSite:")
        self._geo_lbl.setStyleSheet("font-weight: 600;")

        self._geo_status_lbl = QLabel("Проверка баз...")
        self._geo_status_lbl.setObjectName("MutedLabel")
        self._geo_status_lbl.setWordWrap(True)
        self._geo_status_lbl.setMinimumWidth(0)
        self._geo_status_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        self._geo_sources_btn = QPushButton("🔗 Источники правил")
        self._geo_sources_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._geo_sources_btn.setToolTip("Посмотреть или изменить ссылки (URL), откуда загружаются geoip.dat и geosite.dat")
        self._geo_sources_btn.clicked.connect(self._open_geo_sources_dialog)

        self._geo_update_btn = QPushButton("🔄 Обновить GeoIP / GeoSite")
        self._geo_update_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._geo_update_btn.clicked.connect(self.update_geodata_requested.emit)

        tools_vbox.addLayout(self._geo_container)

        # Row 3: Mihomo Core Version & GitHub Updater (responsive single-row / 2-row)
        self._core_container = QVBoxLayout()
        self._core_container.setContentsMargins(0, 0, 0, 0)
        self._core_container.setSpacing(6)

        self._core_lbl = QLabel("Ядро Mihomo:")
        self._core_lbl.setStyleSheet("font-weight: 600;")

        self._core_ver_lbl = QLabel("—")
        self._core_ver_lbl.setStyleSheet("font-weight: 700;")

        self._core_status_lbl = QLabel("GitHub: MetaCubeX/mihomo")
        self._core_status_lbl.setObjectName("MutedLabel")
        self._core_status_lbl.setWordWrap(True)
        self._core_status_lbl.setMinimumWidth(0)
        self._core_status_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        self._update_core_btn = QPushButton("⬇ Обновить ядро")
        self._update_core_btn.setObjectName("PrimaryButton")
        self._update_core_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._update_core_btn.setToolTip("Проверить и обновить ядро Mihomo с GitHub")
        self._update_core_btn.clicked.connect(self.update_core_requested.emit)

        tools_vbox.addLayout(self._core_container)

        # Row 4: KotAWG App Version & GitHub Releases Updater (stable releases only)
        self._app_container = QVBoxLayout()
        self._app_container.setContentsMargins(0, 0, 0, 0)
        self._app_container.setSpacing(6)

        self._app_lbl = QLabel("Версия программы:")
        self._app_lbl.setStyleSheet("font-weight: 600;")

        self._app_ver_lbl = QLabel(f"v{APP_VERSION}")
        self._app_ver_lbl.setStyleSheet("font-weight: 700;")

        self._app_status_lbl = QLabel(f"GitHub: {APP_GITHUB_REPO}")
        self._app_status_lbl.setObjectName("MutedLabel")
        self._app_status_lbl.setWordWrap(True)
        self._app_status_lbl.setMinimumWidth(0)
        self._app_status_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        self._update_app_btn = QPushButton("🔍 Проверить обновления")
        self._update_app_btn.setObjectName("PrimaryButton")
        self._update_app_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._update_app_btn.setToolTip("Проверить наличие стабильного релиза KotAWG на GitHub")
        self._update_app_btn.clicked.connect(self.update_app_requested.emit)

        tools_vbox.addLayout(self._app_container)
        self._root.addWidget(self._tools_card)
        self._root.addStretch()

        self._scroll.setWidget(self._body)
        outer.addWidget(self._scroll, 1)

        self._last_ext_vpn: Optional[NetworkAdapterInfo] = None
        self._last_config: Optional[AppConfig] = None
        self._last_physical_name: str = ""
        self._last_dl_bytes: int = 0
        self._last_ul_bytes: int = 0
        self._last_stats_sig: Optional[tuple] = None

        # Build initial layout (defaults to wide layout, adapts instantly on show/resize)
        self._update_responsive_layout(900)
        self.apply_theme(palette)
        self.retranslate_ui()

    def retranslate_ui(self) -> None:
        is_en = get_language() == "en"
        self._hero.retranslate_ui()
        self._hero.update()
        self._elevate_btn.setText(tr("dash_admin_btn"))
        self._mode_lbl.setText(tr("dash_mode_label"))
        self._mode_buttons[RoutingMode.SPLIT_RU_VPN].setText("1. AmneziaVPN + RU")
        self._mode_buttons[RoutingMode.ALL_VPN].setText(
            "2. AmneziaVPN + routes" if is_en else "2. AmneziaVPN + маршруты"
        )
        self._mode_buttons[RoutingMode.ALL_DIRECT].setText(
            "3. RU + routes" if is_en else "3. RU + маршруты"
        )
        self._stats_title.setText("Traffic Statistics" if is_en else "Статистика трафика")
        period_labels = (
            {"1h": "1 hour", "1d": "1 day", "1m": "1 month"}
            if is_en
            else {"1h": "За час", "1d": "За день", "1m": "За месяц"}
        )
        for pkey, pbtn in self._stats_period_btns.items():
            pbtn.setText(period_labels[pkey])
        self._stats_reset_all_btn.setToolTip(
            "Reset traffic statistics for selected period"
            if is_en
            else "Сбросить статистику за выбранный период"
        )
        self._ext_lbl.setText(tr("dash_vpn_label"))
        self._nic_lbl.setText(tr("dash_phys_label"))
        self._refresh_btn.setText("↻ Refresh" if is_en else "↻ Обновить")
        self._mtu_unit_lbl.setText("bytes" if is_en else "байт")
        self._mtu_apply_btn.setText(tr("dash_mtu_apply"))
        if self._mtu_worker is not None and self._mtu_worker.isRunning():
            self._mtu_check_btn.setText(tr("dash_mtu_checking"))
        else:
            self._mtu_check_btn.setText(tr("dash_mtu_check"))
        self._mtu_check_btn.setToolTip(
            "Measure maximum unfragmented packet size (PMTUD) across multiple hosts and recommend MTU"
            if is_en
            else "Замерить максимальный размер пакета без фрагментации (PMTUD) и получить рекомендацию"
        )
        if self._last_mtu_probe_result is not None:
            self._render_mtu_probe_result(self._last_mtu_probe_result)
        self._geo_lbl.setText(tr("dash_geo_label"))
        self._geo_sources_btn.setText(tr("dash_geo_sources"))
        self._geo_update_btn.setText(tr("dash_geo_update"))
        self._core_lbl.setText(tr("dash_core_label"))
        self._update_core_btn.setText(tr("dash_core_update"))
        self._app_lbl.setText("App version:" if is_en else "Версия программы:")
        self._update_app_btn.setText("🔍 Check updates" if is_en else "🔍 Проверить обновления")
        self._ks_label.setText(
            "⚠  No response via physical adapter while AmneziaVPN is active. "
            "Open AmneziaVPN → Connection settings and make sure KillSwitch is disabled."
            if is_en
            else "⚠  Нет отклика через физический адаптер при включённой AmneziaVPN. "
            "Откройте настройки AmneziaVPN → «Соединение» и убедитесь, что выключен KillSwitch."
        )
        for card in self._cards.values():
            card.retranslate_ui()
        self.update_external_vpn_badge(self._last_ext_vpn)
        if self._last_config is not None:
            self.refresh_stream_descriptions(
                config=self._last_config,
                physical_name=self._last_physical_name or ("Auto" if is_en else "Авто"),
                external_vpn=self._last_ext_vpn,
            )
        prefix = "Session:" if is_en else "Сессия:"
        self._session_totals.setText(
            f"{prefix} ↓ {format_bytes(self._last_dl_bytes)}  ↑ {format_bytes(self._last_ul_bytes)}"
        )

    # ------------------------------------------------------------------
    # Responsive Layout Engine (prevents horizontal clipping on narrow windows)
    # ------------------------------------------------------------------

    def eventFilter(self, watched, event) -> bool:
        if watched is self._scroll.viewport() and event.type() == QEvent.Type.Resize:
            self._update_responsive_layout(self._scroll.viewport().width())
        return super().eventFilter(watched, event)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        vw = self._scroll.viewport().width()
        if vw > 0:
            self._update_responsive_layout(vw)

    def _update_responsive_layout(self, viewport_width: int) -> None:
        if viewport_width <= 0:
            return

        compact_margins = viewport_width < 640
        if compact_margins != self._compact_margins:
            self._compact_margins = compact_margins
            hm = 12 if compact_margins else 24
            self._root.setContentsMargins(hm, 14, hm, 20)

        compact_modes = viewport_width < 760
        if compact_modes != self._compact_modes:
            self._compact_modes = compact_modes
            self._rebuild_mode_layout(compact_modes)

        compact_cards = viewport_width < 640
        if compact_cards != self._compact_cards:
            self._compact_cards = compact_cards
            self._rebuild_cards_layout(compact_cards)

        compact_net = viewport_width < 780
        if compact_net != self._compact_net:
            self._compact_net = compact_net
            self._rebuild_net_layout(compact_net)

        compact_geo = viewport_width < 920
        if compact_geo != self._compact_geo:
            self._compact_geo = compact_geo
            self._rebuild_geo_layout(compact_geo)

        compact_core = viewport_width < 740
        if compact_core != self._compact_core:
            self._compact_core = compact_core
            self._rebuild_core_layout(compact_core)

        compact_app = viewport_width < 740
        if compact_app != self._compact_app:
            self._compact_app = compact_app
            self._rebuild_app_layout(compact_app)

    def _toggle_speed_units(self) -> None:
        self._use_bits_speed = not self._use_bits_speed
        for card in self._cards.values():
            card.set_use_bits(self._use_bits_speed)

    def _rebuild_mode_layout(self, compact: bool) -> None:
        _detach_layout_items(self._mode_grid)
        modes_order = (
            RoutingMode.SPLIT_RU_VPN,
            RoutingMode.ALL_VPN,
            RoutingMode.ALL_DIRECT,
        )
        if not compact:
            self._mode_grid.addWidget(self._mode_lbl, 0, 0)
            self._mode_grid.setColumnStretch(0, 0)
            for idx, mode in enumerate(modes_order, start=1):
                self._mode_grid.addWidget(self._mode_buttons[mode], 0, idx)
                self._mode_grid.setColumnStretch(idx, 1)
        else:
            self._mode_grid.addWidget(self._mode_lbl, 0, 0)
            self._mode_grid.setColumnStretch(0, 1)
            for col in (1, 2, 3):
                self._mode_grid.setColumnStretch(col, 0)
            for row_idx, mode in enumerate(modes_order, start=1):
                self._mode_grid.addWidget(self._mode_buttons[mode], row_idx, 0)

    def _rebuild_cards_layout(self, compact: bool) -> None:
        _detach_layout_items(self._cards_grid)
        direct_card = self._cards[StreamType.DIRECT]
        vpn_card = self._cards[StreamType.TUNNEL_1]
        if not compact:
            self._cards_grid.addWidget(direct_card, 0, 0)
            self._cards_grid.addWidget(vpn_card, 0, 1)
            self._cards_grid.setColumnStretch(0, 1)
            self._cards_grid.setColumnStretch(1, 1)
        else:
            self._cards_grid.addWidget(direct_card, 0, 0)
            self._cards_grid.addWidget(vpn_card, 1, 0)
            self._cards_grid.setColumnStretch(0, 1)
            self._cards_grid.setColumnStretch(1, 0)

        _detach_layout_items(self._stats_grid)
        if not compact:
            self._stats_grid.addWidget(self._ru_stat_box, 0, 0)
            self._stats_grid.addWidget(self._vpn_stat_box, 0, 1)
            self._stats_grid.setColumnStretch(0, 1)
            self._stats_grid.setColumnStretch(1, 1)
        else:
            self._stats_grid.addWidget(self._ru_stat_box, 0, 0)
            self._stats_grid.addWidget(self._vpn_stat_box, 1, 0)
            self._stats_grid.setColumnStretch(0, 1)
            self._stats_grid.setColumnStretch(1, 0)

    def _rebuild_net_layout(self, compact: bool) -> None:
        _detach_layout_items(self._net_vbox)
        if not compact:
            ext_row = QHBoxLayout()
            ext_row.setSpacing(10)
            ext_row.addWidget(self._ext_lbl)
            ext_row.addWidget(self._ext_vpn_badge)
            ext_row.addWidget(self._ext_combo, 1)
            self._net_vbox.addLayout(ext_row)

            phys_row = QHBoxLayout()
            phys_row.setSpacing(10)
            phys_row.addWidget(self._nic_lbl)
            phys_row.addWidget(self._nic_combo, 1)
            phys_row.addWidget(self._refresh_btn)
            self._net_vbox.addLayout(phys_row)
        else:
            ext_top = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
            ext_top.addWidget(self._ext_lbl)
            ext_top.addWidget(self._ext_vpn_badge)
            self._net_vbox.addLayout(ext_top)

            self._net_vbox.addWidget(self._ext_combo)

            phys_top = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
            phys_top.addWidget(self._nic_lbl)
            self._net_vbox.addLayout(phys_top)

            phys_bot = QHBoxLayout()
            phys_bot.setSpacing(8)
            phys_bot.addWidget(self._nic_combo, 1)
            phys_bot.addWidget(self._refresh_btn)
            self._net_vbox.addLayout(phys_bot)

    def _rebuild_geo_layout(self, compact: bool) -> None:
        _detach_layout_items(self._geo_container)
        if not compact:
            row = QHBoxLayout()
            row.setSpacing(8)
            row.addWidget(self._geo_lbl)
            row.addWidget(self._geo_status_lbl, 1)
            row.addWidget(self._geo_sources_btn)
            row.addWidget(self._geo_update_btn)
            self._geo_container.addLayout(row)
        else:
            top = QHBoxLayout()
            top.setSpacing(8)
            top.addWidget(self._geo_lbl)
            top.addWidget(self._geo_status_lbl, 1)
            self._geo_container.addLayout(top)

            btns = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
            btns.addWidget(self._geo_sources_btn)
            btns.addWidget(self._geo_update_btn)
            self._geo_container.addLayout(btns)

    def _rebuild_core_layout(self, compact: bool) -> None:
        _detach_layout_items(self._core_container)
        if not compact:
            row = QHBoxLayout()
            row.setSpacing(8)
            row.addWidget(self._core_lbl)
            row.addWidget(self._core_ver_lbl)
            row.addWidget(self._core_status_lbl, 1)
            row.addWidget(self._update_core_btn)
            self._core_container.addLayout(row)
        else:
            top = QHBoxLayout()
            top.setSpacing(8)
            top.addWidget(self._core_lbl)
            top.addWidget(self._core_ver_lbl)
            top.addWidget(self._core_status_lbl, 1)
            self._core_container.addLayout(top)

            btns = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
            btns.addWidget(self._update_core_btn)
            self._core_container.addLayout(btns)

    def _rebuild_app_layout(self, compact: bool) -> None:
        _detach_layout_items(self._app_container)
        if not compact:
            row = QHBoxLayout()
            row.setSpacing(8)
            row.addWidget(self._app_lbl)
            row.addWidget(self._app_ver_lbl)
            row.addWidget(self._app_status_lbl, 1)
            row.addWidget(self._update_app_btn)
            self._app_container.addLayout(row)
        else:
            top = QHBoxLayout()
            top.setSpacing(8)
            top.addWidget(self._app_lbl)
            top.addWidget(self._app_ver_lbl)
            top.addWidget(self._app_status_lbl, 1)
            self._app_container.addLayout(top)

            btns = FlowLayout(margin=0, h_spacing=8, v_spacing=6)
            btns.addWidget(self._update_app_btn)
            self._app_container.addLayout(btns)

    # ------------------------------------------------------------------
    # Theme, Modes & Controls
    # ------------------------------------------------------------------

    def apply_theme(self, palette: ThemePalette) -> None:
        self._palette = palette
        self._hero.apply_theme(palette)
        for card in self._cards.values():
            card.apply_theme(palette)
        self._refresh_mode_buttons()
        self._refresh_stats_theme()
        self._core_ver_lbl.setStyleSheet(f"font-weight: 700; color: {palette.accent};")
        self._app_ver_lbl.setStyleSheet(f"font-weight: 700; color: {palette.accent};")
        if self._last_mtu_probe_result is not None:
            self._render_mtu_probe_result(self._last_mtu_probe_result)

    def _on_mode_btn_clicked(self, mode: RoutingMode) -> None:
        if mode == self._current_mode:
            return
        self._current_mode = mode
        self._hero.set_routing_mode(mode)
        self._refresh_mode_buttons()
        self.mode_changed.emit(mode)

    def set_routing_mode(self, mode: RoutingMode) -> None:
        self._current_mode = mode
        self._hero.set_routing_mode(mode)
        self._refresh_mode_buttons()

    def _refresh_mode_buttons(self) -> None:
        p = self._palette
        colors = {
            RoutingMode.SPLIT_RU_VPN: (p.accent, p.tunnel1_bg),
            RoutingMode.ALL_VPN: (p.tunnel2_color, p.tunnel2_bg),
            RoutingMode.ALL_DIRECT: (p.direct_color, p.direct_bg),
        }
        for mode, btn in self._mode_buttons.items():
            if mode == self._current_mode:
                fg, bg = colors[mode]
                btn.setStyleSheet(
                    f"QPushButton {{ background-color: {bg}; color: {fg}; "
                    f"border: 1.5px solid {fg}; border-radius: 9px; font-weight: 700; }}"
                )
            else:
                btn.setStyleSheet(
                    f"QPushButton {{ background-color: transparent; color: {p.text_secondary}; "
                    f"border: 1px solid {p.border}; border-radius: 9px; font-weight: 500; }}"
                    f"QPushButton:hover {{ border-color: {p.border_strong}; color: {p.text_primary}; }}"
                )

    def _parse_mtu_text(self) -> int:
        digits = "".join(ch for ch in self._mtu_edit.text() if ch.isdigit())
        if not digits:
            return self._last_applied_mtu
        try:
            return max(576, min(9000, int(digits)))
        except ValueError:
            return self._last_applied_mtu

    def _on_mtu_text_edited(self, text: str) -> None:
        if self._updating_combos:
            return
        digits = "".join(ch for ch in text if ch.isdigit())
        if not digits:
            return
        try:
            val = int(digits)
        except ValueError:
            return
        if 576 <= val <= 9000:
            self.mtu_edited.emit(val)

    def _on_mtu_editing_finished(self) -> None:
        if self._updating_combos:
            return
        val = self._parse_mtu_text()
        self._mtu_edit.blockSignals(True)
        self._mtu_edit.setText(str(val))
        self._mtu_edit.blockSignals(False)
        if val != self._last_applied_mtu:
            self._last_applied_mtu = val
            self.mtu_changed.emit(val)

    def _on_apply_mtu_btn_clicked(self) -> None:
        self._apply_mtu_value(self._parse_mtu_text())

    def _apply_mtu_value(self, value: int) -> None:
        val = max(576, min(9000, int(value)))
        self._mtu_edit.blockSignals(True)
        self._mtu_edit.setText(str(val))
        self._mtu_edit.blockSignals(False)
        self._last_applied_mtu = val
        self.mtu_changed.emit(val)

    def set_mtu_value(self, value: int) -> None:
        if self._mtu_edit.hasFocus():
            return
        val = max(576, min(9000, int(value)))
        self._mtu_edit.blockSignals(True)
        self._mtu_edit.setText(str(val))
        self._mtu_edit.blockSignals(False)
        self._last_applied_mtu = val

    def current_mtu(self) -> int:
        return self._parse_mtu_text()

    def _on_check_mtu_clicked(self) -> None:
        if self._mtu_worker is not None and self._mtu_worker.isRunning():
            return
        cur = self._parse_mtu_text()
        self._mtu_check_btn.setEnabled(False)
        self._mtu_check_btn.setText(tr("dash_mtu_checking"))
        self._mtu_use_rec_btn.setVisible(False)
        self._mtu_probe_frame.setVisible(True)
        p = self._palette
        self._mtu_probe_frame.setStyleSheet(
            f"QFrame#CardAlt {{ background-color: {p.bg_card_alt}; border: 1px solid {p.border_strong}; border-radius: 10px; }}"
        )
        en = get_language() == "en"
        self._mtu_probe_lbl.setStyleSheet(f"color: {p.text_secondary}; font-size: 13px; background: transparent;")
        self._mtu_probe_lbl.setText("Measuring MTU..." if en else "Замеряю MTU...")

        worker = _MtuProbeWorker(cur, self)
        worker.progress.connect(self._on_mtu_probe_progress)
        worker.finished_probe.connect(self._on_mtu_probe_finished)
        worker.finished.connect(worker.deleteLater)
        self._mtu_worker = worker
        worker.start()

    def _on_mtu_probe_progress(self, msg: str) -> None:
        en = get_language() == "en"
        prefix = "Checking" if en else "Проверка"
        self._mtu_probe_lbl.setText(f"{prefix} {msg} ...")

    def _on_mtu_probe_finished(self, result: object) -> None:
        self._mtu_worker = None
        self._mtu_check_btn.setEnabled(True)
        self._mtu_check_btn.setText(tr("dash_mtu_check"))
        if isinstance(result, MtuProbeResult):
            self._last_mtu_probe_result = result
            self._render_mtu_probe_result(result)

    def _render_mtu_probe_result(self, result: MtuProbeResult) -> None:
        en = get_language() == "en"
        p = self._palette
        parts = [f"{m.host}: {m.mtu}" if m.ok and m.mtu is not None else f"{m.host}: —" for m in result.measurements]
        details = ", ".join(parts)
        cur = result.current_mtu
        rec = result.recommended_mtu

        self._mtu_probe_frame.setVisible(True)
        if result.status == "icmp_blocked" or rec is None:
            self._mtu_use_rec_btn.setVisible(False)
            self._mtu_probe_frame.setStyleSheet(
                f"QFrame#CardAlt {{ background-color: {p.warning_bg}; border: 1px solid {p.warning}; border-radius: 10px; }}"
            )
            self._mtu_probe_lbl.setStyleSheet(f"color: {p.text_primary}; font-size: 13px; background: transparent;")
            self._mtu_probe_lbl.setText(
                f"Could not measure MTU (ICMP blocked or hosts unreachable: {details})."
                if en
                else f"Не удалось замерить MTU (ICMP заблокирован или нет ответа от хостов: {details})."
            )
            return

        if result.status == "optimal":
            self._mtu_use_rec_btn.setVisible(False)
            self._mtu_probe_frame.setStyleSheet(
                f"QFrame#CardAlt {{ background-color: {p.direct_bg}; border: 1px solid {p.direct_color}; border-radius: 10px; }}"
            )
            self._mtu_probe_lbl.setStyleSheet(f"color: {p.text_primary}; font-size: 13px; background: transparent;")
            self._mtu_probe_lbl.setText(
                f"✓ Current MTU {cur} is optimal (measured: {rec} • {details})."
                if en
                else f"✓ Текущее значение MTU {cur} оптимально (замер: {rec} • {details})."
            )
            return

        self._mtu_probe_frame.setStyleSheet(
            f"QFrame#CardAlt {{ background-color: {p.warning_bg}; border: 1px solid {p.warning}; border-radius: 10px; }}"
        )
        self._mtu_probe_lbl.setStyleSheet(f"color: {p.text_primary}; font-size: 13px; background: transparent;")
        if result.status == "too_high":
            msg = (
                f"Current MTU {cur} is too high (risk of fragmentation). Recommended: {rec} ({details})."
                if en
                else f"Текущее MTU {cur} слишком высокое (возможна фрагментация и зависания). Рекомендуется поставить {rec} ({details})."
            )
        else:
            msg = (
                f"Current MTU {cur} is lower than optimal. Recommended: {rec} ({details})."
                if en
                else f"Текущее MTU {cur} занижено. Рекомендуется поставить {rec} ({details})."
            )
        self._mtu_probe_lbl.setText(msg)
        self._mtu_use_rec_btn.setText(f"Set {rec}" if en else f"Поставить {rec}")
        self._mtu_use_rec_btn.setVisible(True)

    def _on_use_recommended_mtu_clicked(self) -> None:
        res = self._last_mtu_probe_result
        if res is None or res.recommended_mtu is None:
            return
        rec = res.recommended_mtu
        self._apply_mtu_value(rec)
        # Refresh inline verdict to reflect the newly applied optimal value
        res.current_mtu = rec
        res.status = "optimal"
        self._render_mtu_probe_result(res)

    def set_geodata_urls(self, geoip_url: str, geosite_url: str) -> None:
        self._geoip_url = geoip_url or DEFAULT_GEOIP_URL
        self._geosite_url = geosite_url or DEFAULT_GEOSITE_URL

    def set_geodata_status(self, text: str, busy: bool = False) -> None:
        self._geo_status_lbl.setText(text)
        self._geo_update_btn.setEnabled(not busy)
        self._geo_sources_btn.setEnabled(not busy)

    def set_core_info(self, version: str, binary_path: str) -> None:
        self._core_version = version or "—"
        self._core_path = binary_path or ""
        self._core_ver_lbl.setText(self._core_version)
        self._core_ver_lbl.setToolTip(f"Путь к ядру: {self._core_path or 'не найден'}")

    def set_core_status(self, message: str, busy: bool = False) -> None:
        self._core_status_lbl.setText(message)
        self._update_core_btn.setEnabled(not busy)

    def set_app_update_status(self, message: str, busy: bool = False) -> None:
        self._app_status_lbl.setText(message)
        self._update_app_btn.setEnabled(not busy)

    def _open_geo_sources_dialog(self) -> None:
        dlg = GeoSourcesDialog(self._geoip_url, self._geosite_url, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            u1, u2 = dlg.get_urls()
            self._geoip_url = u1
            self._geosite_url = u2
            self.geodata_urls_changed.emit(u1, u2)

    def _on_nic_changed(self, idx: int) -> None:
        if self._updating_combos or idx < 0:
            return
        data = self._nic_combo.itemData(idx)
        if data:
            self.interface_changed.emit(str(data))

    def _on_ext_changed(self, idx: int) -> None:
        if self._updating_combos or idx < 0:
            return
        data = self._ext_combo.itemData(idx)
        if data:
            self.external_vpn_changed.emit(str(data))

    def update_environment(
        self,
        env_info: dict[str, object],
        adapters: list[NetworkAdapterInfo],
        config: AppConfig,
    ) -> None:
        self._updating_combos = True
        self._current_mode = config.routing_mode
        self._hero.set_routing_mode(config.routing_mode)
        self._refresh_mode_buttons()

        en = get_language() == "en"
        self._nic_combo.clear()
        detected: Optional[NetworkAdapterInfo] = env_info.get("physical_adapter")  # type: ignore[assignment]
        if detected:
            auto_label = (
                f"Auto ({detected.name} • {detected.ipv4})"
                if en
                else f"Авто ({detected.name} • {detected.ipv4})"
            )
        else:
            auto_label = "Auto (not detected)" if en else "Авто (не обнаружен)"
        self._nic_combo.addItem(auto_label, "AUTO")
        selected_idx = 0
        for idx, adapter in enumerate(adapters, start=1):
            self._nic_combo.addItem(adapter.display_label, adapter.name)
            if config.selected_interface.lower() == adapter.name.lower():
                selected_idx = idx
        self._nic_combo.setCurrentIndex(selected_idx)

        ext_vpns: list[NetworkAdapterInfo] = env_info.get("external_vpns") or []  # type: ignore[assignment]
        active_ext: Optional[NetworkAdapterInfo] = env_info.get("active_external_vpn")  # type: ignore[assignment]

        self._ext_combo.clear()
        if active_ext:
            ext_auto_lbl = f"Auto ({active_ext.name})" if en else f"Авто ({active_ext.name})"
        else:
            ext_auto_lbl = "Auto (launch AmneziaVPN)" if en else "Авто (запустите AmneziaVPN)"
        self._ext_combo.addItem(ext_auto_lbl, "AUTO")
        ext_sel = 0
        for idx, vpn in enumerate(ext_vpns, start=1):
            self._ext_combo.addItem(vpn.display_label, vpn.name)
            if config.external_vpn_adapter.lower() == vpn.name.lower():
                ext_sel = idx
        self._ext_combo.setCurrentIndex(ext_sel)

        self.set_mtu_value(config.tun_mtu)
        self.set_geodata_urls(config.geoip_url, config.geosite_url)

        self._updating_combos = False

        self.update_external_vpn_badge(active_ext)

        warnings: list[str] = []
        is_admin = bool(env_info.get("is_admin", False))
        mihomo_path = env_info.get("mihomo_path")
        if not is_admin:
            warnings.append("Приложение запущено без прав Администратора — создание KotAWG невозможно.")
        if not mihomo_path:
            bin_hint = (
                "mihomo (macOS arm64)"
                if sys.platform == "darwin"
                else ("mihomo (Linux x64)" if sys.platform.startswith("linux") else "mihomo.exe")
            )
            warnings.append(f"Не найден бинарник {bin_hint} в папке assets/bin/.")

        if warnings:
            self._alert_label.setText("⚠  " + "  •  ".join(warnings))
            self._elevate_btn.setVisible(not is_admin)
            self._alert_banner.show()
        else:
            self._alert_banner.hide()

        self.refresh_stream_descriptions(
            config=config,
            physical_name=detected.name if detected else "Авто",
            external_vpn=active_ext,
        )

    def update_external_vpn_badge(self, external_vpn: Optional[NetworkAdapterInfo]) -> None:
        self._last_ext_vpn = external_vpn
        en = get_language() == "en"
        p = self._palette
        if external_vpn is not None:
            ip_s = f" ({external_vpn.ipv4})" if external_vpn.ipv4 else ""
            self._ext_vpn_badge.setText(
                f"● Found: {external_vpn.name}{ip_s}" if en else f"● Найден: {external_vpn.name}{ip_s}"
            )
            self._ext_vpn_badge.setStyleSheet(
                f"background-color: {p.direct_bg}; color: {p.direct_color}; "
                "padding: 5px 11px; border-radius: 8px; font-size: 13px; font-weight: 700;"
            )
        else:
            self._ext_vpn_badge.setText(
                "○ Launch AmneziaVPN" if en else "○ Запустите AmneziaVPN"
            )
            self._ext_vpn_badge.setStyleSheet(
                f"background-color: {p.warning_bg}; color: {p.warning}; "
                "padding: 5px 11px; border-radius: 8px; font-size: 13px; font-weight: 600;"
            )

    def refresh_stream_descriptions(
        self,
        config: AppConfig,
        physical_name: str,
        external_vpn: Optional[NetworkAdapterInfo] = None,
    ) -> None:
        self._last_config = config
        self._last_physical_name = physical_name
        self._last_ext_vpn = external_vpn
        en = get_language() == "en"
        if config.routing_mode == RoutingMode.ALL_DIRECT:
            direct_role = "All traffic (Mode 3)" if en else "Весь трафик (Режим 3)"
            vpn_role = "Paused (Mode 3)" if en else "Приостановлен (Режим 3)"
        elif config.routing_mode == RoutingMode.ALL_VPN:
            direct_role = "LAN & Anti-Loop only" if en else "Только LAN и Anti-Loop"
            vpn_role = "All traffic (Mode 2)" if en else "Весь трафик (Режим 2)"
        else:
            direct_role = "RU"
            vpn_role = "Foreign traffic (Mode 1)" if en else "Зарубежный трафик (Режим 1)"

        self._cards[StreamType.DIRECT].set_node_info(
            f"Physical adapter: {physical_name} (direct, bypassing VPN)"
            if en else
            f"Физический адаптер: {physical_name} (напрямую, мимо VPN)",
            role_hint=direct_role,
        )

        if external_vpn is not None:
            ip_s = f" • {external_vpn.ipv4}" if external_vpn.ipv4 else ""
            self._cards[StreamType.TUNNEL_1].set_node_info(
                f"Intercepted VPN: {external_vpn.name}{ip_s}"
                if en else
                f"Перехваченный VPN: {external_vpn.name}{ip_s}",
                role_hint=vpn_role,
            )
        else:
            self._cards[StreamType.TUNNEL_1].set_node_info(
                "Launch AmneziaVPN — KotAWG will detect it automatically"
                if en else
                "Запустите клиент AmneziaVPN — KotAWG подхватит его автоматически",
                role_hint="Waiting for VPN" if en else "Ожидание VPN",
            )

    def set_gateway_state(self, state: GatewayState, detail: str = "") -> None:
        self._hero.set_state(state, detail)
        if state in (GatewayState.STOPPED, GatewayState.ERROR):
            for card in self._cards.values():
                card.reset_live_metrics()
            self._last_dl_bytes = 0
            self._last_ul_bytes = 0
            prefix = "Session:" if get_language() == "en" else "Сессия:"
            self._session_totals.setText(f"{prefix} ↓ 0 B  ↑ 0 B")
            self._killswitch_banner.hide()

    def set_killswitch_warning(self, visible: bool) -> None:
        self._killswitch_banner.setVisible(visible)

    def update_telemetry(self, snapshot: StreamTrafficSnapshot) -> None:
        for stream, card in self._cards.items():
            card.set_traffic(
                rx_bps=snapshot.rx_bps.get(stream, 0.0),
                tx_bps=snapshot.tx_bps.get(stream, 0.0),
                connections=snapshot.connections.get(stream, 0),
            )
        self._last_dl_bytes = snapshot.total_download_bytes
        self._last_ul_bytes = snapshot.total_upload_bytes
        if self._session_totals.isVisible():
            prefix = "Session:" if get_language() == "en" else "Сессия:"
            self._session_totals.setText(
                f"{prefix} ↓ {format_bytes(snapshot.total_download_bytes)}  "
                f"↑ {format_bytes(snapshot.total_upload_bytes)}"
            )

    def set_stream_probing(self, stream: StreamType) -> None:
        if stream in self._cards:
            self._cards[stream].set_latency_probing()

    def update_latencies(self, latencies: dict[StreamType, Optional[int]]) -> None:
        for stream, ms in latencies.items():
            if stream in self._cards:
                self._cards[stream].set_latency(ms)

    def get_selected_stats_period(self) -> str:
        return self._stats_period

    def _on_stats_period_clicked(self, period: str) -> None:
        if period == self._stats_period:
            return
        self._stats_period = period
        self._refresh_stats_theme()
        self.stats_period_changed.emit(period)

    def _refresh_stats_theme(self) -> None:
        p = self._palette
        for pkey, btn in self._stats_period_btns.items():
            if pkey == self._stats_period:
                btn.setStyleSheet(
                    f"background-color: {p.tunnel1_bg}; color: {p.tunnel1_color}; "
                    f"border: 1.5px solid {p.tunnel1_color}; border-radius: 7px; padding: 0 10px; font-size: 12px; font-weight: 700;"
                )
            else:
                btn.setStyleSheet(
                    f"background-color: transparent; color: {p.text_secondary}; "
                    f"border: 1px solid {p.border}; border-radius: 7px; padding: 0 10px; font-size: 12px; font-weight: 600;"
                )
        self._stats_reset_all_btn.setIcon(_make_reset_icon(p.text_primary))
        self._stats_reset_all_btn.setStyleSheet(
            f"QPushButton {{ background-color: {p.bg_card_alt}; color: {p.text_primary}; "
            f"border: 1px solid {p.border_strong}; border-radius: 7px; padding: 0px; }}"
            f"QPushButton:hover {{ color: {p.accent}; border-color: {p.accent}; background-color: {p.tunnel1_bg}; }}"
        )
        self._ru_stat_name.setStyleSheet(f"font-weight: 700; font-size: 13px; color: {p.direct_color}; background: transparent;")
        self._vpn_stat_name.setStyleSheet(f"font-weight: 700; font-size: 13px; color: {p.tunnel1_color}; background: transparent;")
        self._ru_stat_total.setStyleSheet(
            f"background-color: {p.direct_bg}; color: {p.direct_color}; "
            f"border: 1px solid {p.direct_color}; border-radius: 6px; padding: 1px 7px; font-size: 11px; font-weight: 700;"
        )
        self._vpn_stat_total.setStyleSheet(
            f"background-color: {p.tunnel1_bg}; color: {p.tunnel1_color}; "
            f"border: 1px solid {p.tunnel1_color}; border-radius: 6px; padding: 1px 7px; font-size: 11px; font-weight: 700;"
        )
        self._ru_stat_bar.setStyleSheet(
            f"QProgressBar {{ background-color: {p.border}; border: none; border-radius: 3px; }}"
            f"QProgressBar::chunk {{ background-color: {p.direct_color}; border-radius: 3px; }}"
        )
        self._vpn_stat_bar.setStyleSheet(
            f"QProgressBar {{ background-color: {p.border}; border: none; border-radius: 3px; }}"
            f"QProgressBar::chunk {{ background-color: {p.tunnel1_color}; border-radius: 3px; }}"
        )

    def update_traffic_stats(self, ru_rx: int, ru_tx: int, vpn_rx: int, vpn_tx: int) -> None:
        en = get_language() == "en"
        prefix = "Total:" if en else "Всего:"
        ru_tot = max(0, int(ru_rx) + int(ru_tx))
        vpn_tot = max(0, int(vpn_rx) + int(vpn_tx))
        total_sum = ru_tot + vpn_tot
        ru_pct = int(round((ru_tot / total_sum) * 100)) if total_sum > 0 else 0
        vpn_pct = int(round((vpn_tot / total_sum) * 100)) if total_sum > 0 else 0

        ru_tot_txt = f"{prefix} {format_traffic_mb_gb_tb(ru_tot)} • {ru_pct}%"
        ru_dlul_txt = f"↓ {format_traffic_mb_gb_tb(ru_rx)}  •  ↑ {format_traffic_mb_gb_tb(ru_tx)}"
        vpn_tot_txt = f"{prefix} {format_traffic_mb_gb_tb(vpn_tot)} • {vpn_pct}%"
        vpn_dlul_txt = f"↓ {format_traffic_mb_gb_tb(vpn_rx)}  •  ↑ {format_traffic_mb_gb_tb(vpn_tx)}"

        sig = (ru_tot_txt, ru_pct, ru_dlul_txt, vpn_tot_txt, vpn_pct, vpn_dlul_txt)
        if sig == self._last_stats_sig:
            return
        self._last_stats_sig = sig

        self._ru_stat_total.setText(ru_tot_txt)
        self._ru_stat_bar.setValue(ru_pct)
        self._ru_stat_dlul.setText(ru_dlul_txt)

        self._vpn_stat_total.setText(vpn_tot_txt)
        self._vpn_stat_bar.setValue(vpn_pct)
        self._vpn_stat_dlul.setText(vpn_dlul_txt)
