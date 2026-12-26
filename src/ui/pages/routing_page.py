"""Routing Mode page: 3-mode selector + read-only YAML viewer tab."""

from __future__ import annotations

import sys
from typing import Optional

from PySide6.QtCore import QPointF, Qt, QThread, QTimer, Signal
from network.route_tester import RouteTestResult, test_route
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from config_builder.models import (
    MAX_LIST_ENTRIES,
    MAX_ROUTING_LISTS,
    AppConfig,
    RoutingList,
    RoutingMode,
    RoutingRule,
    RuleType,
    StreamType,
    parse_routing_list_entries,
)
from ui.theme import ThemePalette
from ui.widgets.flow_layout import FlowLayout
from utils.formatting import normalize_cidr, normalize_process_name, sanitize_domain


class _AngryCatWidget(QWidget):
    """Draws an angry cartoon cat when the user exceeds 100 entries in one list."""

    def __init__(self, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self._palette = palette
        self.setFixedSize(96, 96)

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        cx, cy = 48.0, 52.0

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(239, 68, 68, 36))
        p.drawEllipse(QPointF(cx, cy), 42, 42)

        fur = QColor("#252A36") if self._palette.name == "dark" else QColor("#374151")
        inner_ear = QColor("#EF4444")
        p.setPen(QPen(QColor("#EF4444"), 2.2))
        p.setBrush(fur)
        p.drawPolygon(QPolygonF([QPointF(cx - 26, cy - 10), QPointF(cx - 36, cy - 34), QPointF(cx - 8, cy - 24)]))
        p.drawPolygon(QPolygonF([QPointF(cx + 26, cy - 10), QPointF(cx + 36, cy - 34), QPointF(cx + 8, cy - 24)]))

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(inner_ear)
        p.drawPolygon(QPolygonF([QPointF(cx - 24, cy - 13), QPointF(cx - 31, cy - 28), QPointF(cx - 12, cy - 22)]))
        p.drawPolygon(QPolygonF([QPointF(cx + 24, cy - 13), QPointF(cx + 31, cy - 28), QPointF(cx + 12, cy - 22)]))

        p.setPen(QPen(QColor("#EF4444"), 2.4))
        p.setBrush(fur)
        p.drawEllipse(QPointF(cx, cy), 28, 25)

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#F97316"))
        p.drawEllipse(QPointF(cx - 10, cy - 3), 5.2, 4.4)
        p.drawEllipse(QPointF(cx + 10, cy - 3), 5.2, 4.4)
        p.setBrush(QColor("#111318"))
        p.drawEllipse(QPointF(cx - 10, cy - 3), 1.8, 3.6)
        p.drawEllipse(QPointF(cx + 10, cy - 3), 1.8, 3.6)

        p.setPen(QPen(QColor("#EF4444"), 3.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(cx - 17, cy - 11), QPointF(cx - 5, cy - 6))
        p.drawLine(QPointF(cx + 17, cy - 11), QPointF(cx + 5, cy - 6))

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#FB7185"))
        p.drawPolygon(QPolygonF([QPointF(cx - 3.5, cy + 4), QPointF(cx + 3.5, cy + 4), QPointF(cx, cy + 8)]))

        p.setPen(QPen(QColor("#F3F4F6"), 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        path = QPainterPath()
        path.moveTo(cx - 8, cy + 14)
        path.quadTo(cx, cy + 8, cx + 8, cy + 14)
        p.drawPath(path)

        p.setPen(QPen(QColor(243, 244, 246, 150), 1.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawLine(QPointF(cx - 16, cy + 6), QPointF(cx - 33, cy + 3))
        p.drawLine(QPointF(cx - 16, cy + 10), QPointF(cx - 33, cy + 12))
        p.drawLine(QPointF(cx + 16, cy + 6), QPointF(cx + 33, cy + 3))
        p.drawLine(QPointF(cx + 16, cy + 10), QPointF(cx + 33, cy + 12))


class ModeOptionCard(QFrame):
    """Clickable Windows 11 card representing one of the 3 routing modes."""

    clicked = Signal(object)  # RoutingMode

    def __init__(
        self,
        mode: RoutingMode,
        number_badge: str,
        title: str,
        description: str,
        palette: ThemePalette,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.mode = mode
        self._palette = palette
        self._selected = False
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        row = QHBoxLayout(self)
        row.setContentsMargins(18, 16, 18, 16)
        row.setSpacing(14)

        self._radio = QLabel("○")
        self._radio.setFixedWidth(24)
        self._radio.setAlignment(Qt.AlignmentFlag.AlignCenter)
        row.addWidget(self._radio)

        text_col = QVBoxLayout()
        text_col.setSpacing(4)

        top_row = QHBoxLayout()
        top_row.setSpacing(8)
        self._badge = QLabel(number_badge)
        top_row.addWidget(self._badge)

        self._title = QLabel(title)
        self._title.setStyleSheet("font-size: 16px; font-weight: 700;")
        self._title.setWordWrap(True)
        self._title.setMinimumWidth(0)
        top_row.addWidget(self._title, 1)

        self._desc = QLabel(description)
        self._desc.setObjectName("MutedLabel")
        self._desc.setWordWrap(True)
        self._desc.setMinimumWidth(0)

        text_col.addLayout(top_row)
        text_col.addWidget(self._desc)
        row.addLayout(text_col, 1)

        self.apply_theme(palette)

    def mousePressEvent(self, event) -> None:
        self.clicked.emit(self.mode)
        super().mousePressEvent(event)

    def set_selected(self, selected: bool) -> None:
        self._selected = selected
        self._refresh_style()

    def set_texts(self, badge: str, title: str, description: str) -> None:
        self._badge.setText(badge)
        self._title.setText(title)
        self._desc.setText(description)

    def apply_theme(self, palette: ThemePalette) -> None:
        self._palette = palette
        self._refresh_style()

    def _refresh_style(self) -> None:
        p = self._palette
        accent_map = {
            RoutingMode.SPLIT_RU_VPN: (p.accent, p.tunnel1_bg),
            RoutingMode.ALL_VPN: (p.tunnel2_color, p.tunnel2_bg),
            RoutingMode.ALL_DIRECT: (p.direct_color, p.direct_bg),
        }
        fg, bg = accent_map[self.mode]

        if self._selected:
            self.setStyleSheet(
                f"ModeOptionCard {{ background-color: {bg}; border: 2px solid {fg}; border-radius: 12px; }}"
            )
            self._radio.setText("●")
            self._radio.setStyleSheet(f"font-size: 18px; color: {fg}; background: transparent; border: none;")
            self._badge.setStyleSheet(
                f"background-color: {fg}; color: {p.accent_text}; padding: 2px 8px; "
                "border-radius: 6px; font-size: 11px; font-weight: 800; border: none;"
            )
        else:
            self.setStyleSheet(
                f"ModeOptionCard {{ background-color: {p.bg_card}; border: 1px solid {p.border}; border-radius: 12px; }}"
                f"ModeOptionCard:hover {{ border-color: {p.border_strong}; }}"
            )
            self._radio.setText("○")
            self._radio.setStyleSheet(f"font-size: 18px; color: {p.text_muted}; background: transparent; border: none;")
            self._badge.setStyleSheet(
                f"background-color: {p.bg_card_alt}; color: {p.text_secondary}; padding: 2px 8px; "
                "border-radius: 6px; font-size: 11px; font-weight: 700; border: none;"
            )


class _RouteTestWorker(QThread):
    """Runs test_route (including optional DNS resolution) off the GUI thread."""

    result_ready = Signal(object)  # RouteTestResult
    error_occurred = Signal(str)

    def __init__(self, kwargs: dict[str, object], parent=None) -> None:
        super().__init__(parent)
        self._kwargs = kwargs

    def run(self) -> None:
        try:
            res = test_route(**self._kwargs)  # type: ignore[arg-type]
            self.result_ready.emit(res)
        except Exception as exc:
            self.error_occurred.emit(str(exc))


class RoutingPage(QWidget):
    """3-mode routing selector with a dedicated read-only YAML settings tab."""

    mode_changed = Signal(object)  # RoutingMode
    config_changed = Signal()
    yaml_tab_opened = Signal()
    reset_routes_requested = Signal()

    def __init__(self, config: AppConfig, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("PageCanvas")
        self.setMinimumWidth(0)
        self._config = config
        self._palette = palette
        self._mode_cards: dict[RoutingMode, ModeOptionCard] = {}
        self._active_tab = 0

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 22, 28, 22)
        root.setSpacing(14)

        # Header with inline tab switcher: [ Режимы и правила | YAML-настройки ]
        header_row = QHBoxLayout()
        header_col = QVBoxLayout()
        header_col.setSpacing(2)
        self._title_lbl = QLabel("Маршрутизация трафика")
        self._title_lbl.setObjectName("PageTitle")
        self._title_lbl.setWordWrap(True)
        self._subtitle_lbl = QLabel("Выберите один из трёх режимов — переключение применяется мгновенно без разрыва соединения.")
        self._subtitle_lbl.setObjectName("MutedLabel")
        self._subtitle_lbl.setWordWrap(True)
        self._subtitle_lbl.setMinimumWidth(0)
        header_col.addWidget(self._title_lbl)
        header_col.addWidget(self._subtitle_lbl)
        header_row.addLayout(header_col, 1)

        tab_box = QFrame()
        tab_box.setObjectName("CardAlt")
        tab_layout = QHBoxLayout(tab_box)
        tab_layout.setContentsMargins(4, 4, 4, 4)
        tab_layout.setSpacing(4)

        self._tab_modes_btn = QPushButton("Режимы")
        self._tab_modes_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._tab_modes_btn.setFixedHeight(32)
        self._tab_modes_btn.clicked.connect(lambda: self._switch_subtab(0))

        self._tab_yaml_btn = QPushButton("📄 YAML-настройки")
        self._tab_yaml_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._tab_yaml_btn.setFixedHeight(32)
        self._tab_yaml_btn.clicked.connect(lambda: self._switch_subtab(1))

        tab_layout.addWidget(self._tab_modes_btn)
        tab_layout.addWidget(self._tab_yaml_btn)
        tab_box.hide()
        header_row.addWidget(tab_box)

        root.addLayout(header_row)

        # Route Tester Card
        self._route_worker: Optional[_RouteTestWorker] = None
        self._physical_interface = ""
        self._external_vpn_interface = ""
        self._external_vpn_dns: list[str] = []
        self._external_vpn_host_cidrs: list[str] = []
        self._gateway_running = False
        self._has_geodata = False

        tester_card = QFrame()
        tester_card.setObjectName("Card")
        t_layout = QVBoxLayout(tester_card)
        t_layout.setContentsMargins(18, 16, 18, 16)
        t_layout.setSpacing(12)

        self._t_title = QLabel("Проверка маршрута (куда пойдёт трафик)")
        self._t_title.setObjectName("SectionTitle")
        t_layout.addWidget(self._t_title)

        query_row = QHBoxLayout()
        query_row.setSpacing(10)
        self._query_input = QLineEdit()
        app_ex = (
            "Discord.app"
            if sys.platform == "darwin"
            else ("discord" if sys.platform.startswith("linux") else "discord.exe")
        )
        self._query_input.setPlaceholderText(
            f"Введите домен, IP или программу (напр. sberbank.ru, chatgpt.com, youtube.com, {app_ex})"
        )
        self._query_input.returnPressed.connect(self._run_route_test)
        query_row.addWidget(self._query_input, 1)

        self._test_btn = QPushButton("🔎 Проверить маршрут")
        self._test_btn.setObjectName("PrimaryButton")
        self._test_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._test_btn.clicked.connect(self._run_route_test)
        query_row.addWidget(self._test_btn)
        t_layout.addLayout(query_row)

        self._result_frame = QFrame()
        self._result_frame.setObjectName("CardAlt")
        res_layout = QVBoxLayout(self._result_frame)
        res_layout.setContentsMargins(14, 12, 14, 12)
        res_layout.setSpacing(6)

        top_verdict = QHBoxLayout()
        self._verdict_badge = QLabel("")
        top_verdict.addWidget(self._verdict_badge)
        self._verdict_node = QLabel("")
        self._verdict_node.setStyleSheet("font-weight: 700; font-size: 14px;")
        top_verdict.addWidget(self._verdict_node, 1)
        res_layout.addLayout(top_verdict)

        self._verdict_details = QLabel("")
        self._verdict_details.setWordWrap(True)
        self._verdict_details.setStyleSheet("font-size: 12px;")
        res_layout.addWidget(self._verdict_details)

        self._result_frame.hide()
        t_layout.addWidget(self._result_frame)
        root.addWidget(tester_card)

        # Sub-pages stack
        self._sub_stack = QStackedWidget()
        root.addWidget(self._sub_stack, 1)

        # ---- Tab 0: 3 Modes + routing lists (scrollable so up to 10 lists grow downward cleanly) ----
        modes_scroll = QScrollArea()
        modes_scroll.setWidgetResizable(True)
        modes_scroll.setFrameShape(QFrame.Shape.NoFrame)
        modes_scroll.viewport().setAutoFillBackground(False)
        modes_scroll.viewport().setStyleSheet("background: transparent;")

        modes_page = QWidget()
        modes_page.setObjectName("PageCanvas")
        m_layout = QVBoxLayout(modes_page)
        m_layout.setContentsMargins(0, 0, 6, 8)
        m_layout.setSpacing(14)

        modes_spec = [
            (
                RoutingMode.SPLIT_RU_VPN,
                "РЕЖИМ 1",
                "AmneziaVPN + RU",
                "100% DNS-запросов, весь Google (вкл. Gemini, YouTube, google.ru) и все ИИ (ChatGPT, Claude, Cursor) "
                "идут строго через AmneziaVPN. Российские сайты, банки и Госуслуги — напрямую через ваш адаптер.",
            ),
            (
                RoutingMode.ALL_VPN,
                "РЕЖИМ 2",
                "AmneziaVPN + маршруты",
                "Весь интернет-трафик целиком направляется через туннель AmneziaVPN "
                "(локальная сеть LAN и сам клиент Amnezia защищены от петли).",
            ),
            (
                RoutingMode.ALL_DIRECT,
                "РЕЖИМ 3",
                "RU + маршруты",
                "Весь трафик идёт напрямую через ваш физический сетевой адаптер в обход AmneziaVPN, "
                "даже если клиент AmneziaVPN остаётся запущенным.",
            ),
        ]

        for mode, badge, m_title, m_desc in modes_spec:
            card = ModeOptionCard(mode, badge, m_title, m_desc, palette)
            card.clicked.connect(self._on_mode_card_clicked)
            self._mode_cards[mode] = card
            m_layout.addWidget(card)

        dns_card = QFrame()
        dns_card.setObjectName("Card")
        dns_row = FlowLayout(dns_card, margin=12, h_spacing=12, v_spacing=8)

        self._dns_lbl = QLabel("DNS для прямого (RU) трафика (Режим 3):")
        self._dns_lbl.setStyleSheet("font-weight: 600;")
        dns_row.addWidget(self._dns_lbl)

        self._dns_combo = QComboBox()
        self._dns_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self._dns_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._dns_combo.addItem("Яндекс DNS (77.88.8.8 / 77.88.8.1 — быстрый для RU)", "yandex_dns")
        self._dns_combo.addItem("DoH Cloudflare & Google (1.1.1.1 / 8.8.8.8 — защита от подмены)", "google_cloudflare")
        matched_dns = False
        for i in range(self._dns_combo.count()):
            if self._dns_combo.itemData(i) == config.direct_dns_mode:
                self._dns_combo.setCurrentIndex(i)
                matched_dns = True
                break
        if not matched_dns:
            self._dns_combo.setCurrentIndex(1)
        self._dns_combo.currentIndexChanged.connect(self._on_dns_changed)
        dns_row.addWidget(self._dns_combo)
        m_layout.addWidget(dns_card)

        exc_header = QHBoxLayout()
        exc_header.setSpacing(10)
        self._exc_title = QLabel("Список")
        self._exc_title.setObjectName("SectionTitle")
        self._exc_title.setWordWrap(True)
        exc_header.addWidget(self._exc_title)

        self._lists_count_lbl = QLabel(f"0 / {MAX_ROUTING_LISTS}")
        self._lists_count_lbl.setObjectName("MutedLabel")
        exc_header.addWidget(self._lists_count_lbl)
        exc_header.addStretch(1)

        self._add_app_btn = QPushButton("＋ Добавить приложение")
        self._add_app_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._add_app_btn.clicked.connect(lambda: self._open_app_dialog(None))
        exc_header.addWidget(self._add_app_btn)

        self._create_list_btn = QPushButton("＋ Создать список")
        self._create_list_btn.setObjectName("PrimaryButton")
        self._create_list_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._create_list_btn.clicked.connect(lambda: self._open_list_dialog(None))
        exc_header.addWidget(self._create_list_btn)
        m_layout.addLayout(exc_header)

        self._list_container = QWidget()
        self._list_container.setObjectName("PageCanvas")
        self._list_layout = QVBoxLayout(self._list_container)
        self._list_layout.setContentsMargins(0, 0, 0, 0)
        self._list_layout.setSpacing(8)
        m_layout.addWidget(self._list_container)
        m_layout.addStretch(1)

        modes_scroll.setWidget(modes_page)
        self._sub_stack.addWidget(modes_scroll)

        # ---- Tab 1: Read-Only YAML Viewer ----
        yaml_page = QFrame()
        yaml_page.setObjectName("Card")
        y_layout = QVBoxLayout(yaml_page)
        y_layout.setContentsMargins(18, 16, 18, 16)
        y_layout.setSpacing(10)

        y_bar = FlowLayout(margin=0, h_spacing=8, v_spacing=8)
        y_info = QLabel("Текущая конфигурация Mihomo (только просмотр — редактирование отключено)")
        y_info.setObjectName("MutedLabel")
        y_info.setWordWrap(True)
        y_info.setMinimumWidth(0)
        y_bar.addWidget(y_info)

        refresh_yaml_btn = QPushButton("↻ Обновить")
        refresh_yaml_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh_yaml_btn.clicked.connect(self.yaml_tab_opened.emit)
        y_bar.addWidget(refresh_yaml_btn)

        copy_yaml_btn = QPushButton("Копировать YAML")
        copy_yaml_btn.setObjectName("PrimaryButton")
        copy_yaml_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        copy_yaml_btn.clicked.connect(self._copy_yaml)
        y_bar.addWidget(copy_yaml_btn)
        y_layout.addLayout(y_bar)

        self._yaml_viewer = QPlainTextEdit()
        self._yaml_viewer.setReadOnly(True)
        self._yaml_viewer.setUndoRedoEnabled(False)
        self._yaml_viewer.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        mono = QFont("Cascadia Mono", 10)
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self._yaml_viewer.setFont(mono)
        y_layout.addWidget(self._yaml_viewer, 1)

        self._sub_stack.addWidget(yaml_page)

        self.set_routing_mode(config.routing_mode)
        self.refresh_exceptions()
        self._switch_subtab(0)
        self.retranslate_ui()

    def _switch_subtab(self, index: int) -> None:
        self._active_tab = index
        self._sub_stack.setCurrentIndex(index)
        self._refresh_tab_buttons()
        if index == 1:
            self.yaml_tab_opened.emit()

    def _refresh_tab_buttons(self) -> None:
        p = self._palette
        for idx, btn in ((0, self._tab_modes_btn), (1, self._tab_yaml_btn)):
            if idx == self._active_tab:
                btn.setStyleSheet(
                    f"QPushButton {{ background-color: {p.bg_card}; color: {p.accent}; "
                    f"border: 1.5px solid {p.accent}; border-radius: 7px; padding: 0 14px; font-weight: 700; }}"
                )
            else:
                btn.setStyleSheet(
                    f"QPushButton {{ background-color: transparent; color: {p.text_secondary}; "
                    "border: 1px solid transparent; border-radius: 7px; padding: 0 14px; font-weight: 500; }}"
                    f"QPushButton:hover {{ color: {p.text_primary}; }}"
                )

    def set_yaml_content(self, yaml_text: str) -> None:
        self._yaml_viewer.setPlainText(yaml_text)

    def _copy_yaml(self) -> None:
        QApplication.clipboard().setText(self._yaml_viewer.toPlainText())

    def apply_theme(self, palette: ThemePalette) -> None:
        self._palette = palette
        for card in self._mode_cards.values():
            card.apply_theme(palette)
        self._refresh_tab_buttons()
        p = self._palette
        btn_bg = "#D97706" if p.name == "dark" else "#EA580C"
        btn_hover = "#EA580C" if p.name == "dark" else "#C2410C"
        self._create_list_btn.setStyleSheet(
            f"QPushButton {{ background-color: {btn_bg}; color: #FFFFFF; "
            f"border: 1px solid {p.accent}; border-radius: 9px; padding: 7px 14px; font-size: 14px; font-weight: 700; }}"
            f"QPushButton:hover {{ background-color: {btn_hover}; border-color: {p.accent_hover}; }}"
            f"QPushButton:disabled {{ background-color: {p.bg_card_alt}; color: {p.text_muted}; border-color: {p.border}; }}"
        )
        self.refresh_exceptions()

    def set_routing_mode(self, mode: RoutingMode) -> None:
        for m, card in self._mode_cards.items():
            card.set_selected(m == mode)

    def _on_mode_card_clicked(self, mode: RoutingMode) -> None:
        if self._config.routing_mode == mode:
            return
        self._config.routing_mode = mode
        self.set_routing_mode(mode)
        self.mode_changed.emit(mode)

    def _on_dns_changed(self) -> None:
        val = self._dns_combo.currentData()
        if val:
            self._config.direct_dns_mode = str(val)
            self.config_changed.emit()

    @staticmethod
    def _validate_rule_value(rt: RuleType, raw: str) -> str:
        if rt in (RuleType.DOMAIN_SUFFIX, RuleType.DOMAIN):
            return sanitize_domain(raw)
        if rt == RuleType.IP_CIDR:
            return normalize_cidr(raw)
        return normalize_process_name(raw)

    @staticmethod
    def _format_list_counts(
        domains: int,
        ips: int,
        invalid: int = 0,
        en: bool = False,
        apps: int = 0,
    ) -> str:
        parts: list[str] = []
        if domains:
            parts.append(f"{domains} domains" if en else f"{domains} домен.")
        if ips:
            parts.append(f"{ips} IP/CIDR" if en else f"{ips} IP/подсетей")
        if apps:
            parts.append(f"{apps} apps" if en else f"{apps} прогр.")
        if not parts:
            parts.append("0 entries" if en else "0 записей")
        if invalid:
            parts.append(f"{invalid} invalid" if en else f"{invalid} с ошибкой")
        return " • ".join(parts)

    def _open_list_dialog(self, list_id: Optional[str] = None) -> None:
        from utils.i18n import get_language
        en = get_language() == "en"
        p = self._palette

        editing: Optional[RoutingList] = None
        if list_id is not None:
            editing = next((rl for rl in self._config.routing_lists if rl.id == list_id), None)
            if editing is None:
                return
        elif len(self._config.routing_lists) >= MAX_ROUTING_LISTS:
            QMessageBox.information(
                self,
                "List limit" if en else "Ограничение списков",
                f"Maximum {MAX_ROUTING_LISTS} routing lists." if en else f"Можно создать не более {MAX_ROUTING_LISTS} списков.",
            )
            return

        dlg = QDialog(self)
        dlg.setModal(True)
        dlg.setWindowTitle(
            ("Edit List" if editing else "New List")
            if en else
            ("Редактировать список" if editing else "Новый список")
        )
        dlg.setMinimumWidth(500)
        layout = QVBoxLayout(dlg)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        top_row = QHBoxLayout()
        hdr_lbl = QLabel(dlg.windowTitle())
        hdr_lbl.setStyleSheet("font-size: 16px; font-weight: 700;")
        top_row.addWidget(hdr_lbl, 1)

        stats_lbl = QLabel("0 entries" if en else "0 записей")
        stats_lbl.setStyleSheet(
            f"color: {p.accent}; background-color: {p.bg_card_alt}; "
            f"border: 1px solid {p.border}; border-radius: 6px; padding: 3px 9px; font-size: 12px; font-weight: 700;"
        )
        top_row.addWidget(stats_lbl)
        layout.addLayout(top_row)

        name_lbl = QLabel("List name" if en else "Название списка")
        name_lbl.setObjectName("MutedLabel")
        layout.addWidget(name_lbl)

        name_edit = QLineEdit(editing.name if editing else "")
        name_edit.setPlaceholderText("e.g.: YouTube & Streaming" if en else "Например: YouTube и стриминг")
        layout.addWidget(name_edit)

        entries_lbl = QLabel(
            f"Domains and IP/CIDR (one per line, max {MAX_LIST_ENTRIES})"
            if en else
            f"Домены и IP/подсети (по одному в строке, максимум {MAX_LIST_ENTRIES} записей)"
        )
        entries_lbl.setObjectName("MutedLabel")
        layout.addWidget(entries_lbl)

        entries_edit = QPlainTextEdit("\n".join(editing.entries) if editing else "")
        entries_edit.setPlaceholderText("youtube.com\ngooglevideo.com\n142.250.0.0/15")
        entries_edit.setMinimumHeight(190)
        layout.addWidget(entries_edit)

        def _recount() -> None:
            normalized, d_cnt, ip_cnt, inv = parse_routing_list_entries(entries_edit.toPlainText().splitlines())
            app_cnt = max(0, len(normalized) - d_cnt - ip_cnt)
            over_limit = len(normalized) > MAX_LIST_ENTRIES
            base_cnt = self._format_list_counts(d_cnt, ip_cnt, len(inv), en=en, apps=app_cnt)
            stats_lbl.setText(f"{base_cnt} • {len(normalized)} / {MAX_LIST_ENTRIES}")
            if inv or over_limit:
                stats_lbl.setStyleSheet(
                    f"color: {p.danger}; background-color: {p.danger_bg}; "
                    f"border: 1px solid {p.danger}; border-radius: 6px; padding: 3px 9px; font-size: 12px; font-weight: 700;"
                )
            else:
                stats_lbl.setStyleSheet(
                    f"color: {p.accent}; background-color: {p.bg_card_alt}; "
                    f"border: 1px solid {p.border}; border-radius: 6px; padding: 3px 9px; font-size: 12px; font-weight: 700;"
                )

        recount_timer = QTimer(dlg)
        recount_timer.setSingleShot(True)
        recount_timer.setInterval(150)
        recount_timer.timeout.connect(_recount)
        entries_edit.textChanged.connect(recount_timer.start)
        _recount()

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        save_btn = buttons.button(QDialogButtonBox.StandardButton.Save)
        if save_btn:
            save_btn.setText("Save" if en else "Сохранить")
            save_btn.setObjectName("PrimaryButton")
        cancel_btn = buttons.button(QDialogButtonBox.StandardButton.Cancel)
        if cancel_btn:
            cancel_btn.setText("Cancel" if en else "Отмена")
        buttons.rejected.connect(dlg.reject)

        def _on_save() -> None:
            normalized, _, _, invalid = parse_routing_list_entries(entries_edit.toPlainText().splitlines())
            if invalid:
                preview = ", ".join(invalid[:4]) + ("..." if len(invalid) > 4 else "")
                QMessageBox.warning(
                    dlg,
                    "Invalid entries" if en else "Некорректные строки",
                    (f"Check these entries: {preview}" if en else f"Проверьте эти строки: {preview}"),
                )
                return
            if len(normalized) > MAX_LIST_ENTRIES:
                self._show_angry_cat_limit_dialog(dlg, len(normalized), en)
                return
            default_name = f"List {len(self._config.routing_lists) + 1}" if en else f"Список {len(self._config.routing_lists) + 1}"
            clean_name = name_edit.text().strip() or default_name
            if editing is not None:
                editing.name = clean_name
                editing.entries = normalized
            else:
                self._config.routing_lists.append(RoutingList(name=clean_name, entries=normalized, target=StreamType.TUNNEL_1))
            dlg.accept()

        buttons.accepted.connect(_on_save)
        layout.addWidget(buttons)
        dlg.setStyleSheet(f"QDialog {{ background-color: {p.bg_window}; color: {p.text_primary}; }}")

        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.refresh_exceptions()
            self.config_changed.emit()

    def _show_angry_cat_limit_dialog(self, parent_widget: QWidget, current_count: int, en: bool) -> None:
        p = self._palette
        warn_dlg = QDialog(parent_widget)
        warn_dlg.setModal(True)
        warn_dlg.setWindowTitle("Meow! Limit Reached" if en else "Мяу! Превышен лимит")
        warn_dlg.setFixedWidth(400)
        v = QVBoxLayout(warn_dlg)
        v.setContentsMargins(22, 18, 22, 18)
        v.setSpacing(12)

        cat = _AngryCatWidget(p, warn_dlg)
        v.addWidget(cat, 0, Qt.AlignmentFlag.AlignCenter)

        title = QLabel(
            f"Too many entries: {current_count} / {MAX_LIST_ENTRIES}"
            if en else
            f"Слишком много записей: {current_count} / {MAX_LIST_ENTRIES}"
        )
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet(f"font-size: 16px; font-weight: 700; color: {p.danger};")
        v.addWidget(title)

        body = QLabel(
            f"One list can hold at most {MAX_LIST_ENTRIES} domains or IPs.\n"
            "Remove extra lines or split them into another list."
            if en else
            f"В одном списке можно указать максимум {MAX_LIST_ENTRIES} доменов или IP.\n"
            "Удалите лишние строки или разбейте их на несколько списков."
        )
        body.setWordWrap(True)
        body.setAlignment(Qt.AlignmentFlag.AlignCenter)
        body.setStyleSheet(f"font-size: 13px; color: {p.text_primary};")
        v.addWidget(body)

        ok_btn = QPushButton("Got it" if en else "Понятно")
        ok_btn.setObjectName("PrimaryButton")
        ok_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        ok_btn.clicked.connect(warn_dlg.accept)
        v.addWidget(ok_btn, 0, Qt.AlignmentFlag.AlignCenter)

        warn_dlg.setStyleSheet(f"QDialog {{ background-color: {p.bg_window}; color: {p.text_primary}; }}")
        warn_dlg.exec()

    def _open_app_dialog(self, rule_id: Optional[str] = None) -> None:
        import sys
        from utils.i18n import get_language
        en = get_language() == "en"
        p = self._palette

        editing: Optional[RoutingRule] = None
        if rule_id is not None:
            editing = next((r for r in self._config.rules if r.id == rule_id), None)
            if editing is None:
                return

        dlg = QDialog(self)
        dlg.setModal(True)
        dlg.setWindowTitle(
            ("Edit App" if editing else "Add App")
            if en else
            ("Редактировать приложение" if editing else "Добавить приложение")
        )
        dlg.setMinimumWidth(440)
        layout = QVBoxLayout(dlg)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        lbl = QLabel("Process / App name" if en else "Имя процесса / приложения")
        lbl.setObjectName("MutedLabel")
        layout.addWidget(lbl)

        val_row = QHBoxLayout()
        val_row.setSpacing(8)
        val_edit = QLineEdit(editing.value if editing else "")
        app_ex = (
            "Discord.app"
            if sys.platform == "darwin"
            else ("discord" if sys.platform.startswith("linux") else "discord.exe")
        )
        val_edit.setPlaceholderText(f"e.g.: {app_ex}" if en else f"Например: {app_ex}")
        val_row.addWidget(val_edit, 1)

        browse_btn = QPushButton("Browse..." if en else "Обзор...")
        browse_btn.setCursor(Qt.CursorShape.PointingHandCursor)

        def _pick() -> None:
            flt = (
                "macOS Apps (*.app);;All files (*)"
                if sys.platform == "darwin"
                else ("All files (*)" if sys.platform.startswith("linux") else "Windows Programs (*.exe);;All files (*)")
            )
            path, _ = QFileDialog.getOpenFileName(
                dlg,
                "Select application" if en else "Выберите программу",
                "",
                flt,
            )
            if path:
                val_edit.setText(normalize_process_name(path))

        browse_btn.clicked.connect(_pick)
        val_row.addWidget(browse_btn)
        layout.addLayout(val_row)

        target_cb = QComboBox()
        target_cb.addItem("Via AmneziaVPN" if en else "Через AmneziaVPN", StreamType.TUNNEL_1)
        target_cb.addItem("Direct (RU)" if en else "Напрямую (RU)", StreamType.DIRECT)
        if editing is not None and editing.target == StreamType.DIRECT:
            target_cb.setCurrentIndex(1)
        layout.addWidget(target_cb)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        save_btn = buttons.button(QDialogButtonBox.StandardButton.Save)
        if save_btn:
            save_btn.setText("Save" if en else "Сохранить")
            save_btn.setObjectName("PrimaryButton")
        cancel_btn = buttons.button(QDialogButtonBox.StandardButton.Cancel)
        if cancel_btn:
            cancel_btn.setText("Cancel" if en else "Отмена")
        buttons.rejected.connect(dlg.reject)

        def _on_save() -> None:
            raw = val_edit.text().strip()
            try:
                clean_val = normalize_process_name(raw)
            except ValueError as exc:
                QMessageBox.warning(dlg, "Invalid process" if en else "Некорректное имя", str(exc))
                return
            new_target = StreamType(str(target_cb.currentData()))
            if editing is not None:
                editing.rule_type = RuleType.PROCESS_NAME
                editing.value = clean_val
                editing.target = new_target
            else:
                self._config.rules.append(
                    RoutingRule(rule_type=RuleType.PROCESS_NAME, value=clean_val, target=new_target)
                )
            dlg.accept()

        buttons.accepted.connect(_on_save)
        layout.addWidget(buttons)
        dlg.setStyleSheet(f"QDialog {{ background-color: {p.bg_window}; color: {p.text_primary}; }}")

        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.refresh_exceptions()
            self.config_changed.emit()

    def _toggle_list_enabled(self, list_id: str, checked: bool) -> None:
        for rl in self._config.routing_lists:
            if rl.id == list_id:
                rl.enabled = bool(checked)
                break
        self.refresh_exceptions()
        self.config_changed.emit()

    def _toggle_list_target(self, list_id: str, new_target: StreamType) -> None:
        for rl in self._config.routing_lists:
            if rl.id == list_id:
                rl.target = new_target
                break
        self.refresh_exceptions()
        self.config_changed.emit()

    def _delete_list(self, list_id: str) -> None:
        self._config.routing_lists = [rl for rl in self._config.routing_lists if rl.id != list_id]
        self.refresh_exceptions()
        self.config_changed.emit()

    def _toggle_rule_target(self, rule_id: str, new_target: StreamType) -> None:
        for r in self._config.rules:
            if r.id == rule_id:
                r.target = new_target
                break
        self.refresh_exceptions()
        self.config_changed.emit()

    def _edit_rule(self, rule_id: str) -> None:
        rule = next((r for r in self._config.rules if r.id == rule_id), None)
        if rule is None:
            return
        from utils.i18n import get_language
        en = get_language() == "en"
        p = self._palette

        dlg = QDialog(self)
        dlg.setWindowTitle("Edit Rule" if en else "Редактировать маршрут")
        dlg.setMinimumWidth(420)
        layout = QVBoxLayout(dlg)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        form = QFormLayout()
        form.setSpacing(10)

        type_cb = QComboBox()
        for rt in (RuleType.DOMAIN_SUFFIX, RuleType.DOMAIN, RuleType.IP_CIDR, RuleType.PROCESS_NAME):
            type_cb.addItem(rt.label_en if en else rt.label_ru, rt)
        for idx in range(type_cb.count()):
            if RuleType(str(type_cb.itemData(idx))) == rule.rule_type:
                type_cb.setCurrentIndex(idx)
                break
        form.addRow("Type:" if en else "Тип:", type_cb)

        val_row = QHBoxLayout()
        val_row.setSpacing(6)
        val_edit = QLineEdit(rule.value)
        val_row.addWidget(val_edit, 1)

        browse_btn = QPushButton("..." if en else "Обзор")
        browse_btn.setFixedHeight(32)
        browse_btn.setVisible(rule.rule_type == RuleType.PROCESS_NAME)
        val_row.addWidget(browse_btn)
        form.addRow("Address:" if en else "Адрес:", val_row)

        def _sync_browse() -> None:
            cur_rt = RuleType(str(type_cb.currentData()))
            browse_btn.setVisible(cur_rt == RuleType.PROCESS_NAME)

        def _pick() -> None:
            flt = (
                "macOS Apps (*.app);;All files (*)"
                if sys.platform == "darwin"
                else ("Все файлы (*)" if sys.platform.startswith("linux") else "Программы (*.exe);;Все файлы (*)")
            )
            path, _ = QFileDialog.getOpenFileName(dlg, "Select application" if en else "Выберите программу", "", flt)
            if path:
                val_edit.setText(normalize_process_name(path))

        type_cb.currentIndexChanged.connect(_sync_browse)
        browse_btn.clicked.connect(_pick)

        target_cb = QComboBox()
        target_cb.addItem("Direct (RU)" if en else "Напрямую (RU)", StreamType.DIRECT)
        target_cb.addItem("Via AmneziaVPN" if en else "Через AmneziaVPN", StreamType.TUNNEL_1)
        target_cb.setCurrentIndex(0 if rule.target == StreamType.DIRECT else 1)
        form.addRow("Route:" if en else "Маршрут:", target_cb)

        layout.addLayout(form)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        save_btn = buttons.button(QDialogButtonBox.StandardButton.Save)
        if save_btn:
            save_btn.setText("Save" if en else "Сохранить")
            save_btn.setObjectName("PrimaryButton")
        cancel_btn = buttons.button(QDialogButtonBox.StandardButton.Cancel)
        if cancel_btn:
            cancel_btn.setText("Cancel" if en else "Отмена")
        buttons.rejected.connect(dlg.reject)

        def _on_save() -> None:
            raw = val_edit.text().strip()
            new_rt = RuleType(str(type_cb.currentData()))
            new_target = StreamType(str(target_cb.currentData()))
            try:
                clean_val = self._validate_rule_value(new_rt, raw)
            except ValueError as exc:
                QMessageBox.warning(dlg, "Invalid rule" if en else "Некорректное правило", str(exc))
                return
            rule.rule_type = new_rt
            rule.value = clean_val
            rule.target = new_target
            dlg.accept()

        buttons.accepted.connect(_on_save)
        layout.addWidget(buttons)
        dlg.setStyleSheet(f"QDialog {{ background-color: {p.bg_window}; color: {p.text_primary}; }}")

        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.refresh_exceptions()
            self.config_changed.emit()

    def _delete_rule(self, rule_id: str) -> None:
        self._config.rules = [r for r in self._config.rules if r.id != rule_id]
        self.refresh_exceptions()
        self.config_changed.emit()

    def refresh_exceptions(self) -> None:
        self._list_container.setUpdatesEnabled(False)
        try:
            self._rebuild_exceptions_ui()
        finally:
            self._list_container.setUpdatesEnabled(True)

    def _rebuild_exceptions_ui(self) -> None:
        while self._list_layout.count() > 0:
            item = self._list_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        from utils.i18n import get_language
        en = get_language() == "en"
        p = self._palette

        list_count = len(self._config.routing_lists)
        self._lists_count_lbl.setText(f"{list_count} / {MAX_ROUTING_LISTS}")
        self._create_list_btn.setEnabled(list_count < MAX_ROUTING_LISTS)
        if list_count >= MAX_ROUTING_LISTS:
            self._create_list_btn.setToolTip(
                f"Maximum {MAX_ROUTING_LISTS} lists reached" if en else f"Достигнут максимум: {MAX_ROUTING_LISTS} списков"
            )
        else:
            self._create_list_btn.setToolTip("")

        if not self._config.routing_lists and not self._config.rules:
            lbl = QLabel(
                "No custom lists yet — click «＋ Create List» to add domains and IPs."
                if en else
                "Личных списков нет — нажмите «＋ Создать список», чтобы добавить домены и IP."
            )
            lbl.setObjectName("MutedLabel")
            lbl.setWordWrap(True)
            lbl.setMinimumWidth(0)
            lbl.setContentsMargins(6, 8, 6, 8)
            self._list_layout.addWidget(lbl)
            return

        for rlist in self._config.routing_lists:
            row_frame = QFrame()
            row_frame.setObjectName("CardAlt")
            row = QHBoxLayout(row_frame)
            row.setContentsMargins(12, 9, 12, 9)
            row.setSpacing(10)

            chk = QCheckBox()
            chk.setChecked(rlist.enabled)
            chk.setCursor(Qt.CursorShape.PointingHandCursor)
            chk.toggled.connect(lambda checked, lid=rlist.id: self._toggle_list_enabled(lid, checked))
            row.addWidget(chk)

            info_col = QVBoxLayout()
            info_col.setContentsMargins(0, 0, 0, 0)
            info_col.setSpacing(2)

            name_lbl = QLabel(rlist.name)
            name_color = p.text_primary if rlist.enabled else p.text_muted
            name_lbl.setStyleSheet(f"font-weight: 700; font-size: 14px; color: {name_color}; background: transparent;")
            info_col.addWidget(name_lbl)

            d_cnt, ip_cnt, app_cnt = rlist.counts_with_apps()
            stats_lbl = QLabel(self._format_list_counts(d_cnt, ip_cnt, en=en, apps=app_cnt))
            stats_lbl.setStyleSheet(f"font-size: 12px; color: {p.text_muted}; background: transparent;")
            info_col.addWidget(stats_lbl)
            row.addLayout(info_col, 1)

            for st, txt, fg, bg in (
                (StreamType.DIRECT, "RU Traffic" if en else "RU-трафик", p.direct_color, p.direct_bg),
                (StreamType.TUNNEL_1, "AmneziaVPN", p.tunnel1_color, p.tunnel1_bg),
            ):
                btn = QPushButton(txt)
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.setFixedHeight(30)
                active = (rlist.target == st) or (st == StreamType.TUNNEL_1 and rlist.target == StreamType.TUNNEL_2)
                if active:
                    btn.setStyleSheet(
                        f"background-color: {bg}; color: {fg}; border: 1.5px solid {fg}; "
                        "border-radius: 7px; padding: 0 12px; font-weight: 700; font-size: 12px;"
                    )
                else:
                    btn.setStyleSheet(
                        f"background-color: transparent; color: {p.text_muted}; border: 1px solid {p.border}; "
                        "border-radius: 7px; padding: 0 12px; font-size: 12px;"
                    )
                btn.clicked.connect(lambda _c=False, lid=rlist.id, s=st: self._toggle_list_target(lid, s))
                row.addWidget(btn)

            edit_btn = QPushButton("✎")
            edit_btn.setFixedSize(32, 32)
            edit_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            edit_btn.setToolTip("Edit list" if en else "Редактировать список")
            edit_btn.setStyleSheet(
                f"QPushButton {{ background-color: {p.bg_card_alt}; color: {p.text_primary}; "
                f"border: 1px solid {p.border_strong}; border-radius: 8px; padding: 0px; font-size: 16px; font-weight: 700; }}"
                f"QPushButton:hover {{ color: {p.accent}; border-color: {p.accent}; background-color: {p.bg_card}; }}"
            )
            edit_btn.clicked.connect(lambda _c=False, lid=rlist.id: self._open_list_dialog(lid))
            row.addWidget(edit_btn)

            del_btn = QPushButton("✕")
            del_btn.setFixedSize(32, 32)
            del_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            del_btn.setToolTip("Delete list" if en else "Удалить список")
            del_btn.setStyleSheet(
                f"QPushButton {{ background-color: {p.bg_card_alt}; color: {p.danger}; "
                f"border: 1px solid {p.border_strong}; border-radius: 8px; padding: 0px; font-size: 16px; font-weight: 700; }}"
                f"QPushButton:hover {{ background-color: {p.danger_bg}; border-color: {p.danger}; }}"
            )
            del_btn.clicked.connect(lambda _c=False, lid=rlist.id: self._delete_list(lid))
            row.addWidget(del_btn)

            self._list_layout.addWidget(row_frame)

        for rule in self._config.rules:
            row_frame = QFrame()
            row_frame.setObjectName("CardAlt")
            row = QHBoxLayout(row_frame)
            row.setContentsMargins(12, 7, 12, 7)
            row.setSpacing(10)

            type_tag = {
                RuleType.DOMAIN_SUFFIX: "Домен+" if not en else "Domain+",
                RuleType.DOMAIN: "Домен" if not en else "Domain",
                RuleType.IP_CIDR: "CIDR",
                RuleType.PROCESS_NAME: (
                    ".app"
                    if sys.platform == "darwin"
                    else ("bin" if sys.platform.startswith("linux") else ".exe")
                ),
            }.get(rule.rule_type, rule.rule_type.value)
            type_lbl = QLabel(type_tag)
            type_lbl.setStyleSheet(
                f"color: {p.text_muted}; background: transparent; border: 1px solid {p.border}; "
                "border-radius: 5px; padding: 1px 6px; font-size: 11px; font-weight: 600;"
            )
            row.addWidget(type_lbl)

            val_lbl = QLabel(f"{rule.value}")
            val_lbl.setStyleSheet(f"font-weight: 600; color: {p.text_primary}; background: transparent;")
            row.addWidget(val_lbl, 1)

            for st, txt, fg, bg in (
                (StreamType.DIRECT, "RU Traffic" if en else "RU-трафик", p.direct_color, p.direct_bg),
                (StreamType.TUNNEL_1, "AmneziaVPN", p.tunnel1_color, p.tunnel1_bg),
            ):
                btn = QPushButton(txt)
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.setFixedHeight(30)
                active = (rule.target == st) or (st == StreamType.TUNNEL_1 and rule.target == StreamType.TUNNEL_2)
                if active:
                    btn.setStyleSheet(
                        f"background-color: {bg}; color: {fg}; border: 1.5px solid {fg}; "
                        "border-radius: 7px; padding: 0 12px; font-weight: 700; font-size: 12px;"
                    )
                else:
                    btn.setStyleSheet(
                        f"background-color: transparent; color: {p.text_muted}; border: 1px solid {p.border}; "
                        "border-radius: 7px; padding: 0 12px; font-size: 12px;"
                    )
                btn.clicked.connect(lambda _c=False, rid=rule.id, s=st: self._toggle_rule_target(rid, s))
                row.addWidget(btn)

            edit_btn = QPushButton("✎")
            edit_btn.setFixedSize(32, 32)
            edit_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            edit_btn.setToolTip("Edit rule" if en else "Редактировать маршрут")
            edit_btn.setStyleSheet(
                f"QPushButton {{ background-color: {p.bg_card_alt}; color: {p.text_primary}; "
                f"border: 1px solid {p.border_strong}; border-radius: 8px; padding: 0px; font-size: 16px; font-weight: 700; }}"
                f"QPushButton:hover {{ color: {p.accent}; border-color: {p.accent}; background-color: {p.bg_card}; }}"
            )
            edit_btn.clicked.connect(lambda _c=False, rid=rule.id: self._edit_rule(rid))
            row.addWidget(edit_btn)

            del_btn = QPushButton("✕")
            del_btn.setFixedSize(32, 32)
            del_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            del_btn.setToolTip("Delete rule" if en else "Удалить маршрут")
            del_btn.setStyleSheet(
                f"QPushButton {{ background-color: {p.bg_card_alt}; color: {p.danger}; "
                f"border: 1px solid {p.border_strong}; border-radius: 8px; padding: 0px; font-size: 16px; font-weight: 700; }}"
                f"QPushButton:hover {{ background-color: {p.danger_bg}; border-color: {p.danger}; }}"
            )
            del_btn.clicked.connect(lambda _c=False, rid=rule.id: self._delete_rule(rid))
            row.addWidget(del_btn)

            self._list_layout.addWidget(row_frame)

    def set_runtime_context(
        self,
        physical_interface: str = "",
        gateway_running: bool = False,
        external_vpn_interface: str = "",
        external_vpn_host_cidrs: Optional[list[str]] = None,
        external_vpn_dns: Optional[list[str]] = None,
        has_geodata: bool = False,
    ) -> None:
        self._physical_interface = physical_interface
        self._gateway_running = gateway_running
        self._external_vpn_interface = external_vpn_interface
        self._external_vpn_host_cidrs = list(external_vpn_host_cidrs or [])
        self._external_vpn_dns = list(external_vpn_dns or [])
        self._has_geodata = has_geodata

    def _run_route_test(self) -> None:
        query = self._query_input.text().strip()
        if not query:
            return
        if self._route_worker is not None and self._route_worker.isRunning():
            return
        import copy

        self._test_btn.setEnabled(False)
        worker = _RouteTestWorker(
            {
                "raw_query": query,
                "app_config": copy.deepcopy(self._config),
                "physical_interface": self._physical_interface,
                "gateway_running": self._gateway_running,
                "external_vpn_interface": self._external_vpn_interface,
                "external_vpn_host_cidrs": list(self._external_vpn_host_cidrs),
                "external_vpn_dns": list(self._external_vpn_dns),
                "has_geodata": self._has_geodata,
            },
            parent=self,
        )
        worker.result_ready.connect(self._on_route_test_result)
        worker.error_occurred.connect(self._on_route_test_error)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(self._on_route_worker_finished)
        self._route_worker = worker
        worker.start()

    def _on_route_worker_finished(self) -> None:
        self._route_worker = None
        self._test_btn.setEnabled(True)

    def _on_route_test_result(self, res: RouteTestResult) -> None:
        self._display_route_result(res)

    def _on_route_test_error(self, err: str) -> None:
        from utils.i18n import get_language
        title = "Route Check" if get_language() == "en" else "Проверка маршрута"
        QMessageBox.warning(self, title, err)

    def _display_route_result(self, res: RouteTestResult) -> None:
        from utils.i18n import get_language
        en = get_language() == "en"
        p = self._palette
        if res.is_rejected:
            fg, bg = p.danger, p.danger_bg
            badge_txt = " REJECT "
        else:
            colors = {
                StreamType.DIRECT: (p.direct_color, p.direct_bg),
                StreamType.TUNNEL_1: (p.tunnel1_color, p.tunnel1_bg),
                StreamType.TUNNEL_2: (p.tunnel2_color, p.tunnel2_bg),
            }
            fg, bg = colors[res.target_stream]
            badge_txt = f" {res.target_stream.value} "

        self._verdict_badge.setText(badge_txt)
        self._verdict_badge.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border: 1.5px solid {fg}; "
            "border-radius: 8px; padding: 3px 10px; font-weight: 700; font-size: 12px;"
        )
        self._verdict_node.setText(res.egress_node)

        import html

        ips_str = html.escape(", ".join(res.resolved_ips) if res.resolved_ips else "—")
        q_esc = html.escape(str(res.normalized_query))
        rule_esc = html.escape(str(res.matched_rule))
        layer_esc = html.escape(str(res.layer_name))
        iface_esc = html.escape(str(res.egress_interface))
        dns_esc = html.escape(str(res.dns_resolver))
        notes_esc = html.escape(str(res.notes)) if res.notes else ""
        if en:
            lines = [
                f"<b>Target:</b> {q_esc}   |   <b>IP:</b> {ips_str}",
                f"<b>Matched rule:</b> <code>{rule_esc}</code> ({layer_esc})",
                f"<b>Egress interface:</b> {iface_esc}",
                f"<b>DNS resolver:</b> {dns_esc}",
            ]
            if notes_esc:
                lines.append(f"<b>Note:</b> {notes_esc}")
        else:
            lines = [
                f"<b>Объект:</b> {q_esc}   |   <b>IP:</b> {ips_str}",
                f"<b>Сработавшее правило:</b> <code>{rule_esc}</code> ({layer_esc})",
                f"<b>Интерфейс выхода:</b> {iface_esc}",
                f"<b>DNS-резолвер:</b> {dns_esc}",
            ]
            if notes_esc:
                lines.append(f"<b>Примечание:</b> {notes_esc}")
        self._verdict_details.setText("<br>".join(lines))
        self._result_frame.show()

    def retranslate_ui(self) -> None:
        from utils.i18n import get_language
        en = get_language() == "en"
        self._title_lbl.setText("Traffic Routing" if en else "Маршрутизация трафика")
        self._t_title.setText(
            "Route Check (where traffic will go)" if en else "Проверка маршрута (куда пойдёт трафик)"
        )
        app_ex = (
            "Discord.app"
            if sys.platform == "darwin"
            else ("discord" if sys.platform.startswith("linux") else "discord.exe")
        )
        self._query_input.setPlaceholderText(
            f"Enter domain, IP or app (e.g. sberbank.ru, chatgpt.com, youtube.com, {app_ex})"
            if en
            else f"Введите домен, IP или программу (напр. sberbank.ru, chatgpt.com, youtube.com, {app_ex})"
        )
        self._test_btn.setText("🔎 Check Route" if en else "🔎 Проверить маршрут")
        self._subtitle_lbl.setText(
            "Choose one of three modes — switching applies immediately without dropping connections."
            if en else
            "Выберите один из трёх режимов — переключение применяется мгновенно без разрыва соединения."
        )
        modes_i18n = {
            RoutingMode.SPLIT_RU_VPN: (
                "MODE 1" if en else "РЕЖИМ 1",
                "AmneziaVPN + RU",
                "100% of DNS queries, all Google (incl. Gemini, YouTube) and AI services (ChatGPT, Claude, Cursor) "
                "go strictly via AmneziaVPN. Russian sites and banks go directly via your adapter."
                if en else
                "100% DNS-запросов, весь Google (вкл. Gemini, YouTube, google.ru) и все ИИ (ChatGPT, Claude, Cursor) "
                "идут строго через AmneziaVPN. Российские сайты, банки и Госуслуги — напрямую через ваш адаптер.",
            ),
            RoutingMode.ALL_VPN: (
                "MODE 2" if en else "РЕЖИМ 2",
                "AmneziaVPN + routes" if en else "AmneziaVPN + маршруты",
                "All internet traffic is routed through the AmneziaVPN tunnel "
                "(local LAN and the Amnezia client itself are protected from loops)."
                if en else
                "Весь интернет-трафик целиком направляется через туннель AmneziaVPN "
                "(локальная сеть LAN и сам клиент Amnezia защищены от петли).",
            ),
            RoutingMode.ALL_DIRECT: (
                "MODE 3" if en else "РЕЖИМ 3",
                "RU + routes" if en else "RU + маршруты",
                "All traffic goes directly through your physical network adapter bypassing AmneziaVPN, "
                "even while AmneziaVPN remains running."
                if en else
                "Весь трафик идёт напрямую через ваш физический сетевой адаптер в обход AmneziaVPN, "
                "даже если клиент AmneziaVPN остаётся запущенным.",
            ),
        }
        for mode, (badge, m_title, m_desc) in modes_i18n.items():
            if mode in self._mode_cards:
                self._mode_cards[mode].set_texts(badge, m_title, m_desc)

        self._dns_lbl.setText(
            "DNS for direct (RU) traffic (Mode 3):"
            if en else
            "DNS для прямого (RU) трафика (Режим 3):"
        )
        self._dns_combo.blockSignals(True)
        self._dns_combo.setItemText(
            0,
            "Yandex DNS (77.88.8.8 / 77.88.8.1 — fast for RU)"
            if en else
            "Яндекс DNS (77.88.8.8 / 77.88.8.1 — быстрый для RU)",
        )
        self._dns_combo.setItemText(
            1,
            "DoH Cloudflare & Google (1.1.1.1 / 8.8.8.8 — anti-spoofing)"
            if en else
            "DoH Cloudflare & Google (1.1.1.1 / 8.8.8.8 — защита от подмены)",
        )
        self._dns_combo.blockSignals(False)
        self._dns_combo.updateGeometry()

        self._exc_title.setText(
            "Lists"
            if en else
            "Список"
        )
        self._add_app_btn.setText("＋ Add App" if en else "＋ Добавить приложение")
        self._create_list_btn.setText("＋ Create List" if en else "＋ Создать список")
        self.refresh_exceptions()
