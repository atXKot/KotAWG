"""Main KotAWG window: 3 tabs (Dashboard, Routing, Diagnostics), auto-interception of AmneziaVPN, and live hot-reload."""

from __future__ import annotations

import copy
import logging
import re
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from PySide6.QtCore import QEvent, QPointF, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QCloseEvent, QColor, QFont, QIcon, QPainter, QPen, QPixmap, QResizeEvent
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from config_builder.generator import generate_mihomo_config
from config_builder.models import AppConfig, RoutingMode, StreamType
from core.app_updater import (
    APP_UPDATE_CHECK_INTERVAL_SEC,
    AppReleaseInfo,
    AppUpdateCheckWorker,
    AppUpdateDownloadWorker,
    launch_downloaded_installer,
)
from core.engine import GatewayEngine, GatewayState
from core.state_store import StateStore
from core.traffic_stats import TrafficStatsStore
from core.updater import (
    CoreCheckWorker,
    CoreDownloadWorker,
    CoreInstallWorker,
    GeodataUpdateWorker,
    get_geodata_status,
)
from version import APP_VERSION
from core.ws_streams import (
    ConnectionsTelemetryWorker,
    CoreLogWorker,
    ExternalVpnWatcher,
    LatencyProbeWorker,
    StreamTrafficSnapshot,
)
from network.interface_detector import NetworkAdapterInfo
from network.mtu_helper import compute_auto_mtu
from ui.pages.about_page import AboutPage
from ui.pages.dashboard_page import DashboardPage
from ui.pages.diagnostics_page import DiagnosticsPage
from ui.pages.routing_page import RoutingPage
from ui.theme import AmbientGlowShell, ThemePalette, build_app_icon, build_qt_palette, build_stylesheet, resolve_palette
from ui.tray import KotAWGTray
from utils.i18n import get_language, set_language, tr
from utils.privileges import relaunch_as_admin

logger = logging.getLogger("netgate.main_window")
_DETACHED_SHUTDOWN_THREADS: list[QThread] = []


class EnvRefreshWorker(QThread):
    """Fetches Windows adapters & environment state off the GUI thread (eliminates all UI freezes)."""

    env_ready = Signal(dict)

    def __init__(
        self,
        engine: GatewayEngine,
        config: AppConfig,
        force_refresh: bool = False,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._engine = engine
        self._config = config
        self._force_refresh = force_refresh

    def run(self) -> None:
        try:
            env = self._engine.check_environment(self._config, force_refresh=self._force_refresh)
            core_ver, core_bin = self._engine.get_local_mihomo_version()
            env["core_version"] = core_ver
            env["core_binary_path"] = str(core_bin) if core_bin else ""
            env["geodata_status"] = get_geodata_status(self._engine.home_dir)
            phys_ad = env.get("physical_adapter")
            vpn_ad = env.get("active_external_vpn")
            env["computed_auto_mtu"] = compute_auto_mtu(
                routing_mode=self._config.routing_mode,
                physical_iface=phys_ad.name if isinstance(phys_ad, NetworkAdapterInfo) else "",
                external_vpn_iface=vpn_ad.name if isinstance(vpn_ad, NetworkAdapterInfo) else "",
                external_vpn_desc=vpn_ad.description if isinstance(vpn_ad, NetworkAdapterInfo) else "",
            )
            self.env_ready.emit(env)
        except Exception as exc:
            logger.debug("EnvRefreshWorker error: %s", exc)


class GatewayActionWorker(QThread):
    """Runs GatewayEngine start/stop/reload off the GUI thread to keep UI fluid."""

    finished_result = Signal(str, bool, str)

    def __init__(
        self,
        engine: GatewayEngine,
        action: str,
        config: Optional[AppConfig] = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._engine = engine
        self._action = action
        self._config = config

    def run(self) -> None:
        try:
            if self._action == "start":
                assert self._config is not None
                ok, msg = self._engine.start(self._config)
            elif self._action == "stop":
                ok, msg = self._engine.stop()
            elif self._action == "reload":
                assert self._config is not None
                ok, msg = self._engine.hot_reload(self._config)
            else:
                ok, msg = False, f"Unknown action: {self._action}"
        except Exception as exc:
            logger.exception("GatewayActionWorker (%s) crashed", self._action)
            ok, msg = False, str(exc)
        self.finished_result.emit(self._action, ok, msg)


class _MacWakeRecoveryWorker(QThread):
    """macOS wake recovery: cleanly tears down stale utun19/DNS, waits for Wi-Fi+AmneziaVPN, then triggers fresh start."""

    ready_to_restart = Signal(bool)

    def __init__(self, engine: GatewayEngine, selected_iface: str, parent=None) -> None:
        super().__init__(parent)
        self._engine = engine
        self._selected_iface = selected_iface
        self._cancel = False

    def cancel(self) -> None:
        self._cancel = True

    def run(self) -> None:
        try:
            from config_builder.generator import TUN_DEVICE_NAME
            from network.interface_detector import detect_active_physical_adapter, list_network_adapters

            # 1. Immediately tear down stale utun19 & 198.19.0.2 DNS so Wi-Fi & AmneziaVPN recover cleanly
            self._engine.stop()
            if self._cancel:
                self.ready_to_restart.emit(False)
                return

            # 2. Wait up to 15s for physical Wi-Fi/Ethernet IPv4 + gateway to come back online
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline and not self._cancel:
                list_network_adapters(TUN_DEVICE_NAME, force_refresh=True)
                phys = detect_active_physical_adapter(self._selected_iface)
                if phys is not None and phys.ipv4 and phys.gateway:
                    break
                time.sleep(0.5)

            if self._cancel:
                self.ready_to_restart.emit(False)
                return

            # 3. Give AmneziaVPN ~2s over clean network to complete its WireGuard/AWG re-handshake
            for _ in range(4):
                if self._cancel:
                    self.ready_to_restart.emit(False)
                    return
                time.sleep(0.5)

            self.ready_to_restart.emit(not self._cancel)
        except Exception as exc:
            logger.warning("macOS wake recovery worker failed: %s", exc)
            self.ready_to_restart.emit(False)


class ConfigPreviewDialog(QDialog):
    """Modal viewer displaying the generated loop-safe runtime_config.yaml."""

    def __init__(self, yaml_text: str, parent=None) -> None:
        super().__init__(parent)
        en = get_language() == "en"
        self.setWindowTitle(
            "Generated runtime_config.yaml (Loop-Safe)"
            if en
            else "Сгенерированный runtime_config.yaml (Loop-Safe)"
        )
        self.resize(840, 640)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        editor = QPlainTextEdit()
        editor.setReadOnly(True)
        mono = QFont("Cascadia Mono", 10)
        mono.setStyleHint(QFont.StyleHint.Monospace)
        editor.setFont(mono)
        editor.setPlainText(yaml_text)
        layout.addWidget(editor, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        copy_btn = QPushButton("Copy YAML" if en else "Копировать YAML")
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(yaml_text))
        close_btn = QPushButton("Close" if en else "Закрыть")
        close_btn.setObjectName("PrimaryButton")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(copy_btn)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)


class MainWindow(QMainWindow):
    """Primary desktop window for KotAWG Windows 11 Split-Tunnel Gateway."""

    engine_log_signal = Signal(str, str)
    engine_crashed_signal = Signal(str)

    def __init__(
        self,
        release_instance_cb: Optional[Callable[[], None]] = None,
        reacquire_instance_cb: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__()
        self._release_instance_cb = release_instance_cb
        self._reacquire_instance_cb = reacquire_instance_cb
        self.setWindowTitle("KotAWG")
        self.resize(1120, 790)
        self.setMinimumSize(560, 520)
        app_icon = build_app_icon(active=False)
        self.setWindowIcon(app_icon)
        if QApplication.instance() is not None:
            QApplication.instance().setWindowIcon(app_icon)
        self._sidebar_mode: Optional[str] = None

        self._store = StateStore()
        self._traffic_stats = TrafficStatsStore()
        self._config: AppConfig = self._store.load()
        set_language(self._config.language)
        # Architectural invariants for manual AmneziaVPN interception mode (preserve user's saved tuning fields)
        self._config.intercept_external_vpn = True
        self._config.auto_intercept_on_connect = False
        if self._config.theme == "auto":
            self._config.theme = "dark"

        self._palette: ThemePalette = resolve_palette(self._config.theme)
        self._force_quit = False
        self._shutdown_done = False
        self._tray_notified = False
        self._user_stopped_manually = False
        self._reload_pending = False
        self._last_snapshot: Optional[StreamTrafficSnapshot] = None
        self._detected_external_vpn: Optional[NetworkAdapterInfo] = None
        self._cached_env: dict[str, object] = {}

        self._engine = GatewayEngine(
            log_callback=self._threadsafe_engine_log,
            crash_callback=self._threadsafe_engine_crash,
        )
        self.engine_log_signal.connect(self._on_log_message)
        self.engine_crashed_signal.connect(self._on_engine_crashed)

        self._action_worker: Optional[GatewayActionWorker] = None
        self._stop_worker: Optional[GatewayActionWorker] = None
        self._env_worker: Optional[EnvRefreshWorker] = None
        self._geo_worker: Optional[GeodataUpdateWorker] = None
        self._geo_check_is_auto: bool = False
        self._core_check_worker: Optional[CoreCheckWorker] = None
        self._core_check_is_auto: bool = False
        self._core_dl_worker: Optional[CoreDownloadWorker] = None
        self._core_install_worker: Optional[CoreInstallWorker] = None
        self._app_check_worker: Optional[AppUpdateCheckWorker] = None
        self._app_check_is_auto: bool = False
        self._app_dl_worker: Optional[AppUpdateDownloadWorker] = None
        self._latest_app_release: Optional[AppReleaseInfo] = None
        self._retiring_workers: set[QThread] = set()
        self._pending_core_swap: Optional[tuple[str, Path, bool]] = None
        self._conn_worker: Optional[ConnectionsTelemetryWorker] = None
        self._log_worker: Optional[CoreLogWorker] = None
        self._latency_worker: Optional[LatencyProbeWorker] = None
        self._vpn_watcher: Optional[ExternalVpnWatcher] = None

        self._build_ui()
        self._setup_tray()
        self._apply_theme(self._config.theme)
        app = QApplication.instance()
        if app is not None:
            app.applicationStateChanged.connect(self._on_app_state_changed)
        self._refresh_environment_async(force_refresh=True)
        self._start_external_vpn_watcher()

        self._core_auto_check_timer = QTimer(self)
        self._core_auto_check_timer.setInterval(24 * 60 * 60 * 1000)
        self._core_auto_check_timer.timeout.connect(lambda: self._maybe_auto_check_core(force=True))
        self._core_auto_check_timer.start()
        QTimer.singleShot(4500, self._maybe_auto_check_core)

        self._geo_auto_update_timer = QTimer(self)
        self._geo_auto_update_timer.setInterval(24 * 60 * 60 * 1000)
        self._geo_auto_update_timer.timeout.connect(lambda: self._maybe_auto_update_geodata(force=True))
        self._geo_auto_update_timer.start()
        QTimer.singleShot(8500, self._maybe_auto_update_geodata)

        self._app_auto_check_timer = QTimer(self)
        self._app_auto_check_timer.setInterval(24 * 60 * 60 * 1000)
        self._app_auto_check_timer.timeout.connect(lambda: self._maybe_auto_check_app_update(force=True))
        self._app_auto_check_timer.start()
        QTimer.singleShot(6500, self._maybe_auto_check_app_update)

    def _threadsafe_engine_log(self, level: str, message: str) -> None:
        self.engine_log_signal.emit(level, message)

    def _threadsafe_engine_crash(self, message: str) -> None:
        self.engine_crashed_signal.emit(message)

    def _on_engine_crashed(self, message: str) -> None:
        if self._shutdown_done:
            return
        if hasattr(self, "_mac_sleep_watch_timer"):
            self._mac_sleep_watch_timer.stop()
        self._stop_telemetry_workers(blocking=False)
        self._set_ui_state(GatewayState.ERROR, message)
        self._refresh_environment_async(force_refresh=True)
        en = get_language() == "en"
        if hasattr(self, "_tray") and self._tray is not None and not self.isVisible():
            self._tray.showMessage(
                "KotAWG",
                message,
                QSystemTrayIcon.MessageIcon.Warning,
                5000,
            )
        elif self.isVisible():
            QMessageBox.warning(
                self,
                "Mihomo Core Stopped Unexpectedly" if en else "Аварийная остановка ядра Mihomo",
                message,
            )

    def _on_controller_lost(self) -> None:
        if self._shutdown_done or self._engine.state != GatewayState.RUNNING:
            return
        if (self._stop_worker is not None and self._stop_worker.isRunning()) or (
            self._action_worker is not None and self._action_worker.isRunning()
        ):
            return
        if self._wake_worker is not None and self._wake_worker.isRunning():
            return
        # In daemon/supervisor mode, Mihomo is owned by a separate root process; if its controller
        # vanishes for 3 consecutive reconnect attempts, trigger stop() to restore routes & DNS.
        if getattr(self._engine, "_using_daemon", False) or getattr(self._engine, "_using_supervisor", False):
            self._diagnostics_page.append_log(
                "ERROR",
                "Потеряна связь с контроллером Mihomo — выполняю аварийную остановку шлюза и откат маршрутов/DNS.",
            )
            self._stop_gateway()

    def _build_ui(self) -> None:
        self._shell_widget = AmbientGlowShell(self._palette, self)
        self.setCentralWidget(self._shell_widget)
        shell = QHBoxLayout(self._shell_widget)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        # Left Navigation Rail (collapsible via ◀ / ▶ arrow toggle)
        self._sidebar_collapsed: bool = bool(self._config.sidebar_collapsed)
        self._sidebar = QFrame()
        self._sidebar.setObjectName("Sidebar")
        self._sidebar.setFixedWidth(236)
        self._sb_layout = QVBoxLayout(self._sidebar)
        self._sb_layout.setContentsMargins(16, 18, 16, 18)
        self._sb_layout.setSpacing(8)

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(0, 0, 0, 0)
        brand_row.setSpacing(6)

        self._brand_title = QLabel("KotAWG")
        self._brand_title.setObjectName("AppTitle")
        brand_row.addWidget(self._brand_title, 1)

        self._sidebar_toggle_btn = QPushButton("")
        self._sidebar_toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._sidebar_toggle_btn.setFixedSize(34, 34)
        self._sidebar_toggle_btn.setIconSize(QSize(18, 18))
        self._sidebar_toggle_btn.setStyleSheet("QPushButton { padding: 0px; }")
        self._sidebar_toggle_btn.setToolTip(tr("sidebar_collapse"))
        self._sidebar_toggle_btn.clicked.connect(self._toggle_sidebar)
        brand_row.addWidget(self._sidebar_toggle_btn)

        self._sb_layout.addLayout(brand_row)

        self._brand_sub = QLabel("")
        self._brand_sub.hide()
        self._sb_layout.addSpacing(12)

        self._nav_buttons: list[QPushButton] = []
        self._nav_spec: list[tuple[str, str, str]] = self._build_nav_spec()
        for idx, (_icon, label, tip) in enumerate(self._nav_spec):
            btn = QPushButton(label)
            btn.setObjectName("NavButton")
            btn.setToolTip(tip)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            if idx == 3:
                btn.setIcon(self._make_about_icon())
                btn.setIconSize(QSize(18, 18))
            btn.clicked.connect(lambda _c=False, i=idx: self._switch_page(i))
            self._nav_buttons.append(btn)
            self._sb_layout.addWidget(btn)

        self._sb_layout.addStretch()

        self._lang_lbl = QLabel(tr("lang_label"))
        self._lang_lbl.setObjectName("MutedLabel")
        self._sb_layout.addWidget(self._lang_lbl)

        self._lang_combo = QComboBox()
        self._lang_combo.addItem("Русский", "ru")
        self._lang_combo.addItem("English", "en")
        for i in range(self._lang_combo.count()):
            if self._lang_combo.itemData(i) == self._config.language:
                self._lang_combo.setCurrentIndex(i)
                break
        self._lang_combo.currentIndexChanged.connect(self._on_language_changed)
        self._sb_layout.addWidget(self._lang_combo)

        self._theme_lbl = QLabel(tr("theme_label"))
        self._theme_lbl.setObjectName("MutedLabel")
        self._sb_layout.addWidget(self._theme_lbl)

        self._theme_combo = QComboBox()
        self._theme_combo.addItem(tr("theme_dark"), "dark")
        self._theme_combo.addItem(tr("theme_light"), "light")
        for i in range(self._theme_combo.count()):
            if self._theme_combo.itemData(i) == self._config.theme:
                self._theme_combo.setCurrentIndex(i)
                break
        self._theme_combo.currentIndexChanged.connect(self._on_theme_changed)
        self._sb_layout.addWidget(self._theme_combo)

        shell.addWidget(self._sidebar)

        # Stacked content pages (4 pages)
        self._stack = QStackedWidget()
        self._stack.setMinimumWidth(0)
        self._stack.setStyleSheet("QStackedWidget { background: transparent; }")
        self._dashboard_page = DashboardPage(self._palette)
        self._routing_page = RoutingPage(self._config, self._palette)
        self._diagnostics_page = DiagnosticsPage(self._config, self._palette)
        self._about_page = AboutPage(self._palette)

        self._stack.addWidget(self._dashboard_page)
        self._stack.addWidget(self._routing_page)
        self._stack.addWidget(self._diagnostics_page)
        self._stack.addWidget(self._about_page)
        shell.addWidget(self._stack, 1)

        # Wire signals
        self._dashboard_page.toggle_gateway_requested.connect(self._toggle_gateway)
        self._dashboard_page.mode_changed.connect(self._on_routing_mode_changed)
        self._dashboard_page.interface_changed.connect(self._on_interface_changed)
        self._dashboard_page.external_vpn_changed.connect(self._on_external_vpn_selection_changed)
        self._dashboard_page.refresh_adapters_requested.connect(
            lambda: self._refresh_environment_async(force_refresh=True)
        )
        self._dashboard_page.ping_requested.connect(self._on_ping_requested)
        self._dashboard_page.elevate_requested.connect(self._on_elevate_requested)
        self._dashboard_page.auto_mtu_toggled.connect(self._on_auto_mtu_toggled)
        self._dashboard_page.mtu_edited.connect(self._on_dashboard_mtu_edited)
        self._dashboard_page.mtu_changed.connect(self._on_dashboard_mtu_changed)
        self._dashboard_page.update_geodata_requested.connect(self._on_update_geodata_requested)
        self._dashboard_page.geodata_urls_changed.connect(self._on_geodata_urls_changed)
        self._dashboard_page.update_core_requested.connect(self._on_check_core_requested)
        self._dashboard_page.update_app_requested.connect(self._on_check_app_update_requested)
        self._dashboard_page.stats_period_changed.connect(self._refresh_traffic_stats_ui)
        self._dashboard_page.stats_reset_requested.connect(self._on_reset_traffic_stats)

        # Immediately hydrate saved MTU (or Auto MTU) and GeoData URLs on startup
        self._dashboard_page.set_auto_mtu_state(
            self._config.auto_mtu,
            self._compute_current_auto_mtu(),
            self._config.tun_mtu,
        )
        self._dashboard_page.set_geodata_urls(self._config.geoip_url, self._config.geosite_url)
        self._refresh_traffic_stats_ui()

        self._routing_page.mode_changed.connect(self._on_routing_mode_changed)
        self._routing_page.config_changed.connect(self._on_config_changed)
        self._routing_page.yaml_tab_opened.connect(self._refresh_routing_yaml_tab)
        self._diagnostics_page.preview_config_requested.connect(self._show_config_preview)
        self._diagnostics_page.log_recording_toggled.connect(self._on_log_recording_toggled)

        self._switch_page(0)
        self._apply_sidebar_layout(force=True)

    def _setup_tray(self) -> None:
        self._tray = KotAWGTray(self._palette, self)
        self._tray.open_requested.connect(self._restore_from_tray)
        self._tray.toggle_gateway_requested.connect(self._toggle_gateway)
        self._tray.quit_requested.connect(self._quit_cleanly)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self._tray.show()

    def _start_external_vpn_watcher(self) -> None:
        self._wake_worker: Optional[_MacWakeRecoveryWorker] = None
        self._sleep_watch_wall: float = time.time()
        self._sleep_watch_mono: float = time.monotonic()
        self._mac_sleep_watch_timer = QTimer(self)
        self._mac_sleep_watch_timer.setInterval(15000)
        self._mac_sleep_watch_timer.timeout.connect(self._on_mac_sleep_watch_tick)

        self._net_recovery_timer = QTimer(self)
        self._net_recovery_timer.setSingleShot(True)
        self._net_recovery_timer.timeout.connect(self._execute_network_recovery)
        self._vpn_watcher = ExternalVpnWatcher(
            preferred_name=self._config.external_vpn_adapter,
            interval_ms=3500,
            parent=self,
        )
        self._vpn_watcher.external_vpn_changed.connect(self._on_external_vpn_state_changed)
        self._vpn_watcher.network_recovered.connect(self._on_network_recovered)
        self._vpn_watcher.start()

    def _on_mac_sleep_watch_tick(self) -> None:
        now_wall = time.time()
        now_mono = time.monotonic()
        wall_dt = now_wall - self._sleep_watch_wall
        mono_dt = now_mono - self._sleep_watch_mono
        self._sleep_watch_wall = now_wall
        self._sleep_watch_mono = now_mono
        if self._engine.state != GatewayState.RUNNING:
            self._mac_sleep_watch_timer.stop()
            return
        if (wall_dt - mono_dt >= 4.0) or (wall_dt >= 28.0):
            self._on_network_recovered("sleep_wake")

    def _on_network_recovered(self, reason: str) -> None:
        self._refresh_environment_async(force_refresh=True)
        if self._engine.state != GatewayState.RUNNING:
            return
        if reason == "sleep_wake":
            if (sys.platform == "darwin" or sys.platform.startswith("linux")) and getattr(self._engine, "_using_daemon", False):
                if self._wake_worker is not None and self._wake_worker.isRunning():
                    return
                self._mac_sleep_watch_timer.stop()
                self._net_recovery_timer.stop()
                self._stop_telemetry_workers(blocking=False)
                _os_tag = "macOS" if sys.platform == "darwin" else "Linux"
                self._diagnostics_page.append_log(
                    "INFO",
                    f"Обнаружен выход из сна {_os_tag} — сбрасываю старый TUN/DNS и перезапускаю шлюз после восстановления сети и AmneziaVPN...",
                )
                self._set_ui_state(
                    GatewayState.STARTING,
                    "Выход из сна: восстановление сети и перезапуск шлюза...",
                )
                worker = _MacWakeRecoveryWorker(self._engine, self._config.selected_interface, self)
                worker.ready_to_restart.connect(self._on_mac_wake_ready)
                worker.finished.connect(worker.deleteLater)
                worker.finished.connect(lambda w=worker: self._clear_worker("_wake_worker", w))
                self._wake_worker = worker
                worker.start()
                return
            self._diagnostics_page.append_log(
                "INFO",
                "Обнаружен выход из спящего режима — восстанавливаю маршруты и DNS шлюза...",
            )
            self._net_recovery_timer.start(1600)
        else:
            self._diagnostics_page.append_log(
                "INFO",
                "Обнаружена смена физического сетевого адаптера/шлюза — обновляю маршруты...",
            )
            self._net_recovery_timer.start(500)

    def _on_mac_wake_ready(self, should_restart: bool) -> None:
        if should_restart:
            self._refresh_environment_async(force_refresh=True)
            self._start_gateway()

    def _execute_network_recovery(self) -> None:
        if self._engine.state == GatewayState.RUNNING:
            self._hot_reload_gateway()

    def _on_external_vpn_state_changed(self, adapter: Optional[NetworkAdapterInfo]) -> None:
        prev_dns = (
            self._detected_external_vpn.dns_servers[0]
            if (self._detected_external_vpn and self._detected_external_vpn.dns_servers)
            else ""
        )
        new_dns = adapter.dns_servers[0] if (adapter and adapter.dns_servers) else ""
        prev_key = (
            (
                self._detected_external_vpn.name,
                self._detected_external_vpn.ipv4,
                self._detected_external_vpn.gateway,
                self._detected_external_vpn.interface_index,
                prev_dns,
                self._detected_external_vpn.description,
            )
            if self._detected_external_vpn
            else None
        )
        new_key = (
            (adapter.name, adapter.ipv4, adapter.gateway, adapter.interface_index, new_dns, adapter.description)
            if adapter
            else None
        )
        prev_name = self._detected_external_vpn.name if self._detected_external_vpn else None
        new_name = adapter.name if adapter else None
        self._detected_external_vpn = adapter
        # Uses cache already warmed by ExternalVpnWatcher in background — instant UI update!
        self._refresh_environment_async(force_refresh=False)

        if new_name and new_key != prev_key:
            self._diagnostics_page.append_log(
                "INFO",
                f"Обнаружен внешний VPN-адаптер: {new_name} ({adapter.ipv4 if adapter else ''}, ifIndex={adapter.interface_index if adapter else -1}).",
            )
            if self._engine.state == GatewayState.RUNNING:
                self._hot_reload_gateway()
        elif prev_name and not new_name:
            self._diagnostics_page.append_log("WARNING", f"Внешний VPN-адаптер {prev_name} отключён.")
            if self._engine.state == GatewayState.RUNNING:
                self._diagnostics_page.append_log(
                    "INFO",
                    "Переключаю маршруты на прямой адаптер (RU) до повторного запуска VPN...",
                )
                self._hot_reload_gateway()

    def _on_routing_mode_changed(self, mode: RoutingMode) -> None:
        self._config.routing_mode = mode
        self._store.save(self._config)
        self._dashboard_page.set_routing_mode(mode)
        self._routing_page.set_routing_mode(mode)

        phys_name = self._engine.active_adapter.name if self._engine.active_adapter else self._config.selected_interface
        self._dashboard_page.refresh_stream_descriptions(self._config, phys_name, self._detected_external_vpn)
        self._dashboard_page.set_auto_mtu_state(
            self._config.auto_mtu,
            self._compute_current_auto_mtu(),
            self._config.tun_mtu,
        )
        self._diagnostics_page.append_log("INFO", f"Выбран режим маршрутизации: {mode.title_ru}")

        if self._engine.state == GatewayState.RUNNING:
            self._hot_reload_gateway()

    def _switch_page(self, index: int) -> None:
        self._stack.setCurrentIndex(index)
        for idx, btn in enumerate(self._nav_buttons):
            btn.setProperty("active", idx == index)
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        if index == 0:
            if self._last_snapshot is not None and self._engine.state == GatewayState.RUNNING:
                self._dashboard_page.update_telemetry(self._last_snapshot)
            self._refresh_traffic_stats_ui()
        self._sync_telemetry_power_mode()

    def _build_nav_spec(self) -> list[tuple[str, str, str]]:
        return [
            ("🏠", f"🏠  {tr('nav_home')}", tr("nav_home")),
            ("🧭", f"🧭  {tr('nav_routing')}", tr("nav_routing")),
            ("🩺", f"🩺  {tr('nav_diagnostics')}", tr("nav_diagnostics")),
            ("", f"  {tr('nav_about')}", tr("nav_about")),
        ]

    def _on_language_changed(self) -> None:
        lang = str(self._lang_combo.currentData() or "ru")
        self._config.language = lang
        set_language(lang)
        self._store.save(self._config)
        self._retranslate_ui()

    def _retranslate_ui(self) -> None:
        self._nav_spec = self._build_nav_spec()
        for idx, btn in enumerate(self._nav_buttons):
            icon_txt, full_label, tip = self._nav_spec[idx]
            btn.setText(icon_txt if self._sidebar_collapsed else full_label)
            btn.setToolTip(tip)
        self._lang_lbl.setText(tr("lang_label"))
        self._theme_lbl.setText(tr("theme_label"))
        self._theme_combo.blockSignals(True)
        self._theme_combo.setItemText(0, tr("theme_dark"))
        self._theme_combo.setItemText(1, tr("theme_light"))
        self._theme_combo.blockSignals(False)
        self._sidebar_toggle_btn.setToolTip(
            tr("sidebar_expand") if self._sidebar_collapsed else tr("sidebar_collapse")
        )
        self._tray.retranslate_ui()
        if hasattr(self._dashboard_page, "retranslate_ui"):
            self._dashboard_page.retranslate_ui()
        if hasattr(self._routing_page, "retranslate_ui"):
            self._routing_page.retranslate_ui()
        if hasattr(self._diagnostics_page, "retranslate_ui"):
            self._diagnostics_page.retranslate_ui()
        if hasattr(self._about_page, "retranslate_ui"):
            self._about_page.retranslate_ui()
        if self._cached_env:
            self._apply_environment_snapshot(self._cached_env)
        if self._engine.state == GatewayState.RUNNING:
            self._dashboard_page.set_gateway_state(GatewayState.RUNNING, self._format_running_detail())

    def _on_theme_changed(self) -> None:
        theme_pref = str(self._theme_combo.currentData() or "auto")
        self._config.theme = theme_pref
        self._store.save(self._config)
        self._apply_theme(theme_pref)

    def _apply_theme(self, theme_pref: str) -> None:
        self._palette = resolve_palette(theme_pref)
        app = QApplication.instance()
        if app is not None:
            app.setPalette(build_qt_palette(self._palette))
            app.setStyleSheet(build_stylesheet(self._palette))
        self._shell_widget.apply_theme(self._palette)
        self._tray.apply_theme(self._palette)
        self._dashboard_page.apply_theme(self._palette)
        self._routing_page.apply_theme(self._palette)
        self._diagnostics_page.apply_theme(self._palette)
        self._about_page.apply_theme(self._palette)
        self._update_sidebar_arrow_icon()

    def _refresh_environment_async(self, force_refresh: bool = False) -> None:
        """Refresh adapter & environment info in a background QThread so GUI NEVER freezes."""
        if self._env_worker is not None and self._env_worker.isRunning():
            return
        worker = EnvRefreshWorker(self._engine, self._config, force_refresh=force_refresh, parent=self)
        worker.env_ready.connect(self._apply_environment_snapshot)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_env_worker", w))
        self._env_worker = worker
        worker.start()

    def _apply_environment_snapshot(self, env: dict[str, object]) -> None:
        self._cached_env = env
        adapters: list[NetworkAdapterInfo] = env.get("physical_adapters") or []  # type: ignore[assignment]
        self._dashboard_page.update_environment(env, adapters, self._config)

        detected = env.get("physical_adapter")
        active_ext = env.get("active_external_vpn")
        self._detected_external_vpn = active_ext if isinstance(active_ext, NetworkAdapterInfo) else None

        phys_name = detected.name if isinstance(detected, NetworkAdapterInfo) else ""
        ext_name = self._detected_external_vpn.name if self._detected_external_vpn else ""
        ext_dns = self._detected_external_vpn.dns_servers if self._detected_external_vpn else []
        self._routing_page.set_runtime_context(
            physical_interface=phys_name,
            gateway_running=(self._engine.state == GatewayState.RUNNING),
            external_vpn_interface=ext_name,
            external_vpn_dns=ext_dns,
            has_geodata=bool(env.get("has_geodata", True)),
        )

        # Update Dashboard Mihomo core version & GeoIP/GeoSite status
        core_ver = str(env.get("core_version") or "—")
        core_path = str(env.get("core_binary_path") or "")
        self._dashboard_page.set_core_info(core_ver, core_path)

        geo_stat = env.get("geodata_status")
        if isinstance(geo_stat, dict) and not (self._geo_worker and self._geo_worker.isRunning()):
            self._dashboard_page.set_geodata_status(self._format_geodata_status(geo_stat), busy=False)

    @staticmethod
    def _format_geodata_status(geo_stat: dict[str, object]) -> str:
        en = get_language() == "en"
        gip = geo_stat.get("geoip") if isinstance(geo_stat.get("geoip"), dict) else {}
        gsite = geo_stat.get("geosite") if isinstance(geo_stat.get("geosite"), dict) else {}
        if gip.get("exists") and gsite.get("exists"):
            unit = "MB" if en else "МБ"
            upd = "upd." if en else "обн."
            return (
                f"geoip {gip.get('size_mb', 0.0):.1f} {unit} • "
                f"geosite {gsite.get('size_mb', 0.0):.1f} {unit} • "
                f"{upd} {gsite.get('updated_str', '')}"
            )
        missing = []
        if not gip.get("exists"):
            missing.append("geoip.dat")
        if not gsite.get("exists"):
            missing.append("geosite.dat")
        return (
            f"Missing: {', '.join(missing)} — click Update"
            if en
            else f"Не найдено: {', '.join(missing)} — нажмите «Обновить»"
        )

    def _compute_current_auto_mtu(self) -> int:
        phys_ad = self._engine.active_adapter or self._cached_env.get("physical_adapter")
        vpn_ad = self._engine.active_external_vpn or self._detected_external_vpn or self._cached_env.get("active_external_vpn")
        return compute_auto_mtu(
            routing_mode=self._config.routing_mode,
            physical_iface=phys_ad.name if isinstance(phys_ad, NetworkAdapterInfo) else "",
            external_vpn_iface=vpn_ad.name if isinstance(vpn_ad, NetworkAdapterInfo) else "",
            external_vpn_desc=vpn_ad.description if isinstance(vpn_ad, NetworkAdapterInfo) else "",
        )

    def _on_auto_mtu_toggled(self, enabled: bool) -> None:
        self._config.auto_mtu = bool(enabled)
        auto_val = self._compute_current_auto_mtu()
        self._dashboard_page.set_auto_mtu_state(self._config.auto_mtu, auto_val, self._config.tun_mtu)
        self._store.save(self._config)
        if self._config.auto_mtu:
            self._diagnostics_page.append_log(
                "INFO",
                f"Включена автоподстройка MTU (текущий расчёт: {auto_val} байт).",
            )
        else:
            self._diagnostics_page.append_log(
                "INFO",
                f"Автоподстройка MTU отключена — используется ручное значение MTU = {self._config.tun_mtu} байт.",
            )
        if self._engine.state == GatewayState.RUNNING:
            self._hot_reload_gateway()
        self._refresh_routing_yaml_tab()

    def _on_dashboard_mtu_edited(self, mtu: int) -> None:
        if self._config.auto_mtu:
            return
        # Keep in-memory MTU updated without hammering disk or hidden YAML editor on every keystroke
        self._config.tun_mtu = mtu
        self._config.tun_mtu_user_set = True

    def _on_dashboard_mtu_changed(self, mtu: int) -> None:
        if self._config.auto_mtu:
            return
        self._config.tun_mtu = mtu
        self._config.tun_mtu_user_set = True
        self._store.save(self._config)
        self._diagnostics_page.append_log("INFO", f"Установлен MTU (YAML tun.mtu) = {mtu} байт.")
        if self._engine.state == GatewayState.RUNNING:
            self._hot_reload_gateway()
        self._refresh_routing_yaml_tab()

    def _on_geodata_urls_changed(self, geoip_url: str, geosite_url: str) -> None:
        self._config.geoip_url = geoip_url
        self._config.geosite_url = geosite_url
        self._store.save(self._config)
        self._diagnostics_page.append_log(
            "INFO",
            f"Обновлены источники правил: geoip={geoip_url} | geosite={geosite_url}",
        )

    def _maybe_auto_update_geodata(self, force: bool = False) -> None:
        if self._geo_worker is not None and self._geo_worker.isRunning():
            return
        if not force:
            if time.time() - self._config.last_geo_check_ts < 24 * 3600:
                return
            cached_geo = self._cached_env.get("geodata_status")
            geo_stat = cached_geo if isinstance(cached_geo, dict) else get_geodata_status(self._engine.home_dir)
            geoip_path = str((geo_stat.get("geoip") or {}).get("path") or "")
            geosite_path = str((geo_stat.get("geosite") or {}).get("path") or "")
            if geoip_path and geosite_path:
                try:
                    oldest_mtime = min(Path(geoip_path).stat().st_mtime, Path(geosite_path).stat().st_mtime)
                    if time.time() - oldest_mtime < 24 * 3600:
                        self._config.last_geo_check_ts = time.time()
                        self._store.save(self._config)
                        return
                except OSError:
                    pass
        self._start_geodata_update(is_auto=True)

    def _on_update_geodata_requested(self) -> None:
        self._start_geodata_update(is_auto=False)

    def _start_geodata_update(self, is_auto: bool) -> None:
        if self._geo_worker is not None and self._geo_worker.isRunning():
            return
        self._geo_check_is_auto = is_auto
        self._dashboard_page.set_geodata_status("Скачивание GeoIP и GeoSite...", busy=True)
        self._diagnostics_page.append_log(
            "INFO",
            f"Запущено {'автоматическое ' if is_auto else ''}обновление GeoIP/GeoSite ({self._config.geoip_url})...",
        )
        worker = GeodataUpdateWorker(
            geoip_url=self._config.geoip_url,
            geosite_url=self._config.geosite_url,
            home_dir=self._engine.home_dir,
            parent=self,
        )
        worker.progress.connect(lambda msg: self._dashboard_page.set_geodata_status(msg, busy=True))
        worker.finished_update.connect(self._on_geodata_update_finished)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_geo_worker", w))
        self._geo_worker = worker
        worker.start()

    def _on_geodata_update_finished(self, ok: bool, message: str) -> None:
        is_auto = self._geo_check_is_auto
        self._geo_check_is_auto = False
        self._diagnostics_page.append_log("INFO" if ok else ("WARNING" if is_auto else "ERROR"), message)
        geo_stat = get_geodata_status(self._engine.home_dir)
        self._dashboard_page.set_geodata_status(self._format_geodata_status(geo_stat), busy=False)
        if ok:
            self._config.last_geo_check_ts = time.time()
            self._store.save(self._config)
            if self._engine.state == GatewayState.RUNNING:
                self._hot_reload_gateway()
        elif not is_auto:
            QMessageBox.warning(self, "Ошибка обновления GeoIP / GeoSite", message)

    def _maybe_auto_check_core(self, force: bool = False) -> None:
        if not force and (time.time() - self._config.last_core_check_ts < 24 * 3600):
            return
        if self._core_check_worker is not None and self._core_check_worker.isRunning():
            return
        local_ver = str(self._cached_env.get("core_version") or "")
        if not local_ver or local_ver in ("unknown", "—", "Не найден", "Неизвестно"):
            return
        self._core_check_is_auto = True
        worker = CoreCheckWorker(local_version=local_ver, check_github=True, parent=self)
        worker.finished_check.connect(self._on_core_check_finished)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_core_check_worker", w))
        self._core_check_worker = worker
        worker.start()

    def _on_check_core_requested(self) -> None:
        if self._core_check_worker is not None and self._core_check_worker.isRunning():
            return
        self._core_check_is_auto = False
        local_ver = str(self._cached_env.get("core_version") or "unknown")
        self._dashboard_page.set_core_status("Проверка последнего релиза Mihomo на GitHub...", busy=True)
        worker = CoreCheckWorker(local_version=local_ver, check_github=True, parent=self)
        worker.finished_check.connect(self._on_core_check_finished)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_core_check_worker", w))
        self._core_check_worker = worker
        worker.start()

    def _on_core_check_finished(self, ok: bool, local_ver: str, latest_ver: str, message: str) -> None:
        is_auto = self._core_check_is_auto
        self._core_check_is_auto = False
        if ok:
            self._config.last_core_check_ts = time.time()
            self._store.save(self._config)
        elif is_auto:
            return

        en = get_language() == "en"
        if not ok:
            self._dashboard_page.set_core_status(message, busy=False)
            self._diagnostics_page.append_log("WARNING", message)
            return

        def _pv(s: str) -> tuple[int, ...]:
            m = re.match(r"^[vV]?(\d+(?:\.\d+)*)", (s or "").strip())
            return tuple(int(p) for p in m.group(1).split(".")) if m else ()

        lv, tv = _pv(local_ver), _pv(latest_ver)
        has_update = bool(latest_ver) and (not lv or (tv and tv > lv) or (not tv and latest_ver.lstrip("v") != local_ver.lstrip("v")))

        if has_update:
            status_txt = (
                f"Update available: {latest_ver}" if en else f"Доступна новая версия: {latest_ver}"
            )
            self._dashboard_page.set_core_status(status_txt, busy=False)
            self._diagnostics_page.append_log("INFO", status_txt)
            if is_auto and not self.isVisible():
                if hasattr(self, "_tray") and self._tray is not None:
                    self._tray.showMessage(
                        "KotAWG",
                        status_txt,
                        QSystemTrayIcon.MessageIcon.Information,
                        4000,
                    )
                return
            title = "Mihomo Core Update" if en else "Обновление ядра Mihomo"
            text = (
                f"A new Mihomo core version is available: {local_ver} → {latest_ver}.\n\nUpdate now?"
                if en
                else f"Доступна новая версия ядра Mihomo: {local_ver} → {latest_ver}.\n\nОбновить ядро сейчас?"
            )
            reply = QMessageBox.question(
                self,
                title,
                text,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if reply == QMessageBox.StandardButton.Yes:
                self._on_update_core_requested()
        else:
            up_to_date_txt = "Up to date" if en else "Версия актуальна"
            self._dashboard_page.set_core_status(up_to_date_txt, busy=False)
            self._diagnostics_page.append_log("INFO", f"{up_to_date_txt} ({local_ver}).")

    def _clear_worker(self, attr: str, worker: QThread) -> None:
        if getattr(self, attr, None) is worker:
            setattr(self, attr, None)
        self._retiring_workers.discard(worker)

    def _on_update_core_requested(self) -> None:
        if self._core_dl_worker is not None and self._core_dl_worker.isRunning():
            return
        self._dashboard_page.set_core_status("Загрузка последнего релиза ядра Mihomo с GitHub...", busy=True)
        self._diagnostics_page.append_log("INFO", "Начата загрузка обновления ядра Mihomo с GitHub...")
        worker = CoreDownloadWorker(parent=self)
        worker.progress.connect(lambda msg: self._dashboard_page.set_core_status(msg, busy=True))
        worker.ready_to_install.connect(self._on_core_download_ready)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_core_dl_worker", w))
        self._core_dl_worker = worker
        worker.start()

    def _on_core_download_ready(self, ok: bool, tag: str, staged_path: str, message: str) -> None:
        if not ok or not staged_path:
            self._dashboard_page.set_core_status(message, busy=False)
            self._diagnostics_page.append_log("ERROR", message)
            QMessageBox.warning(self, "Обновление ядра Mihomo", message)
            return

        staged = Path(staged_path)
        was_running = self._engine.state in (GatewayState.RUNNING, GatewayState.STARTING)
        if was_running:
            self._pending_core_swap = (tag, staged, True)
            self._dashboard_page.set_core_status(
                f"Остановка шлюза для замены ядра на Mihomo {tag}...", busy=True
            )
            self._stop_gateway()
        else:
            self._finish_core_swap(tag, staged, restart_after=False)

    def _finish_core_swap(self, tag: str, staged_exe: Path, restart_after: bool) -> None:
        if self._core_install_worker is not None and self._core_install_worker.isRunning():
            return
        self._dashboard_page.set_core_status(f"Установка Mihomo {tag}...", busy=True)
        worker = CoreInstallWorker(
            self._engine, tag=tag, staged_exe=staged_exe, restart_after=restart_after, parent=self
        )
        worker.finished_install.connect(self._on_core_install_finished)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_core_install_worker", w))
        self._core_install_worker = worker
        worker.start()

    def _on_core_install_finished(
        self, ok: bool, tag: str, ver: str, path_or_err: str, restart_after: bool
    ) -> None:
        en = get_language() == "en"
        if ok:
            self._cached_env["core_version"] = ver
            self._cached_env["core_binary_path"] = path_or_err
            self._dashboard_page.set_core_info(ver, path_or_err)
            status_msg = "Up to date" if en else "Версия актуальна"
            self._dashboard_page.set_core_status(status_msg, busy=False)
            self._diagnostics_page.append_log(
                "INFO",
                f"Ядро Mihomo обновлено: {ver} ({path_or_err})",
            )
            if restart_after:
                self._start_gateway()
            QMessageBox.information(
                self,
                "Mihomo Core Updated" if en else "Ядро Mihomo обновлено",
                f"Installed version: {ver}." if en else f"Установлена версия {ver}.",
            )
        else:
            err = (
                f"Failed to replace mihomo: {path_or_err}"
                if en
                else f"Не удалось заменить бинарник mihomo: {path_or_err}"
            )
            self._dashboard_page.set_core_status(err, busy=False)
            self._diagnostics_page.append_log("ERROR", err)
            QMessageBox.critical(
                self,
                "Core Update Error" if en else "Ошибка замены ядра",
                err,
            )

    def _maybe_auto_check_app_update(self, force: bool = False) -> None:
        if not force and (time.time() - float(self._config.last_app_update_check_ts or 0.0) < APP_UPDATE_CHECK_INTERVAL_SEC):
            return
        if self._app_check_worker is not None and self._app_check_worker.isRunning():
            return
        if self._app_dl_worker is not None and self._app_dl_worker.isRunning():
            return
        self._app_check_is_auto = True
        worker = AppUpdateCheckWorker(current_version=APP_VERSION, manual=False, parent=self)
        worker.finished_check.connect(self._on_app_update_check_finished)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_app_check_worker", w))
        self._app_check_worker = worker
        worker.start()

    def _on_check_app_update_requested(self) -> None:
        if self._app_check_worker is not None and self._app_check_worker.isRunning():
            return
        if self._app_dl_worker is not None and self._app_dl_worker.isRunning():
            return
        en = get_language() == "en"
        self._app_check_is_auto = False
        self._dashboard_page.set_app_update_status(
            "Checking GitHub Releases..." if en else "Проверка релизов на GitHub...",
            busy=True,
        )
        worker = AppUpdateCheckWorker(current_version=APP_VERSION, manual=True, parent=self)
        worker.finished_check.connect(self._on_app_update_check_finished)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_app_check_worker", w))
        self._app_check_worker = worker
        worker.start()

    def _on_app_update_check_finished(
        self,
        ok: bool,
        has_update: bool,
        latest_tag: str,
        release_info: object,
        message: str,
    ) -> None:
        is_auto = self._app_check_is_auto
        self._app_check_is_auto = False
        if ok:
            self._config.last_app_update_check_ts = time.time()
            self._store.save(self._config)
        elif is_auto:
            return

        en = get_language() == "en"
        if not ok:
            self._dashboard_page.set_app_update_status(message, busy=False)
            self._diagnostics_page.append_log("WARNING", message)
            return

        rel = release_info if isinstance(release_info, AppReleaseInfo) else None
        self._latest_app_release = rel

        if has_update and rel is not None:
            status_txt = (
                f"Update available: {latest_tag}"
                if en
                else f"Доступно обновление: {latest_tag}"
            )
            self._dashboard_page.set_app_update_status(status_txt, busy=False)
            self._diagnostics_page.append_log("INFO", status_txt)
            if is_auto and self._config.dismissed_app_update_tag == latest_tag:
                return
            if is_auto and not self.isVisible():
                if hasattr(self, "_tray") and self._tray is not None:
                    self._tray.showMessage(
                        "KotAWG",
                        status_txt,
                        QSystemTrayIcon.MessageIcon.Information,
                        5000,
                    )
                return
            title = "KotAWG Update" if en else "Обновление KotAWG"
            text = (
                f"A new stable KotAWG release is available: v{APP_VERSION} → {latest_tag}.\n\n"
                "Download and install now? Your settings and routing lists will be preserved."
                if en
                else f"Доступен новый стабильный релиз KotAWG: v{APP_VERSION} → {latest_tag}.\n\n"
                "Скачать и установить обновление сейчас? Все ваши настройки и списки маршрутов сохранятся."
            )
            reply = QMessageBox.question(
                self,
                title,
                text,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if reply == QMessageBox.StandardButton.Yes:
                self._start_app_update_download(rel)
            elif is_auto:
                self._config.dismissed_app_update_tag = latest_tag
                self._store.save(self._config)
        else:
            up_to_date_txt = "Up to date" if en else "Версия актуальна"
            self._dashboard_page.set_app_update_status(up_to_date_txt, busy=False)
            self._diagnostics_page.append_log("INFO", f"KotAWG v{APP_VERSION}: {up_to_date_txt}.")

    def _start_app_update_download(self, rel: AppReleaseInfo) -> None:
        if self._app_dl_worker is not None and self._app_dl_worker.isRunning():
            return
        en = get_language() == "en"
        self._dashboard_page.set_app_update_status(
            f"Downloading KotAWG {rel.tag}..." if en else f"Загрузка KotAWG {rel.tag} с GitHub...",
            busy=True,
        )
        self._diagnostics_page.append_log("INFO", f"Начата загрузка обновления KotAWG {rel.tag}...")
        worker = AppUpdateDownloadWorker(rel, parent=self)
        worker.progress.connect(lambda msg: self._dashboard_page.set_app_update_status(msg, busy=True))
        worker.finished_download.connect(self._on_app_update_download_finished)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_app_dl_worker", w))
        self._app_dl_worker = worker
        worker.start()

    def _on_app_update_download_finished(self, ok: bool, installer_path: str, tag: str, message: str) -> None:
        en = get_language() == "en"
        if not ok or not installer_path:
            self._dashboard_page.set_app_update_status(message, busy=False)
            self._diagnostics_page.append_log("ERROR", message)
            QMessageBox.warning(
                self,
                "KotAWG Update" if en else "Обновление KotAWG",
                message,
            )
            return

        inst_path = Path(installer_path)
        if not inst_path.is_file():
            err = (
                f"Installer file not found: {inst_path}"
                if en
                else f"Файл установщика не найден: {inst_path}"
            )
            self._dashboard_page.set_app_update_status(err, busy=False)
            self._diagnostics_page.append_log("ERROR", err)
            QMessageBox.critical(self, "KotAWG Update" if en else "Обновление KotAWG", err)
            return

        self._dashboard_page.set_app_update_status(
            f"Launching installer {tag}..." if en else f"Запуск установщика KotAWG {tag}...",
            busy=True,
        )
        self._diagnostics_page.append_log("INFO", f"{message} Запускаю установщик...")
        try:
            self.shutdown_synchronously()
            launch_downloaded_installer(inst_path)
            self._force_quit = True
            QApplication.quit()
        except Exception as exc:
            err = (
                f"Failed to launch installer: {exc}\n\nFile saved at: {inst_path}"
                if en
                else f"Не удалось запустить установщик: {exc}\n\nФайл сохранён по пути: {inst_path}"
            )
            self._dashboard_page.set_app_update_status(err, busy=False)
            self._diagnostics_page.append_log("ERROR", err)
            QMessageBox.critical(self, "KotAWG Update" if en else "Обновление KotAWG", err)
            # Never leave a zombie UI after shutdown_synchronously() tore down watchers & timers
            self._force_quit = True
            QApplication.quit()

    def _on_interface_changed(self, iface_name: str) -> None:
        self._config.selected_interface = iface_name
        self._store.save(self._config)
        self._refresh_environment_async(force_refresh=False)
        if self._engine.state == GatewayState.RUNNING:
            self._hot_reload_gateway()

    def _on_external_vpn_selection_changed(self, vpn_name: str) -> None:
        self._config.external_vpn_adapter = vpn_name
        self._store.save(self._config)
        if self._vpn_watcher is not None:
            self._vpn_watcher.set_preferred_name(vpn_name)
        self._refresh_environment_async(force_refresh=False)
        if self._engine.state == GatewayState.RUNNING:
            self._hot_reload_gateway()

    def _has_tunnel_1_ready(self) -> bool:
        return self._engine.active_external_vpn is not None or self._detected_external_vpn is not None

    def _on_config_changed(self) -> None:
        self._store.save(self._config)
        if self._engine.state == GatewayState.RUNNING:
            self._hot_reload_gateway()

    def _on_elevate_requested(self) -> None:
        if self._release_instance_cb is not None:
            try:
                self._release_instance_cb()
            except Exception:
                pass
        if relaunch_as_admin():
            self._quit_cleanly()
        else:
            if self._reacquire_instance_cb is not None:
                try:
                    self._reacquire_instance_cb()
                except Exception:
                    pass
            QMessageBox.warning(
                self,
                "Права администратора",
                "Не удалось перезапустить приложение с правами администратора (UAC отменён).",
            )

    def _toggle_gateway(self) -> None:
        if self._wake_worker is not None and self._wake_worker.isRunning():
            self._wake_worker.cancel()
            self._user_stopped_manually = True
            self._set_ui_state(
                GatewayState.STOPPED,
                "Wake recovery cancelled." if get_language() == "en" else "Перезапуск после сна отменён.",
            )
            return
        # STOP ALWAYS WINS: never silently ignore a user's Stop click even if a reload/start is in flight!
        if self._engine.state in (GatewayState.RUNNING, GatewayState.STARTING):
            self._user_stopped_manually = True
            self._stop_gateway()
            return

        if self._action_worker is not None and self._action_worker.isRunning():
            return
        self._user_stopped_manually = False
        self._start_gateway()

    def _start_gateway(self) -> None:
        if self._action_worker is not None and self._action_worker.isRunning():
            return
        if self._stop_worker is not None and self._stop_worker.isRunning():
            return
        if self._config.routing_mode != RoutingMode.ALL_DIRECT:
            from network.amnezia_guard import is_amnezia_process_running

            if not is_amnezia_process_running(force_refresh=True):
                en = get_language() == "en"
                msg = (
                    "Launch AmneziaVPN — the gateway does not work without it."
                    if en
                    else "Запустите AmneziaVPN — без неё шлюз не работает."
                )
                self._diagnostics_page.append_log("WARNING", msg)
                self._set_ui_state(GatewayState.STOPPED, msg)
                QMessageBox.information(
                    self,
                    "AmneziaVPN Required" if en else "Требуется AmneziaVPN",
                    msg,
                )
                return
        if not self._config.auto_mtu:
            cur_mtu = self._dashboard_page.current_mtu()
            if cur_mtu != self._config.tun_mtu:
                self._config.tun_mtu = cur_mtu
                self._config.tun_mtu_user_set = True
        self._store.save(self._config)
        self._set_ui_state(GatewayState.STARTING, "Поднятие KotAWG и настройка перехвата маршрутов...")
        worker = GatewayActionWorker(self._engine, "start", copy.deepcopy(self._config), self)
        worker.finished_result.connect(self._on_action_finished)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_action_worker", w))
        self._action_worker = worker
        worker.start()

    def _stop_gateway(self) -> None:
        if self._wake_worker is not None and self._wake_worker.isRunning():
            self._wake_worker.cancel()
        if hasattr(self, "_mac_sleep_watch_timer"):
            self._mac_sleep_watch_timer.stop()
        if self._stop_worker is not None and self._stop_worker.isRunning():
            return
        self._reload_pending = False
        # Signal telemetry workers to stop asynchronously (NEVER call .wait(1500) on the GUI thread!)
        self._stop_telemetry_workers(blocking=False)
        self._set_ui_state(GatewayState.STOPPING, "Закрытие KotAWG и восстановление метрик AmneziaVPN...")
        worker = GatewayActionWorker(self._engine, "stop", None, self)
        worker.finished_result.connect(self._on_action_finished)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._clear_worker("_stop_worker", w))
        self._stop_worker = worker
        worker.start()

    def _on_action_worker_exited(self, worker: QThread) -> None:
        self._clear_worker("_action_worker", worker)
        if self._reload_pending and self._engine.state == GatewayState.RUNNING:
            self._reload_pending = False
            self._hot_reload_gateway()

    def _hot_reload_gateway(self) -> None:
        if self._engine.state != GatewayState.RUNNING:
            return
        if self._action_worker is not None and self._action_worker.isRunning():
            # Queue one coalesced catch-up reload so user edits are NEVER silently dropped
            self._reload_pending = True
            return
        self._reload_pending = False
        worker = GatewayActionWorker(self._engine, "reload", copy.deepcopy(self._config), self)
        worker.finished_result.connect(self._on_action_finished)
        worker.finished.connect(worker.deleteLater)
        worker.finished.connect(lambda w=worker: self._on_action_worker_exited(w))
        self._action_worker = worker
        worker.start()

    def _format_running_detail(self) -> str:
        from utils.i18n import get_language
        en = get_language() == "en"
        phys = self._engine.active_adapter.name if self._engine.active_adapter else ("Auto" if en else "Авто")
        ext = self._engine.active_external_vpn.name if self._engine.active_external_vpn else ""
        mode = self._config.routing_mode
        if mode == RoutingMode.ALL_DIRECT:
            return (
                f"Mode: All Direct (RU) • all traffic via {phys}"
                if en else
                f"Режим: Всё напрямую (RU) • весь трафик через {phys}"
            )
        if mode == RoutingMode.ALL_VPN:
            return (
                f"Mode: All via VPN • {ext or 'waiting for AmneziaVPN'}"
                if en else
                f"Режим: Всё через VPN • {ext or 'ожидание AmneziaVPN'}"
            )
        if ext:
            return (
                f"Mode: Split • RU → {phys}  |  Foreign → {ext}"
                if en else
                f"Режим: Разделение • RU → {phys}  |  Зарубежный → {ext}"
            )
        return (
            f"Mode: Split • {phys} (waiting for AmneziaVPN)"
            if en else
            f"Режим: Разделение • {phys} (ожидание запуска AmneziaVPN)"
        )

    def _on_action_finished(self, action: str, ok: bool, message: str) -> None:
        stopping_or_stopped = (
            self._engine.state in (GatewayState.STOPPING, GatewayState.STOPPED)
            or (self._stop_worker is not None and self._stop_worker.isRunning())
        )
        if action == "start":
            if stopping_or_stopped:
                if self._engine.state == GatewayState.STOPPED:
                    self._set_ui_state(GatewayState.STOPPED, "")
                return
            if ok:
                phys = self._engine.active_adapter.name if self._engine.active_adapter else ""
                ext = self._engine.active_external_vpn.name if self._engine.active_external_vpn else ""
                ext_dns = self._engine.active_external_vpn.dns_servers if self._engine.active_external_vpn else []
                self._set_ui_state(GatewayState.RUNNING, self._format_running_detail())
                self._dashboard_page.set_auto_mtu_state(
                    self._config.auto_mtu,
                    int(getattr(self._engine, "active_mtu", self._compute_current_auto_mtu())),
                    self._config.tun_mtu,
                )
                self._start_telemetry_workers()
                if (sys.platform == "darwin" or sys.platform.startswith("linux")) and hasattr(self, "_mac_sleep_watch_timer"):
                    self._sleep_watch_wall = time.time()
                    self._sleep_watch_mono = time.monotonic()
                    self._mac_sleep_watch_timer.start()
                self._routing_page.set_runtime_context(
                    phys,
                    True,
                    ext,
                    external_vpn_dns=ext_dns,
                    external_vpn_host_cidrs=getattr(self._engine, "_last_vpn_endpoint_cidrs", []),
                    has_geodata=bool(self._cached_env.get("has_geodata", True)),
                )
            else:
                if message.startswith("MACOS_HELPER_DISABLED:"):
                    clean_msg = message.split(":", 1)[1].strip()
                    self._set_ui_state(GatewayState.STOPPED, clean_msg.splitlines()[0])
                    en = get_language() == "en"
                    box = QMessageBox(self)
                    box.setIcon(QMessageBox.Icon.Warning)
                    box.setWindowTitle("KotAWG Service Disabled" if en else "Служба KotAWG отключена")
                    box.setText(
                        "KotAWG background service is disabled in macOS Settings.\n\n"
                        "Enable KotAWG in System Settings → General → Login Items & Extensions → "
                        "Allow in the Background, then click Start again."
                        if en
                        else clean_msg
                    )
                    open_btn = box.addButton(
                        "Open Login Items" if en else "Открыть Объекты входа",
                        QMessageBox.ButtonRole.AcceptRole,
                    )
                    box.addButton(QMessageBox.StandardButton.Close)
                    box.exec()
                    if box.clickedButton() is open_btn:
                        from PySide6.QtCore import QUrl
                        from PySide6.QtGui import QDesktopServices

                        QDesktopServices.openUrl(
                            QUrl("x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
                        )
                else:
                    self._set_ui_state(GatewayState.ERROR, message)
                    QMessageBox.critical(
                        self,
                        "Gateway Startup Error" if get_language() == "en" else "Ошибка запуска шлюза",
                        message,
                    )
        elif action == "stop":
            self._stop_telemetry_workers(blocking=False)
            en = get_language() == "en"
            os_lbl = (
                "macOS"
                if sys.platform == "darwin"
                else ("Linux" if sys.platform.startswith("linux") else "Windows")
            )
            if ok:
                stop_detail = (
                    f"Gateway stopped. KotAWG removed, {os_lbl} and AmneziaVPN routes restored."
                    if en
                    else f"Шлюз остановлен. KotAWG удалён, исходные маршруты {os_lbl} и AmneziaVPN восстановлены."
                )
            else:
                stop_detail = message or (
                    f"Gateway stopped with warnings — check {os_lbl} DNS settings."
                    if en
                    else f"Шлюз остановлен с предупреждением — проверьте настройки DNS {os_lbl}."
                )
            self._set_ui_state(GatewayState.STOPPED, stop_detail)
            if not ok:
                QMessageBox.warning(
                    self,
                    "Gateway Stop Warning" if en else "Предупреждение при остановке",
                    stop_detail,
                )
            if self._pending_core_swap is not None:
                tag, staged_exe, restart_after = self._pending_core_swap
                self._pending_core_swap = None
                self._finish_core_swap(tag, staged_exe, restart_after=restart_after)
            else:
                self._refresh_environment_async(force_refresh=True)
        elif action == "reload":
            if stopping_or_stopped:
                return
            if ok:
                phys = self._engine.active_adapter.name if self._engine.active_adapter else ""
                ext = self._engine.active_external_vpn.name if self._engine.active_external_vpn else ""
                ext_dns = self._engine.active_external_vpn.dns_servers if self._engine.active_external_vpn else []
                self._set_ui_state(GatewayState.RUNNING, self._format_running_detail())
                self._dashboard_page.set_auto_mtu_state(
                    self._config.auto_mtu,
                    int(getattr(self._engine, "active_mtu", self._compute_current_auto_mtu())),
                    self._config.tun_mtu,
                )
                self._routing_page.set_runtime_context(
                    phys,
                    True,
                    ext,
                    external_vpn_dns=ext_dns,
                    external_vpn_host_cidrs=getattr(self._engine, "_last_vpn_endpoint_cidrs", []),
                    has_geodata=bool(self._cached_env.get("has_geodata", True)),
                )
                self._refresh_routing_yaml_tab()
                if self._latency_worker:
                    self._latency_worker.update_tunnel_presence(has_t1=self._has_tunnel_1_ready(), has_t2=False)
            else:
                QMessageBox.warning(self, "Применение режима", message)

    def _set_ui_state(self, state: GatewayState, detail: str = "") -> None:
        self._dashboard_page.set_gateway_state(state, detail)
        self._tray.set_gateway_state(state)
        self.setWindowIcon(build_app_icon(active=(state == GatewayState.RUNNING)))

    def _is_dashboard_foreground(self) -> bool:
        app = QApplication.instance()
        app_active = (app is None) or (app.applicationState() == Qt.ApplicationState.ApplicationActive)
        return bool(
            app_active
            and self.isVisible()
            and self.isActiveWindow()
            and not self.isMinimized()
            and self._stack.currentWidget() is self._dashboard_page
        )

    def _on_app_state_changed(self, _state) -> None:
        self._sync_telemetry_power_mode()

    def _sync_telemetry_power_mode(self) -> None:
        fg = self._is_dashboard_foreground()
        if self._conn_worker is not None:
            self._conn_worker.set_background_mode(not fg)
        if fg and self._engine.state == GatewayState.RUNNING:
            self._refresh_traffic_stats_ui()

    def _start_log_worker(self) -> None:
        if self._engine.state != GatewayState.RUNNING or not self._diagnostics_page.logs_recording_enabled:
            return
        if self._log_worker is not None and self._log_worker.isRunning():
            return
        threading.Thread(
            target=self._engine.api_client.set_log_level,
            args=("info",),
            daemon=True,
        ).start()
        self._log_worker = CoreLogWorker(
            port=self._engine.active_api_port,
            secret=self._engine.api_secret,
            parent=self,
        )
        self._log_worker.log_received.connect(self._on_log_message)
        self._log_worker.start()

    def _stop_log_worker(self, blocking: bool = False) -> None:
        if self._log_worker is not None:
            w = self._log_worker
            self._log_worker = None
            if self._engine.state == GatewayState.RUNNING:
                threading.Thread(
                    target=self._engine.api_client.set_log_level,
                    args=("warning",),
                    daemon=True,
                ).start()
            try:
                w.log_received.disconnect()
            except Exception:
                pass
            w.stop()
            if blocking:
                w.wait(800)
            else:
                self._retiring_workers.add(w)
                w.finished.connect(w.deleteLater)
                w.finished.connect(lambda lw=w: self._retiring_workers.discard(lw))

    def _on_log_recording_toggled(self, recording: bool) -> None:
        if hasattr(self._engine, "set_log_recording"):
            self._engine.set_log_recording(recording)
        if recording:
            self._start_log_worker()
        else:
            self._stop_log_worker(blocking=False)

    def _start_telemetry_workers(self) -> None:
        # Non-blocking teardown of previous workers (never freeze GUI for up to 3s!)
        self._stop_telemetry_workers(blocking=False)
        active_port = self._engine.active_api_port

        self._conn_worker = ConnectionsTelemetryWorker(
            port=active_port,
            secret=self._engine.api_secret,
            background=not self._is_dashboard_foreground(),
            parent=self,
        )
        self._conn_worker.snapshot_ready.connect(self._on_telemetry_snapshot)
        self._conn_worker.controller_lost.connect(self._on_controller_lost)
        self._conn_worker.start()

        # Start WS /logs ONLY when user explicitly unpaused log recording (0% CPU when paused!)
        self._start_log_worker()

        self._latency_worker = LatencyProbeWorker(
            api_client=self._engine.api_client,
            has_t1=self._has_tunnel_1_ready(),
            has_t2=False,
            parent=self,
        )
        self._latency_worker.latencies_ready.connect(self._on_latencies_ready)
        self._latency_worker.start()

    def _on_telemetry_snapshot(self, snapshot: StreamTrafficSnapshot) -> None:
        self._last_snapshot = snapshot
        ru_rx = snapshot.rx_delta_bytes.get(StreamType.DIRECT, 0)
        ru_tx = snapshot.tx_delta_bytes.get(StreamType.DIRECT, 0)
        vpn_rx = snapshot.rx_delta_bytes.get(StreamType.TUNNEL_1, 0) + snapshot.rx_delta_bytes.get(StreamType.TUNNEL_2, 0)
        vpn_tx = snapshot.tx_delta_bytes.get(StreamType.TUNNEL_1, 0) + snapshot.tx_delta_bytes.get(StreamType.TUNNEL_2, 0)
        self._traffic_stats.record_delta(ru_rx, ru_tx, vpn_rx, vpn_tx)
        # Skip expensive Qt widget repaints while hidden in tray, minimized, behind another window, or viewing another page
        if self._is_dashboard_foreground():
            self._dashboard_page.update_telemetry(snapshot)
            self._refresh_traffic_stats_ui()

    def _refresh_traffic_stats_ui(self, _period: str = "") -> None:
        period = self._dashboard_page.get_selected_stats_period()
        ru_rx, ru_tx, vpn_rx, vpn_tx = self._traffic_stats.get_totals(period)  # type: ignore[arg-type]
        self._dashboard_page.update_traffic_stats(ru_rx, ru_tx, vpn_rx, vpn_tx)

    def _on_reset_traffic_stats(self, period: str) -> None:
        self._traffic_stats.reset(period=period)  # type: ignore[arg-type]
        self._refresh_traffic_stats_ui()

    def _on_latencies_ready(self, latencies: dict[StreamType, Optional[int]]) -> None:
        self._dashboard_page.update_latencies(latencies)
        if StreamType.DIRECT in latencies:
            direct_ms = latencies.get(StreamType.DIRECT)
            show_ks = (
                self._engine.state == GatewayState.RUNNING
                and self._engine.active_external_vpn is not None
                and direct_ms is None
            )
            self._dashboard_page.set_killswitch_warning(show_ks)

    def _stop_telemetry_workers(self, blocking: bool = False) -> None:
        if self._conn_worker is not None:
            try:
                self._conn_worker.snapshot_ready.disconnect()
            except Exception:
                pass
            try:
                self._conn_worker.controller_lost.disconnect()
            except Exception:
                pass
        self._stop_log_worker(blocking=blocking)
        if self._latency_worker is not None:
            try:
                self._latency_worker.latencies_ready.disconnect()
            except Exception:
                pass
        for worker in (self._conn_worker, self._latency_worker):
            if worker is not None:
                worker.stop()
                if blocking:
                    worker.wait(1500)
                else:
                    self._retiring_workers.add(worker)
                    worker.finished.connect(lambda w=worker: self._retiring_workers.discard(w))
                    worker.finished.connect(worker.deleteLater)
        self._conn_worker = None
        self._latency_worker = None

    def _on_ping_requested(self, stream: StreamType) -> None:
        if self._latency_worker is not None and self._engine.state == GatewayState.RUNNING:
            self._dashboard_page.set_stream_probing(stream)
            self._latency_worker.trigger_stream(stream)

    def _on_log_message(self, level: str, message: str) -> None:
        self._diagnostics_page.append_log(level, message)

    def _get_current_yaml_text(self) -> str:
        if self._engine.state == GatewayState.RUNNING and self._engine.last_config_result is not None:
            raw_yaml = self._engine.last_config_result.yaml_text
            raw_yaml = re.sub(r"(?m)^secret:\s*.*$", "secret: '<SESSION_SECRET>'", raw_yaml)
            raw_yaml = re.sub(r"(?m)^(\s*-\s*)['\"]?kotawg:[^\s'\"#]+['\"]?", r"\1kotawg:<SESSION_SECRET>", raw_yaml)
            return raw_yaml
        env = self._cached_env
        detected = env.get("physical_adapter")
        active_ext = env.get("active_external_vpn")
        phys_name = detected.name if isinstance(detected, NetworkAdapterInfo) else ""
        phys_dns = detected.dns_servers if isinstance(detected, NetworkAdapterInfo) else []
        phys_gw = detected.gateway if isinstance(detected, NetworkAdapterInfo) else ""
        ext_name = active_ext.name if isinstance(active_ext, NetworkAdapterInfo) else ""
        ext_dns = active_ext.dns_servers if isinstance(active_ext, NetworkAdapterInfo) else []
        gen = generate_mihomo_config(
            app_config=self._config,
            physical_interface=phys_name,
            api_secret="<SESSION_SECRET>",
            physical_dns=phys_dns,
            has_geodata=bool(env.get("has_geodata", True)),
            external_vpn_interface=ext_name,
            external_vpn_dns=ext_dns,
            physical_gateway=phys_gw,
            tun_mtu_override=self._compute_current_auto_mtu() if self._config.auto_mtu else self._config.tun_mtu,
        )
        return gen.yaml_text

    def _refresh_routing_yaml_tab(self) -> None:
        if getattr(self._routing_page, "_active_tab", 0) != 1:
            return
        self._routing_page.set_yaml_content(self._get_current_yaml_text())

    def _show_config_preview(self) -> None:
        dlg = ConfigPreviewDialog(self._get_current_yaml_text(), self)
        dlg.exec()

    @staticmethod
    def _make_chevron_icon(direction: str, color_hex: str) -> QIcon:
        """Draw a crisp, bold vector left/right arrow icon that never clips or depends on glyph fonts."""
        pm = QPixmap(20, 20)
        pm.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pm)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        pen = QPen(QColor(color_hex), 2.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        if direction == "left":
            # Crisp double-chevron / left arrow («)
            painter.drawLine(QPointF(13.5, 4.5), QPointF(7.5, 10.0))
            painter.drawLine(QPointF(7.5, 10.0), QPointF(13.5, 15.5))
            painter.drawLine(QPointF(8.5, 4.5), QPointF(2.5, 10.0))
            painter.drawLine(QPointF(2.5, 10.0), QPointF(8.5, 15.5))
        else:
            # Crisp double-chevron / right arrow (»)
            painter.drawLine(QPointF(6.5, 4.5), QPointF(12.5, 10.0))
            painter.drawLine(QPointF(12.5, 10.0), QPointF(6.5, 15.5))
            painter.drawLine(QPointF(11.5, 4.5), QPointF(17.5, 10.0))
            painter.drawLine(QPointF(17.5, 10.0), QPointF(11.5, 15.5))
        painter.end()
        return QIcon(pm)

    @staticmethod
    def _make_about_icon() -> QIcon:
        pm = QPixmap(20, 20)
        pm.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pm)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#3B82F6"))
        painter.drawRoundedRect(1, 1, 18, 18, 5.5, 5.5)
        painter.setBrush(QColor("#FFFFFF"))
        painter.drawEllipse(QPointF(10.0, 6.2), 1.35, 1.35)
        stem_pen = QPen(QColor("#FFFFFF"), 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(stem_pen)
        painter.drawLine(QPointF(10.0, 9.5), QPointF(10.0, 14.5))
        painter.end()
        return QIcon(pm)

    def _update_sidebar_arrow_icon(self) -> None:
        direction = "right" if self._sidebar_collapsed else "left"
        self._sidebar_toggle_btn.setIcon(self._make_chevron_icon(direction, self._palette.text_primary))

    def _toggle_sidebar(self) -> None:
        self._sidebar_collapsed = not self._sidebar_collapsed
        self._config.sidebar_collapsed = self._sidebar_collapsed
        self._store.save(self._config)
        self._apply_sidebar_layout(force=True)

    def _apply_sidebar_layout(self, force: bool = False) -> None:
        w = self.width()
        if w >= 960:
            mode = "wide"
        elif w >= 720:
            mode = "medium"
        else:
            mode = "compact"

        if not force and mode == self._sidebar_mode:
            return
        self._sidebar_mode = mode

        if self._sidebar_collapsed:
            self._sidebar.setFixedWidth(64)
            self._sb_layout.setContentsMargins(10, 16, 10, 16)
            self._brand_title.hide()
            self._brand_sub.hide()
            self._lang_lbl.hide()
            self._lang_combo.hide()
            self._theme_lbl.hide()
            self._theme_combo.hide()
            self._sidebar_toggle_btn.setToolTip(tr("sidebar_expand"))
            self._sidebar_toggle_btn.setFixedSize(40, 34)
            self._update_sidebar_arrow_icon()
            for idx, btn in enumerate(self._nav_buttons):
                icon_txt, _full, _tip = self._nav_spec[idx]
                btn.setText(icon_txt)
                btn.setStyleSheet("text-align: center; padding: 10px 0px; font-size: 18px;")
            return

        self._brand_title.show()
        self._brand_sub.hide()
        self._lang_lbl.show()
        self._lang_combo.show()
        self._theme_lbl.show()
        self._theme_combo.show()
        self._sidebar_toggle_btn.setToolTip(tr("sidebar_collapse"))
        self._sidebar_toggle_btn.setFixedSize(34, 34)
        self._update_sidebar_arrow_icon()
        for idx, btn in enumerate(self._nav_buttons):
            _icon, full_label, _tip = self._nav_spec[idx]
            btn.setText(full_label)

        if mode == "wide":
            self._sidebar.setFixedWidth(236)
            self._sb_layout.setContentsMargins(16, 18, 16, 18)
            for btn in self._nav_buttons:
                btn.setStyleSheet("")
        elif mode == "medium":
            self._sidebar.setFixedWidth(202)
            self._sb_layout.setContentsMargins(10, 16, 10, 14)
            for btn in self._nav_buttons:
                btn.setStyleSheet("padding: 10px 10px; font-size: 14px;")
        else:
            self._sidebar.setFixedWidth(178)
            self._sb_layout.setContentsMargins(8, 14, 8, 12)
            for btn in self._nav_buttons:
                btn.setStyleSheet("padding: 9px 8px; font-size: 13px;")

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        self._apply_sidebar_layout(force=False)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._sync_telemetry_power_mode()

    def hideEvent(self, event) -> None:
        super().hideEvent(event)
        self._sync_telemetry_power_mode()

    def changeEvent(self, event) -> None:
        super().changeEvent(event)
        if event.type() in (QEvent.Type.WindowStateChange, QEvent.Type.ActivationChange):
            self._sync_telemetry_power_mode()

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()
        self._sync_telemetry_power_mode()
        if self._stack.currentWidget() is self._dashboard_page:
            if self._last_snapshot is not None and self._engine.state == GatewayState.RUNNING:
                self._dashboard_page.update_telemetry(self._last_snapshot)
            self._refresh_traffic_stats_ui()

    def closeEvent(self, event: QCloseEvent) -> None:
        if not self._force_quit and self._engine.state == GatewayState.RUNNING and QSystemTrayIcon.isSystemTrayAvailable():
            event.ignore()
            self.hide()
            if not self._tray_notified:
                self._tray_notified = True
                self._tray.showMessage(
                    "KotAWG",
                    "KotAWG продолжает разделять RU и VPN трафик в фоне."
                    if get_language() == "ru"
                    else "KotAWG continues splitting RU and VPN traffic in the background.",
                    QSystemTrayIcon.MessageIcon.Information,
                    3000,
                )
            return

        self.shutdown_synchronously()
        event.accept()
        QApplication.quit()

    def shutdown_synchronously(self) -> None:
        if self._shutdown_done:
            return
        self._shutdown_done = True
        self._reload_pending = False
        app = QApplication.instance()
        if app is not None:
            try:
                app.applicationStateChanged.disconnect(self._on_app_state_changed)
            except Exception:
                pass
        # Stop all periodic & recovery timers immediately so nothing restarts during shutdown
        for timer_attr in (
            "_core_auto_check_timer",
            "_geo_auto_update_timer",
            "_app_auto_check_timer",
            "_net_recovery_timer",
            "_mac_sleep_watch_timer",
        ):
            t = getattr(self, timer_attr, None)
            if t is not None:
                try:
                    t.stop()
                except Exception:
                    pass
        # Cancel any in-flight engine startup/reload and unblock HTTP clients FIRST
        self._engine._stop_event.set()
        self._engine.api_client.close()
        vpn_watcher = self._vpn_watcher
        self._vpn_watcher = None
        if vpn_watcher is not None:
            vpn_watcher.stop()
            vpn_watcher.wait(1500)
        self._stop_telemetry_workers(blocking=True)
        if self._wake_worker is not None and self._wake_worker.isRunning():
            self._wake_worker.cancel()
        for w in (
            self._geo_worker,
            self._core_check_worker,
            self._core_dl_worker,
            self._app_check_worker,
            self._app_dl_worker,
        ):
            if w is not None and w.isRunning() and hasattr(w, "stop"):
                w.stop()
        route_w = getattr(self._routing_page, "_route_worker", None)
        all_workers = [
            vpn_watcher,
            self._env_worker,
            self._action_worker,
            self._stop_worker,
            self._wake_worker,
            self._core_check_worker,
            self._geo_worker,
            self._core_dl_worker,
            self._core_install_worker,
            self._app_check_worker,
            self._app_dl_worker,
            route_w,
            *list(self._retiring_workers),
        ]
        for w in all_workers:
            if w is not None and w.isRunning():
                w.requestInterruption()
        for w in all_workers:
            if w is not None and w.isRunning():
                if not w.wait(2500):
                    # Detach stubborn OS-blocked worker from MainWindow so Qt never aborts on ~QThread()
                    try:
                        w.setParent(None)
                        _DETACHED_SHUTDOWN_THREADS.append(w)
                    except Exception:
                        pass
        self._retiring_workers.clear()
        if self._engine.state in (GatewayState.RUNNING, GatewayState.STARTING, GatewayState.STOPPING):
            self._engine.stop()
        self._engine.api_client.close()
        self._traffic_stats.save(force=True)
        if not self._config.auto_mtu and self._dashboard_page.current_mtu() != self._config.tun_mtu:
            self._config.tun_mtu = self._dashboard_page.current_mtu()
            self._config.tun_mtu_user_set = True
        self._store.save(self._config)
        self._tray.hide()

    def _quit_cleanly(self) -> None:
        self._force_quit = True
        self.shutdown_synchronously()
        QApplication.quit()
