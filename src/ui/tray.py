"""System tray controller for KotAWG with high-contrast themed menu, status feedback, and graceful exit."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QMenu, QSystemTrayIcon

from core.engine import GatewayState
from ui.theme import DARK_PALETTE, ThemePalette, build_app_icon
from utils.i18n import tr


class KotAWGTray(QSystemTrayIcon):
    """Windows system tray icon with one-click start/stop and clean shutdown."""

    open_requested = Signal()
    toggle_gateway_requested = Signal()
    quit_requested = Signal()

    def __init__(self, palette: ThemePalette = DARK_PALETTE, parent=None) -> None:
        super().__init__(build_app_icon(active=False), parent)
        self._state = GatewayState.STOPPED
        self._palette = palette

        self._menu = QMenu()
        self._status_action = QAction(tr("tray_stopped"), self._menu)
        self._status_action.setEnabled(False)
        self._menu.addAction(self._status_action)
        self._menu.addSeparator()

        self._toggle_action = QAction(tr("tray_start"), self._menu)
        self._toggle_action.triggered.connect(self.toggle_gateway_requested.emit)
        self._menu.addAction(self._toggle_action)

        self._menu.addSeparator()
        self._quit_action = QAction(tr("tray_quit"), self._menu)
        self._quit_action.triggered.connect(self.quit_requested.emit)
        self._menu.addAction(self._quit_action)

        self.apply_theme(palette)
        self.setContextMenu(self._menu)
        self.setToolTip(tr("tray_tip_stopped"))
        self.activated.connect(self._on_activated)

    def apply_theme(self, palette: ThemePalette) -> None:
        """Apply explicit high-contrast styling to the tray QMenu so text is always crisp and readable."""
        self._palette = palette
        if palette.name == "dark":
            bg = "#161922"
            fg = "#F8FAFC"
            muted = "#9BA5B8"
            border = "#32384A"
            hover_bg = "#2A241E"
            hover_fg = "#FF9F43"
            sep = "#2A3040"
        else:
            bg = "#FFFFFF"
            fg = "#111622"
            muted = "#5C677D"
            border = "#CBD5E1"
            hover_bg = "#FFF1E6"
            hover_fg = "#C2410C"
            sep = "#E2E8F0"

        self._menu.setStyleSheet(
            f"""
            QMenu {{
                background-color: {bg};
                color: {fg};
                border: 1px solid {border};
                border-radius: 8px;
                padding: 6px 4px;
                font-family: "SF Pro Text", "Helvetica Neue", "Segoe UI", sans-serif;
                font-size: 14px;
            }}
            QMenu::item {{
                background-color: transparent;
                color: {fg};
                padding: 8px 20px;
                border-radius: 6px;
                margin: 1px 4px;
            }}
            QMenu::item:selected {{
                background-color: {hover_bg};
                color: {hover_fg};
            }}
            QMenu::item:disabled {{
                color: {muted};
                font-weight: 600;
            }}
            QMenu::separator {{
                height: 1px;
                background: {sep};
                margin: 5px 10px;
            }}
            """
        )

    def _on_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.open_requested.emit()

    def set_gateway_state(self, state: GatewayState) -> None:
        self._state = state
        is_running = state == GatewayState.RUNNING
        self.setIcon(build_app_icon(active=is_running))
        self.retranslate_ui()

    def retranslate_ui(self) -> None:
        state = self._state
        self._quit_action.setText(tr("tray_quit"))
        if state == GatewayState.RUNNING:
            self._status_action.setText(tr("tray_active"))
            self._toggle_action.setText(tr("tray_stop"))
            self._toggle_action.setEnabled(True)
            self.setToolTip(tr("tray_tip_active"))
        elif state == GatewayState.STARTING:
            self._status_action.setText(tr("tray_starting"))
            self._toggle_action.setText(tr("status_starting"))
            self._toggle_action.setEnabled(False)
            self.setToolTip(tr("tray_tip_starting"))
        elif state == GatewayState.STOPPING:
            self._status_action.setText(tr("tray_stopping"))
            self._toggle_action.setText(tr("status_stopping"))
            self._toggle_action.setEnabled(False)
            self.setToolTip(tr("tray_tip_stopping"))
        else:
            self._status_action.setText(tr("tray_stopped"))
            self._toggle_action.setText(tr("tray_start"))
            self._toggle_action.setEnabled(True)
            self.setToolTip(tr("tray_tip_stopped"))
