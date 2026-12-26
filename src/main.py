"""KotAWG entry point — Cross-platform (Windows, macOS & Linux) Single-TUN AmneziaVPN Split-Tunneling Gateway (v1.05)."""

from __future__ import annotations

import logging
import os
import signal
import sys

# Fast-path headless entry points for macOS/Linux privileged daemon / supervisor (zero Qt overhead)
if "--kotawg-daemon" in sys.argv:
    if sys.platform.startswith("linux"):
        from core.linux_privileged_supervisor import run_daemon
    else:
        from core.mac_privileged_supervisor import run_daemon

    raise SystemExit(run_daemon())

if "--kotawg-supervisor" in sys.argv:
    _idx = sys.argv.index("--kotawg-supervisor")
    if _idx + 1 < len(sys.argv):
        from core.mac_privileged_supervisor import run_supervisor

        raise SystemExit(run_supervisor(sys.argv[_idx + 1]))
    raise SystemExit(2)

if "--restore-routes" in sys.argv:
    from network.route_guard import remove_nrpt_dns_shield, restore_intercept_metrics

    restore_intercept_metrics()
    remove_nrpt_dns_shield()
    raise SystemExit(0)

from PySide6.QtCore import QEvent, QObject, QSocketNotifier, Qt
from PySide6.QtGui import QFont
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QAbstractSpinBox,
    QApplication,
    QComboBox,
    QDial,
    QMessageBox,
    QScrollArea,
    QSlider,
    QTabBar,
    QWidget,
)

from ui.main_window import MainWindow
from utils.i18n import tr
from utils.logger import setup_logging
from utils.privileges import SingleInstanceGuard
from version import APP_VERSION


class NoWheelControlFilter(QObject):
    """Global filter that prevents mouse wheel from accidentally changing combos/spinboxes/tabs while scrolling."""

    _BLOCKED_TYPES = (QComboBox, QAbstractSpinBox, QSlider, QDial, QTabBar)

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:
        if event.type() == QEvent.Type.Wheel and isinstance(obj, QWidget):
            target: QWidget | None = None
            if isinstance(obj, self._BLOCKED_TYPES):
                target = obj
            elif isinstance(obj.parentWidget(), self._BLOCKED_TYPES):
                target = obj.parentWidget()

            if target is not None:
                parent = target.parentWidget()
                while parent is not None:
                    if isinstance(parent, QScrollArea):
                        vbar = parent.verticalScrollBar()
                        if vbar is not None and vbar.isVisible():
                            delta_y = event.angleDelta().y()  # type: ignore[attr-defined]
                            if delta_y:
                                step = int(-delta_y / 120 * max(36, vbar.singleStep() * 2))
                                vbar.setValue(vbar.value() + step)
                        break
                    parent = parent.parentWidget()
                event.ignore()
                return True
        return super().eventFilter(obj, event)


def main() -> int:
    logger = setup_logging()
    logger.info("Starting KotAWG v%s...", APP_VERSION)

    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    if sys.platform == "darwin":
        base_family = "SF Pro Text"
    elif sys.platform.startswith("linux"):
        base_family = "Noto Sans"
    else:
        base_family = "Segoe UI Variable Text"
    app_font = QFont(base_family)
    app_font.setStyleHint(QFont.StyleHint.SansSerif)
    app_font.setPixelSize(14)
    app_font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias | QFont.StyleStrategy.PreferQuality)
    if sys.platform == "darwin":
        app_font.setHintingPreference(QFont.HintingPreference.PreferNoHinting)
    elif sys.platform.startswith("linux"):
        app_font.setHintingPreference(QFont.HintingPreference.PreferDefaultHinting)
    else:
        app_font.setHintingPreference(QFont.HintingPreference.PreferFullHinting)
    app.setFont(app_font)
    app.setApplicationName("KotAWG")
    app.setOrganizationName("KotAWG")
    if sys.platform.startswith("linux") and hasattr(app, "setDesktopFileName"):
        app.setDesktopFileName("kotawg")
    app.setQuitOnLastWindowClosed(False)

    wheel_filter = NoWheelControlFilter(app)
    app.installEventFilter(wheel_filter)

    ipc_name = (
        f"KotAWG_SingleInstance_UI_{os.getuid()}"
        if hasattr(os, "getuid")
        else "KotAWG_SingleInstance_UI"
    )

    guard = SingleInstanceGuard()
    if not guard.acquire():
        sock = QLocalSocket()
        sock.connectToServer(ipc_name)
        if sock.waitForConnected(600):
            sock.write(b"SHOW\n")
            sock.flush()
            sock.waitForBytesWritten(400)
            sock.disconnectFromServer()
            return 0
        QMessageBox.information(
            None,
            tr("already_running_title"),
            tr("already_running_body"),
        )
        return 0

    # Self-heal any orphaned routes or DNS shield left by a power loss / forced kill (Windows & macOS, non-blocking)
    def _startup_self_heal() -> None:
        try:
            from config_builder.generator import TUN_DEVICE_NAME
            from network.interface_detector import is_tun_adapter_present
            from network.route_guard import (
                has_pending_route_backup,
                remove_nrpt_dns_shield,
                restore_intercept_metrics,
            )

            if is_tun_adapter_present(TUN_DEVICE_NAME):
                return
            if has_pending_route_backup():
                logger.warning("Found orphaned route/DNS backup on startup — restoring clean routes...")
                if sys.platform == "darwin" and hasattr(os, "geteuid") and os.geteuid() != 0:
                    from core.mac_privileged_supervisor import call_helper_daemon, is_helper_daemon_available
                    from utils.logger import get_app_data_dir

                    if is_helper_daemon_available():
                        call_helper_daemon(
                            {"action": "STOP", "data_dir": str(get_app_data_dir())},
                            timeout=10.0,
                        )
                    else:
                        logger.warning("macOS helper daemon unavailable; non-root self-heal cannot modify DNS.")
                elif sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() != 0:
                    from core.linux_privileged_supervisor import call_helper_daemon, is_helper_daemon_available
                    from utils.logger import get_app_data_dir

                    if is_helper_daemon_available():
                        call_helper_daemon(
                            {"action": "STOP", "data_dir": str(get_app_data_dir())},
                            timeout=10.0,
                        )
                    else:
                        logger.warning("Linux helper daemon unavailable; non-root self-heal cannot modify routes/DNS.")
                else:
                    restore_intercept_metrics()
            else:
                remove_nrpt_dns_shield()
        except Exception as exc:
            logger.warning("Startup route/DNS recovery warning: %s", exc)

    import socket as _socket
    import threading

    threading.Thread(target=_startup_self_heal, name="StartupSelfHeal", daemon=True).start()

    ipc_server = QLocalServer(app)
    QLocalServer.removeServer(ipc_name)

    def _release_single_instance() -> None:
        try:
            ipc_server.close()
        except Exception:
            pass
        guard.release()

    def _reacquire_single_instance() -> None:
        guard.acquire()
        QLocalServer.removeServer(ipc_name)
        ipc_server.listen(ipc_name)

    window = MainWindow(
        release_instance_cb=_release_single_instance,
        reacquire_instance_cb=_reacquire_single_instance,
    )

    # Cross-platform single-instance activation: re-launching KotAWG brings the hidden/tray window to front.
    if ipc_server.listen(ipc_name):
        def _on_ipc_activate() -> None:
            while ipc_server.hasPendingConnections():
                client = ipc_server.nextPendingConnection()
                if client is None:
                    continue
                client.waitForReadyRead(150)
                client.readAll()
                client.disconnectFromServer()
                client.deleteLater()
                window._restore_from_tray()

        ipc_server.newConnection.connect(_on_ipc_activate)

    # Async-signal-safe termination bridge: signal handler writes 1 byte to a non-blocking socketpair,
    # and QSocketNotifier invokes graceful shutdown cleanly on the Qt GUI thread (zero deadlock risk).
    sig_r, sig_w = _socket.socketpair()
    sig_r.setblocking(False)
    sig_w.setblocking(False)

    def _on_signal_wakeup() -> None:
        try:
            sig_r.recv(64)
        except OSError:
            pass
        logger.info("Received termination signal — running graceful shutdown...")
        window.shutdown_synchronously()
        app.quit()

    sig_notifier = QSocketNotifier(sig_r.fileno(), QSocketNotifier.Type.Read, app)
    sig_notifier.activated.connect(_on_signal_wakeup)

    def _handle_signal(_signum, _frame) -> None:
        try:
            sig_w.send(b"\x01")
        except OSError:
            pass

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    app.aboutToQuit.connect(window.shutdown_synchronously)

    if "--minimized" in sys.argv:
        window.hide()
    else:
        window.show()

    exit_code = app.exec()
    window.shutdown_synchronously()
    try:
        ipc_server.close()
    except Exception:
        pass
    sig_notifier.setEnabled(False)
    for _sock in (sig_r, sig_w):
        try:
            _sock.close()
        except OSError:
            pass
    guard.release()
    logging.shutdown()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
