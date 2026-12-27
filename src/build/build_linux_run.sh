#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-/tmp/kotawg_linux_venv/bin/python}"
PYINSTALLER_BIN="${PYINSTALLER_BIN:-/tmp/kotawg_linux_venv/bin/pyinstaller}"
STAGE_DIR="/tmp/kotawg_linux_build"
DIST_OUT="$PROJECT_DIR/dist"
APP_VERSION="$(PYTHONPATH="$PROJECT_DIR" "$PYTHON_BIN" -c 'import version; print(version.APP_VERSION)')"
RUN_NAME="KotAWG_${APP_VERSION}_Linux_x64.run"

echo "==> [1/4] Generating Linux PNG icon..."
QT_QPA_PLATFORM=offscreen "$PYTHON_BIN" "$PROJECT_DIR/build/generate_icon_linux.py"

echo "==> [2/4] Building KotAWG (Linux x86_64 onedir) with PyInstaller..."
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/work" "$STAGE_DIR/dist" "$STAGE_DIR/pyi_cache" "$DIST_OUT"
export PYINSTALLER_CONFIG_DIR="$STAGE_DIR/pyi_cache"

"$PYINSTALLER_BIN" \
    --noconfirm \
    --clean \
    --workpath "$STAGE_DIR/work" \
    --distpath "$STAGE_DIR/dist" \
    "$PROJECT_DIR/build/kotawg_linux.spec"

APP_DIR="$STAGE_DIR/dist/KotAWG"
if [ ! -x "$APP_DIR/KotAWG" ]; then
    echo "ERROR: $APP_DIR/KotAWG was not created!" >&2
    exit 1
fi

echo "==> [3/4] Setting executable permissions and packing payload tarball..."
chmod +x "$APP_DIR/KotAWG"
if [ -f "$APP_DIR/_internal/assets/bin/mihomo" ]; then
    chmod +x "$APP_DIR/_internal/assets/bin/mihomo"
fi
if [ -f "$APP_DIR/assets/bin/mihomo" ]; then
    chmod +x "$APP_DIR/assets/bin/mihomo"
fi

PAYLOAD_TAR="$STAGE_DIR/kotawg_payload.tar.gz"
tar -czf "$PAYLOAD_TAR" -C "$STAGE_DIR/dist" KotAWG

echo "==> [4/4] Assembling universal self-extracting installer ($RUN_NAME)..."
STUB_FILE="$STAGE_DIR/installer_stub.sh"
cat > "$STUB_FILE" <<'STUBEOF'
#!/usr/bin/env bash
set -euo pipefail

APP_NAME="KotAWG"
APP_VERSION="__KOTAWG_APP_VERSION__"
INSTALL_DIR="/opt/KotAWG"
BIN_LINK="/usr/local/bin/kotawg"
SERVICE_NAME="kotawg-helper.service"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}"
DESKTOP_FILE="/usr/share/applications/kotawg.desktop"
ICON_TARGET="/usr/share/icons/hicolor/256x256/apps/kotawg.png"
UNINSTALL_SCRIPT="${INSTALL_DIR}/uninstall.sh"
PRIV_BIN_DIR="/var/lib/kotawg/bin"
SOCK_PATH="/run/kotawg_helper.sock"

SELF_PATH="$(readlink -f "$0" 2>/dev/null || echo "$0")"

_elevate_if_needed() {
    if [ "${EUID:-$(id -u)}" -eq 0 ]; then
        return 0
    fi
    echo "KotAWG ${APP_VERSION} requires administrator privileges once to install ${INSTALL_DIR} and ${SERVICE_NAME}."
    if [ ! -t 0 ] && command -v pkexec >/dev/null 2>&1 && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
        exec pkexec /bin/bash "$SELF_PATH" "$@"
    elif command -v sudo >/dev/null 2>&1; then
        exec sudo /bin/bash "$SELF_PATH" "$@"
    elif command -v pkexec >/dev/null 2>&1; then
        exec pkexec /bin/bash "$SELF_PATH" "$@"
    else
        echo "ERROR: Please run this installer as root (e.g. sudo bash \"$SELF_PATH\")." >&2
        exit 1
    fi
}

_do_uninstall() {
    echo "==> Uninstalling ${APP_NAME}..."
    pkill -x KotAWG 2>/dev/null || true
    for _ in $(seq 1 25); do
        pgrep -x KotAWG >/dev/null 2>&1 || break
        sleep 0.2
    done
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
        systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
    fi
    if [ -x "${INSTALL_DIR}/KotAWG" ]; then
        "${INSTALL_DIR}/KotAWG" --restore-routes 2>/dev/null || true
    fi
    rm -f "${SERVICE_FILE}" "${SOCK_PATH}" "${BIN_LINK}" "${DESKTOP_FILE}" "${ICON_TARGET}"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload 2>/dev/null || true
    fi
    rm -rf "${INSTALL_DIR}" /var/lib/kotawg
    update-desktop-database /usr/share/applications 2>/dev/null || true
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor 2>/dev/null || true
    echo "==> ${APP_NAME} has been cleanly removed."
    exit 0
}

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    echo "KotAWG ${APP_VERSION} Universal Linux x86_64 Installer"
    echo "Usage:"
    echo "  chmod +x $(basename "$0") && ./$(basename "$0")            Install or upgrade KotAWG"
    echo "  ./$(basename "$0") --clean                                 Clean install (wipe old binaries, cache, and user settings)"
    echo "  ./$(basename "$0") --uninstall                             Uninstall KotAWG"
    exit 0
fi

_elevate_if_needed "$@"

if [ "${1:-}" = "--uninstall" ]; then
    _do_uninstall
fi

CLEAN_INSTALL=0
if [ "${1:-}" = "--clean" ]; then
    CLEAN_INSTALL=1
fi

ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ] && [ "$ARCH" != "amd64" ]; then
    echo "ERROR: This installer is built for Linux x86_64 (detected: ${ARCH})." >&2
    exit 1
fi

echo "==> Installing ${APP_NAME} ${APP_VERSION} (Linux x86_64)..."

# Clean upgrade: stop previous GUI + helper daemon, restore routes, and remove old binaries
# (User settings in ~/.config/KotAWG are NEVER touched and are 100% preserved!)
if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
fi
pkill -x KotAWG 2>/dev/null || true
for _ in $(seq 1 25); do
    pgrep -x KotAWG >/dev/null 2>&1 || break
    sleep 0.2
done
if [ -x "${INSTALL_DIR}/KotAWG" ]; then
    "${INSTALL_DIR}/KotAWG" --restore-routes 2>/dev/null || true
fi
rm -f "${SOCK_PATH}"
if [ "${CLEAN_INSTALL}" -eq 1 ]; then
    echo "==> Clean install requested: removing previous binaries, /var/lib/kotawg, and user settings..."
    rm -rf "${INSTALL_DIR}" /var/lib/kotawg
    TARGET_USER="${SUDO_USER:-}"
    if [ -z "${TARGET_USER}" ] && [ -n "${PKEXEC_UID:-}" ]; then
        TARGET_USER="$(getent passwd "${PKEXEC_UID}" | cut -d: -f1 || true)"
    fi
    if [ -n "${TARGET_USER}" ]; then
        TARGET_HOME="$(getent passwd "${TARGET_USER}" | cut -d: -f6 || true)"
        if [ -n "${TARGET_HOME}" ] && [ -d "${TARGET_HOME}/.config/KotAWG" ]; then
            rm -rf "${TARGET_HOME}/.config/KotAWG"
        fi
    elif [ -d "${HOME:-/root}/.config/KotAWG" ]; then
        rm -rf "${HOME:-/root}/.config/KotAWG"
    fi
fi

TMP_EXTRACT="$(mktemp -d /tmp/kotawg_install.XXXXXX)"
trap 'rm -rf "$TMP_EXTRACT"' EXIT

ARCHIVE_LINE="$(awk '/^__KOTAWG_ARCHIVE_BELOW__$/ { print NR + 1; exit 0; }' "$SELF_PATH")"
if [ -z "$ARCHIVE_LINE" ]; then
    echo "ERROR: Corrupted installer archive (marker not found)." >&2
    exit 1
fi

tail -n +"$ARCHIVE_LINE" "$SELF_PATH" | tar -xzf - -C "$TMP_EXTRACT"
if [ ! -x "$TMP_EXTRACT/KotAWG/KotAWG" ]; then
    echo "ERROR: Extracted payload is missing KotAWG binary." >&2
    exit 1
fi

# Atomic-style swap into /opt/KotAWG
rm -rf "${INSTALL_DIR}.old"
if [ -d "${INSTALL_DIR}" ]; then
    mv "${INSTALL_DIR}" "${INSTALL_DIR}.old"
fi
mv "$TMP_EXTRACT/KotAWG" "${INSTALL_DIR}"
rm -rf "${INSTALL_DIR}.old"

chown -R root:root "${INSTALL_DIR}"
chmod 755 "${INSTALL_DIR}" "${INSTALL_DIR}/KotAWG"
if [ -f "${INSTALL_DIR}/_internal/assets/bin/mihomo" ]; then
    chmod 755 "${INSTALL_DIR}/_internal/assets/bin/mihomo"
fi

# Create root-protected directory for updated mihomo binaries & route backups
mkdir -p "${PRIV_BIN_DIR}"
chown -R root:root /var/lib/kotawg
chmod 755 /var/lib/kotawg "${PRIV_BIN_DIR}"

# Install CLI launcher symlink
ln -sf "${INSTALL_DIR}/KotAWG" "${BIN_LINK}"

# Install desktop icon & menu entry
mkdir -p "$(dirname "$ICON_TARGET")" "$(dirname "$DESKTOP_FILE")"
if [ -f "${INSTALL_DIR}/_internal/assets/icons/kotawg.png" ]; then
    install -m 644 "${INSTALL_DIR}/_internal/assets/icons/kotawg.png" "${ICON_TARGET}"
fi

cat > "${DESKTOP_FILE}" <<'DESKEOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=KotAWG
GenericName=VPN Split-Tunneling Gateway
Comment=AmneziaVPN Split-Tunneling Gateway (RU Direct + Foreign VPN)
Exec=/opt/KotAWG/KotAWG %U
Icon=kotawg
Terminal=false
Categories=Network;Utility;
StartupWMClass=KotAWG
StartupNotify=true
DESKEOF
chmod 644 "${DESKTOP_FILE}"

# Install standalone uninstaller
cat > "${UNINSTALL_SCRIPT}" <<'UNINSTEOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    exec sudo /bin/bash "$0" "$@"
fi
pkill -x KotAWG 2>/dev/null || true
for _ in $(seq 1 25); do
    pgrep -x KotAWG >/dev/null 2>&1 || break
    sleep 0.2
done
systemctl stop kotawg-helper.service 2>/dev/null || true
systemctl disable kotawg-helper.service 2>/dev/null || true
if [ -x /opt/KotAWG/KotAWG ]; then
    /opt/KotAWG/KotAWG --restore-routes 2>/dev/null || true
fi
rm -f /etc/systemd/system/kotawg-helper.service /run/kotawg_helper.sock \
      /usr/local/bin/kotawg /usr/share/applications/kotawg.desktop \
      /usr/share/icons/hicolor/256x256/apps/kotawg.png
systemctl daemon-reload 2>/dev/null || true
rm -rf /opt/KotAWG /var/lib/kotawg
update-desktop-database /usr/share/applications 2>/dev/null || true
gtk-update-icon-cache -f -t /usr/share/icons/hicolor 2>/dev/null || true
echo "KotAWG uninstalled cleanly."
UNINSTEOF
chmod 755 "${UNINSTALL_SCRIPT}"

# Install and start root systemd helper daemon (zero-password runtime)
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    cat > "${SERVICE_FILE}" <<'SVCEOF'
[Unit]
Description=KotAWG Privileged Network & TUN Helper Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/KotAWG/KotAWG --kotawg-daemon
Restart=always
RestartSec=2
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
SVCEOF
    chmod 644 "${SERVICE_FILE}"
    systemctl daemon-reload
    systemctl enable --now "${SERVICE_NAME}"
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if [ -S "${SOCK_PATH}" ]; then
            break
        fi
        sleep 0.3
    done
    if [ -S "${SOCK_PATH}" ]; then
        echo "==> Helper daemon active (${SOCK_PATH}) — KotAWG will run with zero password prompts."
    else
        echo "WARNING: ${SERVICE_NAME} started, waiting for socket; check: journalctl -u ${SERVICE_NAME}" >&2
    fi
else
    echo "NOTE: systemd not detected. You can launch KotAWG via: sudo /opt/KotAWG/KotAWG"
fi

update-desktop-database /usr/share/applications 2>/dev/null || true
gtk-update-icon-cache -f -t /usr/share/icons/hicolor 2>/dev/null || true

echo ""
echo "============================================================"
echo "  KotAWG ${APP_VERSION} installed successfully!"
echo "  Launch from your Applications menu or run: kotawg"
echo "  Uninstall anytime: sudo /opt/KotAWG/uninstall.sh"
echo "============================================================"
exit 0
__KOTAWG_ARCHIVE_BELOW__
STUBEOF

sed -i "s/__KOTAWG_APP_VERSION__/${APP_VERSION}/g" "$STUB_FILE"
OUT_RUN="$DIST_OUT/$RUN_NAME"
cat "$STUB_FILE" "$PAYLOAD_TAR" > "$OUT_RUN"
chmod +x "$OUT_RUN"

echo "==> Done! Universal Linux installer built:"
ls -lh "$OUT_RUN"
