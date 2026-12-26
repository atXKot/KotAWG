#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-/tmp/kotawg_mac_venv/bin/python}"
PYINSTALLER_BIN="${PYINSTALLER_BIN:-/tmp/kotawg_mac_venv/bin/pyinstaller}"
STAGE_DIR="/tmp/kotawg_mac_build"
DIST_OUT="$PROJECT_DIR/dist"
APP_VERSION="$(PYTHONPATH="$PROJECT_DIR" "$PYTHON_BIN" -c 'import version; print(version.APP_VERSION)')"
PKG_NAME="KotAWG_${APP_VERSION}_macOS_arm64.pkg"

echo "==> [1/5] Generating macOS .icns icon..."
QT_QPA_PLATFORM=offscreen "$PYTHON_BIN" "$PROJECT_DIR/build/generate_icon_mac.py"

echo "==> [2/5] Building KotAWG.app (Apple Silicon arm64) with PyInstaller..."
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/work" "$STAGE_DIR/dist" "$STAGE_DIR/pyi_cache" "$STAGE_DIR/pkgroot/Applications" "$DIST_OUT"
export PYINSTALLER_CONFIG_DIR="$STAGE_DIR/pyi_cache"

"$PYINSTALLER_BIN" \
    --noconfirm \
    --clean \
    --workpath "$STAGE_DIR/work" \
    --distpath "$STAGE_DIR/dist" \
    "$PROJECT_DIR/build/kotawg_macos.spec"

APP_BUNDLE="$STAGE_DIR/dist/KotAWG.app"
if [ ! -d "$APP_BUNDLE" ]; then
    echo "ERROR: KotAWG.app was not created!" >&2
    exit 1
fi

echo "==> [3/5] Ensuring executable permissions and ad-hoc signing for Apple Silicon..."
chmod +x "$APP_BUNDLE/Contents/MacOS/KotAWG"
if [ -f "$APP_BUNDLE/Contents/Frameworks/assets/bin/mihomo" ]; then
    chmod +x "$APP_BUNDLE/Contents/Frameworks/assets/bin/mihomo"
fi
if [ -f "$APP_BUNDLE/Contents/Resources/assets/bin/mihomo" ]; then
    chmod +x "$APP_BUNDLE/Contents/Resources/assets/bin/mihomo"
fi

/usr/bin/codesign --force --deep --sign - "$APP_BUNDLE"
/usr/bin/codesign --verify --deep --strict "$APP_BUNDLE"

echo "==> [4/5] Building macOS .pkg installer (arm64-only + LaunchDaemon helper)..."
ditto "$APP_BUNDLE" "$STAGE_DIR/pkgroot/Applications/KotAWG.app"

mkdir -p "$STAGE_DIR/scripts"
cat > "$STAGE_DIR/scripts/preinstall" <<'PREEOF'
#!/usr/bin/env bash
set -u

LOG_FILE="/var/log/kotawg_install.log"
exec >>"$LOG_FILE" 2>&1
echo "=== KotAWG preinstall (clean upgrade, preserving ~/Library/Application Support/KotAWG) $(date) ==="

APP_PATH="/Applications/KotAWG.app"
APP_BIN="${APP_PATH}/Contents/MacOS/KotAWG"

# Stop running KotAWG GUI cleanly and wait up to 5s before removing old app bundle
/usr/bin/pkill -x KotAWG 2>/dev/null || true
for _ in $(seq 1 25); do
    /usr/bin/pgrep -x KotAWG >/dev/null 2>&1 || break
    /bin/sleep 0.2
done

# Stop helper LaunchDaemon so routes & utun19 are released cleanly
/bin/launchctl bootout system/com.kotawg.helper 2>/dev/null || true
/bin/rm -f /var/run/kotawg_helper.sock

# Restore routes/DNS if old app exists, then remove old app bundle cleanly
if [ -x "$APP_BIN" ]; then
    "$APP_BIN" --restore-routes 2>/dev/null || true
fi
if [ -d "$APP_PATH" ]; then
    /bin/rm -rf "$APP_PATH"
fi
exit 0
PREEOF
chmod +x "$STAGE_DIR/scripts/preinstall"

cat > "$STAGE_DIR/scripts/postinstall" <<'POSTEOF'
#!/usr/bin/env bash
set -u

LOG_FILE="/var/log/kotawg_install.log"
exec >>"$LOG_FILE" 2>&1
echo "=== KotAWG postinstall $(date) ==="

PLIST_PATH="/Library/LaunchDaemons/com.kotawg.helper.plist"
APP_PATH="/Applications/KotAWG.app"
APP_BIN="${APP_PATH}/Contents/MacOS/KotAWG"

# Strip quarantine attributes so LaunchDaemon & app start cleanly
/usr/bin/xattr -dr com.apple.quarantine "$APP_PATH" 2>/dev/null || true

# Cleanly bootout previous helper and wait for launchd to finish teardown
/bin/launchctl bootout system/com.kotawg.helper 2>/dev/null || true
for _ in 1 2 3 4 5 6; do
    if ! /bin/launchctl print system/com.kotawg.helper >/dev/null 2>&1; then
        break
    fi
    /bin/sleep 0.5
done
/bin/rm -f /var/run/kotawg_helper.sock

cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.kotawg.helper</string>
    <key>ProgramArguments</key>
    <array>
        <string>${APP_BIN}</string>
        <string>--kotawg-daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/var/log/kotawg_helper.log</string>
    <key>StandardOutPath</key>
    <string>/var/log/kotawg_helper.log</string>
</dict>
</plist>
EOF

/usr/bin/xattr -d com.apple.quarantine "$PLIST_PATH" 2>/dev/null || true
/usr/sbin/chown root:wheel "$PLIST_PATH"
/bin/chmod 644 "$PLIST_PATH"

/bin/launchctl enable system/com.kotawg.helper 2>/dev/null || true

BOOTSTRAPPED=0
for attempt in 1 2 3; do
    echo "Bootstrapping com.kotawg.helper (attempt ${attempt})..."
    if /bin/launchctl bootstrap system "$PLIST_PATH"; then
        BOOTSTRAPPED=1
        break
    fi
    /bin/sleep 1
done

if [ "$BOOTSTRAPPED" -eq 0 ]; then
    echo "Fallback: launchctl load -w..."
    /bin/launchctl load -w "$PLIST_PATH" || true
fi

/bin/launchctl kickstart -kp system/com.kotawg.helper 2>/dev/null || true

for _ in 1 2 3 4 5 6; do
    if [ -S /var/run/kotawg_helper.sock ]; then
        echo "SUCCESS: /var/run/kotawg_helper.sock is active!"
        break
    fi
    /bin/sleep 0.5
done

exit 0
POSTEOF
chmod +x "$STAGE_DIR/scripts/postinstall"

/usr/bin/pkgbuild \
    --root "$STAGE_DIR/pkgroot" \
    --scripts "$STAGE_DIR/scripts" \
    --identifier "com.kotawg.gateway" \
    --version "$APP_VERSION" \
    --install-location "/" \
    "$STAGE_DIR/KotAWG-component.pkg"

cat > "$STAGE_DIR/distribution.xml" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>KotAWG ${APP_VERSION} (Apple Silicon)</title>
    <organization>com.kotawg</organization>
    <domains enable_localSystem="true" enable_anywhere="false" enable_currentUserHome="false"/>
    <options customize="never" require-scripts="false" hostArchitectures="arm64"/>
    <choices-outline>
        <line choice="default">
            <line choice="com.kotawg.gateway"/>
        </line>
    </choices-outline>
    <choice id="default"/>
    <choice id="com.kotawg.gateway" visible="false">
        <pkg-ref id="com.kotawg.gateway"/>
    </choice>
    <pkg-ref id="com.kotawg.gateway" version="${APP_VERSION}" onConclusion="none">KotAWG-component.pkg</pkg-ref>
</installer-gui-script>
EOF

/usr/bin/productbuild \
    --distribution "$STAGE_DIR/distribution.xml" \
    --package-path "$STAGE_DIR" \
    "$DIST_OUT/$PKG_NAME"

echo "==> [5/5] Build complete!"
ls -lh "$DIST_OUT/$PKG_NAME"
