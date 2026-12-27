# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for KotAWG macOS Apple Silicon (arm64) .app bundle."""

import sys
from pathlib import Path

ROOT = Path(SPECPATH).parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from version import APP_VERSION
BIN_DIR = ROOT / "assets" / "bin"
GEO_DIR = ROOT / "assets" / "geodata"
ICON_PATH = ROOT / "assets" / "icons" / "kotawg.icns"

datas = []
binaries = []

mihomo_bin = BIN_DIR / "mihomo"
if mihomo_bin.is_file():
    binaries.append((str(mihomo_bin), "assets/bin"))

for geo_name in ("geoip.dat", "geosite.dat"):
    candidate = GEO_DIR / geo_name
    if candidate.is_file():
        datas.append((str(candidate), "assets/geodata"))

qr_asset = ROOT / "assets" / "tips_qr.png"
if qr_asset.is_file():
    datas.append((str(qr_asset), "assets"))

a = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=[
        "yaml",
        "websocket",
        "psutil",
        "requests",
        "core.app_updater",
        "core.mac_privileged_supervisor",
        "network.amnezia_guard",
        "network.mtu_helper",
        "version",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "tkinter",
        "matplotlib",
        "numpy",
        "scipy",
        "PIL",
        "PySide6.QtWebEngine",
        "PySide6.QtWebEngineCore",
        "PySide6.QtWebEngineWidgets",
        "PySide6.QtWebEngineQuick",
        "PySide6.QtPdf",
        "PySide6.QtPdfWidgets",
        "PySide6.Qt3DCore",
        "PySide6.Qt3DRender",
        "PySide6.Qt3DInput",
        "PySide6.Qt3DLogic",
        "PySide6.Qt3DExtras",
        "PySide6.Qt3DAnimation",
        "PySide6.QtMultimedia",
        "PySide6.QtMultimediaWidgets",
        "PySide6.QtQml",
        "PySide6.QtQuick",
        "PySide6.QtQuickWidgets",
        "PySide6.QtQuick3D",
        "PySide6.QtBluetooth",
        "PySide6.QtNfc",
        "PySide6.QtPositioning",
        "PySide6.QtLocation",
        "PySide6.QtSensors",
        "PySide6.QtSerialPort",
        "PySide6.QtSql",
        "PySide6.QtTest",
        "PySide6.QtCharts",
        "PySide6.QtDataVisualization",
        "PySide6.QtGraphs",
        "PySide6.QtWebSockets",
        "PySide6.QtWebChannel",
        "PySide6.QtScxml",
        "PySide6.QtStateMachine",
        "PySide6.QtRemoteObjects",
        "PySide6.QtTextToSpeech",
        "PySide6.QtSpatialAudio",
        "PySide6.QtHttpServer",
    ],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="KotAWG",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    target_arch="arm64",
    icon=str(ICON_PATH) if ICON_PATH.is_file() else None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="KotAWG",
)

app = BUNDLE(
    coll,
    name="KotAWG.app",
    icon=str(ICON_PATH) if ICON_PATH.is_file() else None,
    bundle_identifier="com.kotawg.gateway",
    version=APP_VERSION,
    info_plist={
        "CFBundleName": "KotAWG",
        "CFBundleDisplayName": "KotAWG",
        "CFBundleIdentifier": "com.kotawg.gateway",
        "CFBundleShortVersionString": APP_VERSION,
        "CFBundleVersion": APP_VERSION,
        "LSMinimumSystemVersion": "12.0",
        "NSHighResolutionCapable": True,
        "LSApplicationCategoryType": "public.app-category.utilities",
        "LSArchitecturePriority": ["arm64"],
    },
)
