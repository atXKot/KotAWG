<#
.SYNOPSIS
    Builds standalone KotAWG.exe for Windows 11 with UAC Administrator manifest.
.PARAMETER Engine
    Packager to use: 'pyinstaller' (default, fast) or 'nuitka' (native C compilation).
.EXAMPLE
    .\build\build_exe.ps1
    .\build\build_exe.ps1 -Engine nuitka
#>
param(
    [ValidateSet("pyinstaller", "nuitka")]
    [string]$Engine = "pyinstaller"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $ProjectRoot

Write-Host "=== KotAWG Windows 11 Build Script ($Engine) ===" -ForegroundColor Cyan

# 1. Check required Mihomo assets
$mihomoPath = Join-Path $ProjectRoot "assets\bin\mihomo.exe"
$wintunPath = Join-Path $ProjectRoot "assets\bin\wintun.dll"
$geoipPath  = Join-Path $ProjectRoot "assets\geodata\geoip.dat"
$geositePath = Join-Path $ProjectRoot "assets\geodata\geosite.dat"

if (-not (Test-Path $mihomoPath)) {
    Write-Warning "assets\bin\mihomo.exe не найден! Еxe соберётся, но для запуска шлюза положите mihomo.exe и wintun.dll рядом в assets\bin\."
}
if (-not (Test-Path $wintunPath)) {
    Write-Warning "assets\bin\wintun.dll не найден! Скачайте amd64/wintun.dll с https://www.wintun.net/ и поместите в assets\bin\."
}
if (-not (Test-Path $geoipPath) -or -not (Test-Path $geositePath)) {
    Write-Warning "assets\geodata\geoip.dat или geosite.dat не найдены (RU-пресет будет работать по плоским спискам без GEOSITE/GEOIP)."
}

# 2. Ensure dependencies
Write-Host "Проверка зависимостей Python..." -ForegroundColor Yellow
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

if ($Engine -eq "pyinstaller") {
    Write-Host "Сборка автономного KotAWG.exe через PyInstaller..." -ForegroundColor Green
    python -m PyInstaller --clean --noconfirm "build\netgate.spec"
    $outputExe = Join-Path $ProjectRoot "dist\KotAWG.exe"
    Write-Host "`nГотово! Автономный файл: $outputExe" -ForegroundColor Green
}
else {
    Write-Host "Установка и сборка через Nuitka (один .exe с UAC)..." -ForegroundColor Green
    python -m pip install nuitka ordered-set zstandard

    $nuitkaArgs = @(
        "-m", "nuitka",
        "--standalone",
        "--onefile",
        "--windows-console-mode=disable",
        "--windows-uac-admin",
        "--enable-plugin=pyside6",
        "--output-dir=dist",
        "--output-filename=KotAWG.exe",
        "--include-data-dir=assets=assets",
        "main.py"
    )
    python @nuitkaArgs
    Write-Host "`nГотово! Автономный файл: $(Join-Path $ProjectRoot 'dist\KotAWG.exe')" -ForegroundColor Green
}
