<#
.SYNOPSIS
    End-to-end builder for KotAWG_Setup.exe (Windows 11 Installer).
    1. Downloads mihomo.exe, wintun.dll, geoip.dat, geosite.dat (if missing)
    2. Sets up local Python venv & installs dependencies
    3. Generates netgate.ico & runs unit tests
    4. Builds dist\KotAWG\KotAWG.exe (PyInstaller onedir with UAC manifest)
    5. Compiles dist\KotAWG_Setup.exe via Inno Setup 6
#>
param(
    [switch]$SkipDownload,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $ProjectRoot

Write-Host "===============================================" -ForegroundColor Cyan
Write-Host "  KotAWG Windows 11 Installer Builder" -ForegroundColor Cyan
Write-Host "===============================================" -ForegroundColor Cyan

# Step 1: Download Mihomo + Wintun + Geodata
if (-not $SkipDownload) {
    & (Join-Path $ProjectRoot "build\download_assets.ps1")
}

# Step 2: Select best available Python and keep temp venv/workpath in %TEMP% (avoids Google Drive sync overhead)
$pyLauncher = Get-Command py -ErrorAction SilentlyContinue
$buildCacheDir = Join-Path $env:TEMP "KotAWGBuild"
$venvDir = Join-Path $buildCacheDir "venv"
$workDir = Join-Path $buildCacheDir "pyinstaller_work"
$venvPython = Join-Path $venvDir "Scripts\python.exe"
New-Item -ItemType Directory -Force -Path $buildCacheDir | Out-Null

if (-not (Test-Path $venvPython)) {
    Write-Host "`n[Сборка] Создание виртуального окружения Python в $venvDir..." -ForegroundColor Yellow
    $created = $false
    foreach ($ver in @("-3.13", "-3.12", "-3.14", "-3.11")) {
        if ($pyLauncher) {
            try {
                & py $ver -m venv $venvDir 2>$null
                if ($LASTEXITCODE -eq 0 -and (Test-Path $venvPython)) {
                    Write-Host "         Используется Python $ver" -ForegroundColor Green
                    $created = $true
                    break
                }
            } catch {}
        }
    }
    if (-not $created) {
        python -m venv $venvDir
    }
}

Write-Host "`n[Сборка] Установка зависимостей (PySide6, PyYAML, PyInstaller...)..." -ForegroundColor Yellow
& $venvPython -m pip install --upgrade pip
& $venvPython -m pip install -r requirements.txt

# Step 3: Compile-check all Python modules & run unit tests
Write-Host "`n[Сборка] Проверка синтаксиса Python..." -ForegroundColor Yellow
& $venvPython -m compileall -q main.py config_builder core network ui utils tests
if ($LASTEXITCODE -ne 0) {
    throw "Ошибка синтаксиса в Python-файлах!"
}

if (-not $SkipTests) {
    Write-Host "`n[Сборка] Запуск юнит-тестов..." -ForegroundColor Yellow
    & $venvPython -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) {
        throw "Юнит-тесты завершились с ошибкой!"
    }
}

# Step 4: Generate crisp .ico icon
Write-Host "`n[Сборка] Генерация иконки kotawg.ico..." -ForegroundColor Yellow
& $venvPython (Join-Path $ProjectRoot "build\generate_icon.py")

# Step 5: Build PyInstaller onedir bundle (dist in %TEMP% first, then Inno Setup packs straight into project dist\)
$distDir = Join-Path $buildCacheDir "dist"
Write-Host "`n[Сборка] Сборка KotAWG.exe (PyInstaller + UAC manifest)..." -ForegroundColor Yellow
& $venvPython -m PyInstaller --clean --noconfirm --workpath $workDir --distpath $distDir (Join-Path $ProjectRoot "build\netgate_onedir.spec")
if ($LASTEXITCODE -ne 0) {
    throw "Ошибка сборки PyInstaller!"
}

# Step 6: Locate or install Inno Setup 6
$isccCandidates = @(
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe",
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $iscc) {
    $cmd = Get-Command iscc -ErrorAction SilentlyContinue
    if ($cmd) { $iscc = $cmd.Source }
}

if (-not $iscc) {
    Write-Host "`n[Сборка] Inno Setup 6 не найден — установка через winget..." -ForegroundColor Yellow
    winget install --id JRSoftware.InnoSetup -e --accept-package-agreements --accept-source-agreements --silent
    $iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}

if (-not $iscc) {
    throw "Не удалось найти ISCC.exe (Inno Setup 6). Установите Inno Setup 6 вручную: https://jrsoftware.org/isdl.php"
}

Write-Host "`n[Сборка] Компиляция установочника..." -ForegroundColor Green
$appVersion = (& $venvPython -c "import version; print(version.APP_VERSION)").Trim()
$appVersionQuad = (& $venvPython -c "import version; print(version.APP_VERSION_QUAD)").Trim()
if (-not $appVersion) { $appVersion = "1.05" }
if (-not $appVersionQuad) { $appVersionQuad = "1.0.5.0" }
Write-Host "         Версия KotAWG из version.py: $appVersion ($appVersionQuad)" -ForegroundColor Cyan
& $iscc "/DSourceDistDir=$distDir\KotAWG" "/DMyAppVersion=$appVersion" "/DMyAppVersionQuad=$appVersionQuad" (Join-Path $ProjectRoot "build\installer.iss")
if ($LASTEXITCODE -ne 0) {
    throw "Ошибка компиляции Inno Setup!"
}

$setupExe = Join-Path (Join-Path $ProjectRoot "dist") "KotAWG_${appVersion}_Windows_x64.exe"
if (-not (Test-Path $setupExe)) {
    throw "Установочник $setupExe не был создан."
}
$setupItem = Get-Item $setupExe
$setupAlias = Join-Path (Join-Path $ProjectRoot "dist") "KotAWG_Setup.exe"
Copy-Item -Force $setupExe $setupAlias

$sizeMb = [math]::Round($setupItem.Length / 1MB, 1)
Write-Host "`n===============================================" -ForegroundColor Green
Write-Host "  УСТАНОВОЧНИК ГОТОВ: $setupExe ($sizeMb МБ)" -ForegroundColor Green
Write-Host "  КОПИЯ SETUP:        $setupAlias" -ForegroundColor Green
Write-Host "===============================================" -ForegroundColor Green
