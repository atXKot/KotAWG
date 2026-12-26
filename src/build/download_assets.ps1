<#
.SYNOPSIS
    Downloads mihomo.exe (Windows amd64), wintun.dll (amd64), geoip.dat, and geosite.dat into assets/.
#>
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BinDir = Join-Path $ProjectRoot "assets\bin"
$GeoDir = Join-Path $ProjectRoot "assets\geodata"
$TempDir = Join-Path $env:TEMP ("netgate_assets_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))

New-Item -ItemType Directory -Force -Path $BinDir, $GeoDir, $TempDir | Out-Null

$Headers = @{ "User-Agent" = "KotAWG-Builder/1.0" }

try {
    # 1. Mihomo (Windows amd64) — resolves tag via github.com redirect to avoid api.github.com rate limits
    $mihomoDst = Join-Path $BinDir "mihomo.exe"
    if ($Force -or -not (Test-Path $mihomoDst)) {
        Write-Host "[1/4] Поиск последнего релиза Mihomo (windows-amd64)..." -ForegroundColor Cyan
        $req = [System.Net.HttpWebRequest]::Create("https://github.com/MetaCubeX/mihomo/releases/latest")
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "KotAWG-Builder/1.0"
        $resp = $req.GetResponse()
        $location = $resp.Headers["Location"]
        $resp.Close()

        if (-not $location -or $location -notmatch "/tag/([^/?#]+)") {
            throw "Не удалось определить тег последнего релиза Mihomo (Location=$location)."
        }
        $tag = $Matches[1]
        $zipName = "mihomo-windows-amd64-$tag.zip"
        $dlUrl = "https://github.com/MetaCubeX/mihomo/releases/download/$tag/$zipName"

        $zipPath = Join-Path $TempDir $zipName
        Write-Host "      Скачивание $zipName ($tag)..." -ForegroundColor Gray
        Invoke-WebRequest -Uri $dlUrl -OutFile $zipPath -Headers $Headers -UseBasicParsing
        # Verify official GitHub SHA-256 digest before extracting executable
        $eaHtml = (Invoke-WebRequest -Uri "https://github.com/MetaCubeX/mihomo/releases/expanded_assets/$tag" -Headers $Headers -UseBasicParsing).Content
        $escapedTag = [regex]::Escape($tag)
        $escapedZip = [regex]::Escape($zipName)
        $shaMatch = [regex]::Match($eaHtml, "/releases/download/$escapedTag/$escapedZip(?:(?!</li>).)*?sha256:([a-fA-F0-9]{64})", [System.Text.RegularExpressions.RegexOptions]::Singleline)
        if (-not $shaMatch.Success) {
            throw "Не удалось получить официальную контрольную сумму SHA-256 для $zipName с GitHub."
        }
        $expectedSha = $shaMatch.Groups[1].Value.ToLower()
        $actualSha = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLower()
        if ($actualSha -ne $expectedSha) {
            throw "Контрольная сумма SHA-256 для $zipName не совпала! Ожидалось $expectedSha, получено $actualSha."
        }
        Write-Host "      SHA-256 подтверждён: $actualSha" -ForegroundColor DarkGreen
        $extractDir = Join-Path $TempDir "mihomo"
        Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
        $exe = Get-ChildItem -Path $extractDir -Filter "*.exe" -Recurse | Select-Object -First 1
        if (-not $exe) { throw "В архиве Mihomo не найден .exe файл." }
        Copy-Item -Path $exe.FullName -Destination $mihomoDst -Force
        Write-Host "      Готово: $mihomoDst" -ForegroundColor Green
        & $mihomoDst -v
    } else {
        Write-Host "[1/4] mihomo.exe уже на месте." -ForegroundColor DarkGreen
        & $mihomoDst -v
    }

    # 2. Wintun DLL (amd64)
    $wintunDst = Join-Path $BinDir "wintun.dll"
    if ($Force -or -not (Test-Path $wintunDst)) {
        Write-Host "[2/4] Скачивание драйвера Wintun (amd64)..." -ForegroundColor Cyan
        $wintunZip = Join-Path $TempDir "wintun.zip"
        Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $wintunZip -Headers $Headers -UseBasicParsing
        $wintunExtract = Join-Path $TempDir "wintun"
        Expand-Archive -Path $wintunZip -DestinationPath $wintunExtract -Force
        $dll = Join-Path $wintunExtract "wintun\bin\amd64\wintun.dll"
        if (-not (Test-Path $dll)) {
            $dll = (Get-ChildItem -Path $wintunExtract -Filter "wintun.dll" -Recurse | Where-Object { $_.DirectoryName -match "amd64" } | Select-Object -First 1).FullName
        }
        if (-not $dll) { throw "Не найден amd64/wintun.dll в архиве Wintun." }
        Copy-Item -Path $dll -Destination $wintunDst -Force
        Write-Host "      Готово: $wintunDst" -ForegroundColor Green
    } else {
        Write-Host "[2/4] wintun.dll уже на месте." -ForegroundColor DarkGreen
    }

    # 3. geoip.dat
    $geoipDst = Join-Path $GeoDir "geoip.dat"
    if ($Force -or -not (Test-Path $geoipDst)) {
        Write-Host "[3/4] Скачивание geoip.dat..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat" -OutFile $geoipDst -Headers $Headers -UseBasicParsing
        Write-Host "      Готово: $geoipDst" -ForegroundColor Green
    } else {
        Write-Host "[3/4] geoip.dat уже на месте." -ForegroundColor DarkGreen
    }

    # 4. geosite.dat
    $geositeDst = Join-Path $GeoDir "geosite.dat"
    if ($Force -or -not (Test-Path $geositeDst)) {
        Write-Host "[4/4] Скачивание geosite.dat..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat" -OutFile $geositeDst -Headers $Headers -UseBasicParsing
        Write-Host "      Готово: $geositeDst" -ForegroundColor Green
    } else {
        Write-Host "[4/4] geosite.dat уже на месте." -ForegroundColor DarkGreen
    }
}
finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
