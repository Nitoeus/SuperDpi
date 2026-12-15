# Sürüm dosyalarını üretir: releases\SuperDpi-<sürüm>-Setup.exe, -Portable.zip, SHA256SUMS.txt
# Önce: cargo build --release
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$version = (Select-String -Path "$root\Cargo.toml" -Pattern '^version = "(.+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root "target" }
$rel = Join-Path $target "release"
$stage = Join-Path $target "package"
$out = Join-Path $root "releases"

foreach ($f in "superdpi.exe", "WinDivert.dll", "WinDivert64.sys") {
    if (-not (Test-Path "$rel\$f")) { throw "$rel\$f yok. Önce: cargo build --release" }
}
$iscc = @(
    (Get-Command iscc -ErrorAction SilentlyContinue).Source
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) { throw "Inno Setup 6 bulunamadı: https://jrsoftware.org/isinfo.php" }

if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force $stage, $out | Out-Null
Copy-Item "$rel\superdpi.exe", "$rel\WinDivert.dll", "$rel\WinDivert64.sys" $stage
Copy-Item "$root\LICENSE" "$stage\LICENSE.txt"
Copy-Item "$root\vendor\WinDivert\LICENSE" "$stage\WinDivert-LICENSE.txt"
Copy-Item "$root\README.md" "$stage\README.md"

$zip = Join-Path $out "SuperDpi-$version-Portable.zip"
$setup = Join-Path $out "SuperDpi-$version-Setup.exe"
Compress-Archive -Path "$stage\*" -DestinationPath $zip -Force
& $iscc /Qp "/DAppVersion=$version" "/DSourceDir=$((Resolve-Path $stage).Path)" "$root\installer.iss"
if ($LASTEXITCODE -ne 0) { throw "Kurulum dosyası derlenemedi ($LASTEXITCODE)" }

Get-FileHash -Path $setup, $zip -Algorithm SHA256 |
    ForEach-Object { "$($_.Hash.ToLower())  $(Split-Path -Leaf $_.Path)" } |
    Set-Content "$out\SHA256SUMS.txt" -Encoding ascii
Write-Host "Hazır: $out"
Get-Content "$out\SHA256SUMS.txt"
