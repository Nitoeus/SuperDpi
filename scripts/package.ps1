# Release zip'i üretir: dist\SuperDpi-v<sürüm>-win64.zip
# Önce: cargo build --release
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$version = (Select-String -Path "$root\Cargo.toml" -Pattern '^version = "(.+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
$name = "SuperDpi-v$version-win64"
$out = Join-Path $root "dist\$name"
$rel = Join-Path $root "target\release"

foreach ($f in "superdpi.exe", "WinDivert.dll", "WinDivert64.sys") {
    if (-not (Test-Path "$rel\$f")) { throw "$rel\$f yok. Önce: cargo build --release" }
}

Remove-Item -Recurse -Force $out -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item "$rel\superdpi.exe", "$rel\WinDivert.dll", "$rel\WinDivert64.sys" $out
Copy-Item "$root\LICENSE" "$out\LICENSE.txt"
Copy-Item "$root\vendor\WinDivert\LICENSE" "$out\WinDivert-LICENSE.txt"
Copy-Item "$root\README.md" "$out\README.md"

$zip = Join-Path $root "dist\$name.zip"
Remove-Item -Force $zip -ErrorAction SilentlyContinue
Compress-Archive -Path "$out\*" -DestinationPath $zip
Get-FileHash $zip -Algorithm SHA256 | ForEach-Object { "$($_.Hash.ToLower())  $name.zip" } | Set-Content "$zip.sha256"
Write-Host "Hazır: $zip"
Get-Content "$zip.sha256"
