# Build a Fumbo Windows release artifact plus SHA256SUMS. Unsigned on
# purpose: Authenticode certificates cost money, Fumbo is free.
# Windows SmartScreen will warn on first run; verify the checksum
# first. See docs/RELEASE.md.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..\..")
$version = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
New-Item -ItemType Directory -Force dist | Out-Null
cargo build --release
$out = "dist\fumbo-$version-windows-x86_64.exe"
Copy-Item target\release\fumbo.exe $out
$hash = (Get-FileHash $out -Algorithm SHA256).Hash.ToLower()
"$hash  $(Split-Path $out -Leaf)" | Set-Content dist\SHA256SUMS
Get-Content dist\SHA256SUMS
Write-Host "Verify a download with: fumbo update verify <file> --sha256 <hash>"
