# Build the Fumbo desktop app on Windows. Free toolchain only.
# Needs WebView2 (preinstalled on Windows 11) and MSVC C++ build tools.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
cargo build --release
Set-Location desktop
if (-not (Get-Command cargo-tauri -ErrorAction SilentlyContinue)) {
  Write-Host "Installing tauri-cli (free, one-time)..."
  cargo install tauri-cli --version "^2"
}
cargo tauri build
Write-Host "Installers are in desktop\src-tauri\target\release\bundle\"
Write-Host "Ship fumbo.exe next to the desktop app, or set FUMBO_BIN."
