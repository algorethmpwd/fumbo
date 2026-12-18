# Build the example WASM plugin and copy it to plugin.wasm next to
# plugin.json. Needs a Rust toolchain (rustup recommended).
# Run from PowerShell: .\build.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (Get-Command rustup -ErrorAction SilentlyContinue) {
    rustup target add wasm32-unknown-unknown
    if ($LASTEXITCODE -ne 0) { throw "rustup target add failed" }
}

cargo build --release --target wasm32-unknown-unknown
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

Copy-Item "target/wasm32-unknown-unknown/release/example_wasm.wasm" "plugin.wasm" -Force

# Strip symbols when a wasm-aware strip is available. The release
# profile already strips, so a failure here does not fail the build.
if (Get-Command wasm-strip -ErrorAction SilentlyContinue) {
    wasm-strip plugin.wasm
} elseif (Get-Command strip -ErrorAction SilentlyContinue) {
    strip plugin.wasm
}

$size = (Get-Item "plugin.wasm").Length
Write-Host "Built plugin.wasm ($size bytes)"
