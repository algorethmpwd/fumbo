#!/bin/sh
# Build the Fumbo desktop app for this OS (Debian/Linux or macOS).
# Free toolchain only. Needs Tauri system deps: WebKitGTK on Debian,
# Xcode command line tools on macOS.
set -eu
cd "$(dirname "$0")/.."
cargo build --release
cp target/release/fumbo desktop/src-tauri/fumbo-sidecar 2>/dev/null || true
cd desktop
if ! command -v cargo-tauri >/dev/null 2>&1; then
  echo "Installing tauri-cli (free, one-time)..."
  cargo install tauri-cli --version "^2"
fi
cargo tauri build
echo "Installers are in desktop/src-tauri/target/release/bundle/"
echo "Ship the fumbo binary next to the desktop app, or set FUMBO_BIN."
