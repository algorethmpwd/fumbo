#!/bin/sh
# Build a Fumbo release artifact plus SHA256SUMS. Unsigned on purpose:
# code-signing certificates cost money (Apple Developer Program,
# Windows Authenticode), and Fumbo is free. Checksums plus building
# from source are the trust story. See docs/RELEASE.md.
set -eu
cd "$(dirname "$0")/../.."
VERSION="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
OUT="dist/fumbo-${VERSION}-${OS}-${ARCH}"
mkdir -p dist
cargo build --release
cp target/release/fumbo "$OUT" 2>/dev/null || cp target/release/fumbo.exe "$OUT.exe"
cd dist
# sha256sum on Linux, shasum on macOS.
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum fumbo-* > SHA256SUMS
else
  shasum -a 256 fumbo-* > SHA256SUMS
fi
cat SHA256SUMS
echo "Verify a download with: fumbo update verify <file> --sha256 <hash from SHA256SUMS>"
