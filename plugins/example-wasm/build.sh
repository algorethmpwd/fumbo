#!/bin/sh
# Build the example WASM plugin and copy it to plugin.wasm next to
# plugin.json. Needs a Rust toolchain (rustup recommended).
set -eu
cd "$(dirname "$0")"

if command -v rustup >/dev/null 2>&1; then
    rustup target add wasm32-unknown-unknown
fi

cargo build --release --target wasm32-unknown-unknown

cp target/wasm32-unknown-unknown/release/example_wasm.wasm plugin.wasm

# Strip symbols when a wasm-aware strip is available. The release
# profile already strips, so this is a belt-and-braces step and a
# failure here does not fail the build.
if command -v wasm-strip >/dev/null 2>&1; then
    wasm-strip plugin.wasm || true
elif command -v strip >/dev/null 2>&1; then
    strip plugin.wasm 2>/dev/null || true
fi

echo "Built plugin.wasm ($(wc -c < plugin.wasm | tr -d ' ') bytes)"
