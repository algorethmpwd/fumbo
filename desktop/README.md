# Fumbo desktop (Tauri scaffold)

Status: scaffold only, not built or shipped yet. The supported UI is
the embedded web UI: run `fumbo serve` and open http://127.0.0.1:8090.

This folder is a Tauri 2 app that wraps that same localhost UI in a
native window on Debian/Linux, macOS and Windows. It is excluded from
the main cargo workspace so `cargo build --workspace` never needs the
Tauri toolchain or system webview libraries.

## Build it yourself (free)

Prerequisites per OS are Tauri's: WebKitGTK on Debian
(`libwebkit2gtk-4.1-dev` and friends), Xcode command line tools on
macOS, WebView2 plus MSVC build tools on Windows. Then:

```bash
cargo install tauri-cli --version "^2"   # free, one-time
# In one terminal, run the Fumbo server the window will wrap:
cargo run --release -- serve --scope example.com
# In another:
cd desktop
cargo tauri dev      # development window
cargo tauri build    # installers for your OS
```

The window loads http://127.0.0.1:8090, so every Fumbo feature works
unchanged. A future phase can embed the server in the desktop binary
instead of wrapping a separately started one; that needs the proxy
and API moved behind a library entry point the Tauri main can spawn.
