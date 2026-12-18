# Fumbo desktop (Tauri)

Status: complete app definition, not yet built or shipped. The
supported UI today is the embedded web UI: run `fumbo serve` and open
http://127.0.0.1:8090, or use a double-click launcher in `launchers/`.

This folder is a Tauri 2 app that wraps that same localhost UI in a
native window on Debian/Linux, macOS and Windows. On launch it starts
the `fumbo serve` sidecar if nothing is listening on 127.0.0.1:8090,
waits for the API, loads the UI, and stops the sidecar it started
when the window closes. A server you started yourself is left alone.

Sidecar lookup order: `FUMBO_BIN` env var, `fumbo` / `fumbo.exe` next
to the desktop executable, then PATH. `FUMBO_SCOPE` sets the sidecar
scope (default `127.0.0.1`, enough for the built-in labs).

Excluded from the main cargo workspace so `cargo build --workspace`
never needs the Tauri toolchain or system webview libraries.

## Build it yourself (free)

Prerequisites per OS are Tauri's: WebKitGTK on Debian
(`libwebkit2gtk-4.1-dev`, `libgtk-3-dev` and friends), Xcode command
line tools on macOS, WebView2 plus MSVC C++ build tools on Windows.

```bash
# Debian/Linux or macOS
./desktop/build.sh
# Windows PowerShell
.\desktop\build.ps1
```

Both build the release `fumbo` binary, install `tauri-cli` once
(free), and run `cargo tauri build`. Installers land in
`desktop/src-tauri/target/release/bundle/` (deb/AppImage, dmg/app,
msi/nsis depending on OS). Ship the `fumbo` binary next to the
desktop app, or set `FUMBO_BIN` to its path.

Honest status: in the build sandbox, `cargo check` for this crate
stops at the missing `gdk-3.0` / WebKitGTK system libraries, so the
desktop binary itself is unproven until built on a real OS. The
config is valid JSON, icons are generated from the Fumbo favicon
design (PNG, ICO, ICNS in `src-tauri/icons/`), and the sidecar logic
is plain std process handling.

## Double-click launchers (no Tauri needed)

`launchers/` has `Fumbo.bat` (Windows), `Fumbo.command` (macOS),
`fumbo-launcher.sh` plus `fumbo.desktop` (Linux). They start
`fumbo serve` with scope `127.0.0.1` and open the UI in your browser.
Edit `FUMBO_SCOPE` in the launcher before hunting real targets.
