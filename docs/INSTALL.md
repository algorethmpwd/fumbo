# Installing Fumbo

Fumbo is one Rust binary. Free on every OS.

Fastest: direct download buttons at
https://algorethmpwd.github.io/fumbo/download.html, or package managers:

```bash
brew install algorethmpwd/fumbo/fumbo   # macOS / Linux
sudo apt install fumbo                  # after adding the signed apt repo, see PACKAGING.md
```

See [PACKAGING.md](PACKAGING.md) for the apt repo commands and key
fingerprint. Build from source below if you prefer.

## Debian / Linux

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
git clone <your-fumbo-repo> fumbo
cd fumbo
cargo build --release
./target/release/fumbo serve --scope example.com
```

Optional: gnome-keyring or KWallet for AI key storage, Chromium for
browser crawl (`sudo apt install chromium`), Python 3 for the example
plugins. Without a keyring, use the FUMBO_AI_API_KEY env variable.

## macOS

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
git clone <your-fumbo-repo> fumbo
cd fumbo
cargo build --release
./target/release/fumbo serve --scope example.com
```

AI keys use the macOS Keychain. Browser crawl uses Google Chrome or
Chromium from /Applications, or set FUMBO_CHROME.

## Windows

Install Rust from https://rustup.rs (MSVC toolchain; free Visual
Studio C++ build tools if offered). Then in PowerShell:

```powershell
git clone <your-fumbo-repo> fumbo
cd fumbo
cargo build --release
.\target\release\fumbo.exe serve --scope example.com
```

AI keys use Windows Credential Manager. Browser crawl uses Chrome or
Edge from Program Files, or set FUMBO_CHROME.

## WASM plugins (optional)

```bash
cargo build --release --features wasm-plugins
```

## First run

Proxy 127.0.0.1:8080, UI http://127.0.0.1:8090. Install the Fumbo CA
(`fumbo ca --export fumbo-ca.pem`) in your browser. Set scope before
any active tool will send. Only test systems you own or have written
permission to test.
