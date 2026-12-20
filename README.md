<p align="center"><img src="docs/favicon.svg" width="72" alt="Fumbo logo"></p>

<h1 align="center">Fumbo</h1>

<p align="center">Free, open-source intercepting proxy and web security toolkit in Rust. Everything the big commercial toolkit does, and more, for free.</p>

<p align="center">
  <a href="https://algorethmpwd.github.io/fumbo/"><b>Website</b></a> ·
  <a href="https://github.com/algorethmpwd/fumbo/releases/latest"><b>Download</b></a> ·
  <a href="docs/GUIDE.md">Full guide</a> ·
  <a href="docs/SCOREBOARD.md">Scoreboard</a>
</p>

<p align="center"><img src="docs/scoreboard-badge.svg" alt="Lab recall: Juice Shop 5/5, DVGA 4/4, DVWA 5/5"></p>

![Fumbo dashboard](docs/img/fumbo-v080-dashboard.png)

## Download

| Platform | Get it |
|---|---|
| Windows | [Installer exe](https://github.com/algorethmpwd/fumbo/releases/latest) - per-user, no admin, portable zip too |
| Linux | [.deb and tarball](https://github.com/algorethmpwd/fumbo/releases/latest) |
| macOS | [dmg / zip](https://github.com/algorethmpwd/fumbo/releases/latest) - built by release CI |

Verify `SHA256SUMS` from the release before running. Builds are unsigned, so Windows SmartScreen may warn.

Homebrew (macOS / Linux):

```bash
brew install algorethmpwd/fumbo/fumbo
```

apt (Debian / Ubuntu), signed repo on GitHub Pages:

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://algorethmpwd.github.io/fumbo/apt/fumbo-archive-keyring.gpg | sudo tee /etc/apt/keyrings/fumbo.gpg >/dev/null
echo "deb [signed-by=/etc/apt/keyrings/fumbo.gpg] https://algorethmpwd.github.io/fumbo/apt stable main" | sudo tee /etc/apt/sources.list.d/fumbo.list
sudo apt update && sudo apt install fumbo
```

Details and key fingerprint: [docs/PACKAGING.md](docs/PACKAGING.md).

## Quick start

1. Download and install Fumbo for your OS above.
2. Run it: `fumbo serve --scope example.com --scope "*.example.com"` then open http://127.0.0.1:8090
3. Point your browser proxy at `127.0.0.1` port `8080` and install the Fumbo CA from http://fumbo.local/ - then crawl, scan and hunt.

Only test systems you own or have written permission to test.

## Features

- Proxy MITM for HTTP, HTTPS and HTTP/2, intercept, history, scope enforced before any socket opens
- Repeater, full-speed Intruder (all 4 attack types, no throttling), Decoder, Comparer, Sequencer
- Crawler, passive and active scanner with baseline/control/probe proof and hard budgets
- Collaborator-style self-hosted OAST, DOM tool, GraphQL and API scanning, JWT and IDOR helpers
- Agent-native: CLI, localhost API and MCP server, hunt mode with approval queue and audit log
- BYOK AI help (OpenAI-compatible, Anthropic, Gemini, local Ollama/LM Studio) - keys in OS keyring only, traffic redacted
- Labs, attack graph, bounty report writer, phone proxy QR, plugins (subprocess and sandboxed WASM)
- One `.fumbo` SQLite project file, free on Windows, Linux and macOS

## Scoreboard

Measured on real labs, loopback, scope escapes 0:

- Juice Shop: **5/5** recall
- DVGA: **4/4** recall
- DVWA: **5/5** recall

Honest limits and reproduce steps: [docs/SCOREBOARD.md](docs/SCOREBOARD.md)

## Updates

Fumbo checks for new releases and shows a small **Update available** button in the app. Press it once and it updates silently in place - portable package downloaded, SHA-256 verified, files replaced, app relaunches. No installer wizard, on Windows, Linux and macOS. First launch after updating shows **What's New**.

## Docs

- [Full guide](docs/GUIDE.md) - commands, parity matrix, architecture, security notes
- [Quickstart](docs/QUICKSTART.md) · [Install](docs/INSTALL.md) · [Agent MCP](docs/AGENT-MCP.md) · [Academy](docs/ACADEMY.md)

## Donate

Fumbo is free and open source. If it saves you a paid licence, consider supporting algorethmpwd, its author. Check the network before sending crypto; transfers cannot be reversed.

- M-Pesa Till: `4402875`
- BTC (Bitcoin): `15MG2nFd9mpx1x2oR2shBfqiNjeo4VWEqk`
- USDT (TRC20): `TKtLZjLbsWa8st3Zr6qwzAewD1x5bdcFGs`
- USDT (ERC20): `0x8c0b61567ab141f129fa114d0d74951b37290ac1`
- USDT (BEP20): `0x8c0b61567ab141f129fa114d0d74951b37290ac1`

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 algorethmpwd and Fumbo contributors.
