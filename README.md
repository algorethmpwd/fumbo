# Fumbo

Solve web app mysteries. Fumbo is a free, open-source intercepting proxy and
web application security testing toolkit written in Rust. It runs on Debian
and other Linux, macOS, and Windows. It is agent-native: a CLI, a localhost
API with a web UI, and an MCP server, so tools like ASTA, Claude Code or
Codex can drive it under the same scope rules as a human.

Fumbo is a clean-room implementation. It does not contain code from any
commercial proxy product. The goal is full feature parity with the leading
commercial toolkit, Community and Professional editions, and then more:
scope enforced before any socket opens, a free full-speed Intruder and
scanner, self-hosted out-of-band testing, WASM plugins, and bring-your-own-key
AI help for finding bugs.

Only test systems you own or have written permission to test.

## Status

Phase 2 scanner foundation is working and tested on top of the MVP core:
MITM proxy for HTTP, HTTPS and HTTP/2, history in a SQLite project file,
scope enforcement, Repeater, Intruder (all four attack types), Decoder,
Comparer, Sequencer, match and replace, intercept hold/forward/drop,
crawler with site map, passive checks, first active checks with negative
controls, content discovery, authenticated session handling, Organizer,
HAR import/export, localhost API plus tabbed web UI, MCP stdio server, and
a BYOK AI layer with findings triage. OAST, DOM tooling, the full scanner
catalog and the plugin system are next phases. See the parity matrix
below - nothing is marked done unless it is tested.

## Build and run

You need Rust stable from https://rustup.rs (free). No other toolchain is
needed on any OS: TLS is rustls with the ring provider, SQLite is bundled,
certificates are generated with rcgen, and AI keys use the OS keyring.

### Debian / Linux

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
git clone <your-fumbo-repo> fumbo
cd fumbo
cargo build --release
./target/release/fumbo serve --scope example.com --scope "*.example.com"
```

Optional, for storing AI keys in the Linux Secret Service, install a
keyring provider such as gnome-keyring or KWallet. Without one, use the
`FUMBO_AI_API_KEY` environment variable instead.

### macOS

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
git clone <your-fumbo-repo> fumbo
cd fumbo
cargo build --release
./target/release/fumbo serve --scope example.com --scope "*.example.com"
```

AI keys are stored in the macOS Keychain automatically.

### Windows

Install Rust from https://rustup.rs (the MSVC toolchain; the installer
offers to add the Visual Studio C++ build tools if missing - they are free).
Then in PowerShell:

```powershell
git clone <your-fumbo-repo> fumbo
cd fumbo
cargo build --release
.\target\release\fumbo.exe serve --scope example.com --scope "*.example.com"
```

AI keys are stored in Windows Credential Manager automatically.

### First run

- Proxy listens on `127.0.0.1:8080`, web UI and API on
  `http://127.0.0.1:8090` (localhost only).
- Point your browser proxy settings at `127.0.0.1` port `8080`.
- Install the Fumbo CA certificate (next section) or HTTPS will warn.
- Project history is saved in `project.fumbo` (SQLite) in the working
  directory, or pass `--project path/to/file.fumbo`.
- Scope: with no scope set, the proxy intercepts everything for learning,
  but active tools (Repeater, Intruder, MCP sends) refuse to send. Set
  scope before attacking anything.

## CA certificate install

Fumbo generates a local CA on first run. Print its path and contents:

```bash
fumbo ca
fumbo ca --export fumbo-ca.pem
```

You can also download it through the proxy at `http://fumbo.local/` or from
the UI at `http://127.0.0.1:8090/ca.pem`.

- Firefox (all OS): Settings, Privacy and Security, Certificates, View
  Certificates, Authorities, Import, choose `fumbo-ca.pem`, trust for
  websites.
- Chrome/Edge on Windows: Settings, Privacy and security, Security, Manage
  certificates, Trusted Root Certification Authorities, Import.
- Chrome on macOS: open `fumbo-ca.pem` in Keychain Access, add to the
  System keychain, set trust to Always Trust.
- Chrome on Linux: Settings, Privacy and security, Security, Manage
  certificates, Authorities, Import. For system-wide trust on Debian, copy
  to `/usr/local/share/ca-certificates/fumbo-ca.crt` and run
  `sudo update-ca-certificates`.
- curl: `curl --cacert fumbo-ca.pem -x http://127.0.0.1:8080 https://target/`

The CA private key never leaves your machine. It is stored in your user
config directory (Linux `~/.config/fumbo/ca/`, macOS
`~/Library/Application Support/dev.Fumbo.Fumbo/ca/`, Windows
`%APPDATA%\Fumbo\Fumbo\config\ca\`), with owner-only permissions on Unix.
Anyone with that key can intercept your traffic, so protect it like a
password and never commit it to git. The `.gitignore` already excludes it.

## Commands

```bash
fumbo serve --scope example.com                 # proxy + UI + API
fumbo --project work.fumbo serve --intercept    # start with intercept on
fumbo scope list|add|set|clear
fumbo history --host example.com --text login
fumbo history --id 42
fumbo repeater --file request.txt --scope example.com
fumbo repeater --history-id 42
fumbo intruder --file request.txt --mode sniper --payloads words.txt --scope example.com
fumbo decoder base64-encode hello
fumbo decoder jwt <token>
fumbo comparer left.txt right.txt
fumbo comparer --ids 41,42
fumbo sequencer tokens.txt
fumbo rules add --target request --part body 'debug=false' 'debug=true'
fumbo mcp                                       # MCP stdio server for agents
```

Scanner and Phase 2 commands. Every active command is scope-gated before
any socket opens, and active scanning needs an explicit request budget:

```bash
fumbo crawl https://target/ --scope target --depth 3 --max-pages 200
fumbo scan-passive                              # checks over history, sends nothing
fumbo scan-active --budget 100 --scope target   # from crawl inventory
fumbo scan-active "https://target/search?q=x" --check xss --budget 10 --scope target
fumbo discover https://target/ --scope target   # built-in wordlist, soft-404 aware
fumbo discover https://target/ --wordlist words.txt --scope target
fumbo issues --severity high
fumbo issues --id 19
fumbo sitemap                                   # host/path/param tree as JSON
fumbo organizer add interesting 42 --note "check auth" --tags auth
fumbo organizer list --collection interesting
fumbo session set --login-ids 42 --check-url https://target/me --expect logout
fumbo session login                             # replay login macro, refresh cookies
fumbo session check                             # is the session still valid?
fumbo session cookies                           # names and flags only, values hidden
fumbo har export history.har
fumbo har import history.har
```

The crawler is a scope-checked BFS crawl: robots.txt and sitemap.xml are
honoured (`--ignore-robots` overrides), links, forms, scripts and JS
endpoints (fetch/XHR/axios patterns) are extracted, GET forms are crawled,
POST forms are inventoried but never submitted. Every fetched exchange
lands in history with `source=crawler`. Active checks (reflected XSS,
error-based SQLi, open redirect, path traversal) send a baseline, a
control and a probe, and only report when the probe differs as expected
and the control does not. The same operations exist in the localhost API
(`/api/crawl`, `/api/scan-passive`, `/api/scan-active`, `/api/discover`,
`/api/issues`, `/api/sitemap`, `/api/organizer`, `/api/session`,
`/api/har`) and as MCP tools (`crawl`, `scan_passive`, `scan_active`,
`discover`, `list_issues`, `sitemap`, `organizer_add`, `organizer_list`,
`ai_triage`, `ai_suggest_sitemap`).

Intruder payload positions are marked with section signs in the request
file, for example `GET /?id=` + section-sign + `1` + section-sign +
` HTTP/1.1`. Modes: `sniper`, `battering-ram`, `pitchfork`, `cluster-bomb`.

## BYOK AI

Fumbo can use your own AI API key to help find bugs. AI is optional; Fumbo
works fully with no key, and there is no paid Fumbo tier.

Providers: OpenAI-compatible endpoints (OpenAI, OpenRouter, local Ollama or
LM Studio), Anthropic, and Gemini.

```bash
# OpenAI-compatible example
export FUMBO_AI_API_KEY=...        # or store it in the OS keyring below
fumbo ai config --provider openai-compatible --model <model> --store-key-from-env
fumbo ai test
fumbo ai explain 42                # explain a history entry
fumbo ai suggest 42                # suggest next tests and payloads
fumbo ai payloads sql-injection --count 30
fumbo ai triage 19                 # triage a scanner finding by issue id
fumbo ai suggest-sitemap           # highest-value tests from the site map

# Local Ollama: no key, no data leaves the machine
fumbo ai config --provider openai-compatible --model llama3.1 --base-url http://localhost:11434/v1

# Anthropic / Gemini
fumbo ai config --provider anthropic --model <model> --base-url https://api.anthropic.com
fumbo ai config --provider gemini --model <model> --base-url https://generativelanguage.googleapis.com
```

Key safety rules, enforced in code:

- Keys are read from the environment or the OS keyring (Windows Credential
  Manager, macOS Keychain, Linux Secret Service). Never from the project
  database, config file, logs or history. Config stores only provider,
  model, base URL and a key reference name.
- Keys are never printed back.
- Before traffic is sent to a provider, cookies, authorization headers,
  bearer tokens, passwords, secret fields and JWTs are redacted. The CLI
  prints the exact redacted prompt before sending.
- With a local Ollama or LM Studio endpoint, nothing leaves the machine.

## Parity matrix

Floor: everything the leading commercial toolkit does in Community and
Professional editions, plus Fumbo-only extras. Status is honest: done means
implemented and tested, partial means a working slice with named gaps,
planned means a named phase delivers it.

| Feature | Status | Phase / notes |
|---|---|---|
| Proxy: HTTP intercept, history | done | MVP. HTTP/1.1, absolute-form and origin-form |
| Proxy: HTTPS MITM with local CA | done | MVP. On-the-fly leaf certs, IP and DNS SANs |
| Proxy: WebSockets | partial | Handshake captured, frames pass through. Frame intercept/edit planned Phase 3 |
| Proxy: HTTP/2 | done | Phase 2. ALPN h2 MITM with stream translation into the internal model; upstream client negotiates h2 for Repeater, crawler and scanner, HTTP/1.1 fallback. Tested against a local h2 origin both ways |
| Intercept hold/edit/forward/drop | done | MVP. API and UI, 120s auto-forward |
| Match and replace | done | MVP. Regex, request/response, head/body |
| Scope | done | MVP, and stronger: active tools default-deny, checked before any socket |
| Target / site map | done | Phase 2. Host to path tree with methods, params, statuses, in-scope flags. CLI, API, MCP, UI tab |
| Repeater | done | MVP. CLI, API, MCP, from file or history |
| Intruder: 4 attack types, full speed | done | MVP. Free, no throttling, concurrency limit, results saved |
| Decoder | done | MVP. Base64, URL, hex, HTML, MD5, SHA1, SHA256, JWT |
| Comparer | done | MVP. Line diff, files or history responses |
| Sequencer | partial | MVP: entropy, charset, duplicates. Bit-level FIPS tests Phase 3 |
| Project files | done | MVP. SQLite `.fumbo` file, free |
| Search / Locator | partial | Host/method/status/text search plus parameter inventory in the site map. Saved searches and advanced search Phase 3 |
| Logger | partial | All traffic in history with source tags (proxy, crawler, scanner-active, discovery, session). Dedicated log view Phase 3 |
| Organizer | done | Phase 2. Collections, notes, colors, tags. CLI, API, UI tab |
| Inspector | partial | Request/response detail in UI. Decoded parameter editor Phase 3 |
| Engagement tools (CSRF PoC, target analysis) | planned | Phase 3 |
| Scanner: crawler | partial | Phase 2: scope-checked BFS, robots/sitemap, link/form/script/JS endpoint extraction, dedup, param inventory. Browser-driven crawl for JS-heavy SPAs Phase 3 |
| Scanner: active audit checks | partial | Phase 2: reflected XSS, error-based SQLi, open redirect, path traversal, each with baseline/control/probe and a hard request budget. Phase 3: SSRF, XXE, SSTI, command injection, upload, deserialization, auth/session, CORS, cache, smuggling helpers and the rest of the catalog |
| Scanner: passive checks | done | Phase 2. Security headers, cookie flags, CORS, verbose errors, directory listing, secrets in responses, mixed content, cacheable sensitive responses, version disclosure, redirect/reflection/CSRF hints, password over HTTP, Basic auth over HTTP. Deduped, severity/confidence/CWE/remediation |
| Authenticated scanning, session handling, macros | partial | Phase 2: per-project cookie jar, login macro from recorded history ids, validity check, auto re-login before crawl/scan/discovery. Token extraction and per-user sessions Phase 3 |
| Content discovery | partial | Phase 2: wordlist path discovery with soft-404 clustering, built-in list plus user wordlist. Parameter discovery Phase 3 |
| API scanning: OpenAPI, GraphQL, SOAP | planned | Phase 3. Import definitions, audit operations |
| Collaborator / OAST | planned | Phase 3, self-hosted and free: DNS, HTTP, SMTP callbacks |
| DOM Invader | planned | Phase 3. Chromium extension for DOM XSS and client-side bugs |
| Clickbandit (clickjacking PoC) | planned | Phase 3 |
| BChecks-like custom scan checks | planned | Phase 3. Simple rule language, shareable |
| Bambdas-like scripting | planned | Phase 3. Small scripts for filters, columns, actions |
| Extensions (BApp equivalent) | planned | Phase 4. WASM plugins plus Python/JS hooks, open store |
| Reporting | planned | Phase 3. HTML/XML/JSON findings reports |
| Agents / MCP | done | stdio MCP: history, repeater, intruder, scope, decoder, crawl, passive/active scan (budget required), discovery, issues, site map, organizer, AI explain/triage/suggest |
| BYOK AI bug-finding help | partial | Explain, suggest tests, payload generation, findings triage, site-map suggestions, redaction, keyring. Agent hunt mode Phase 4. OpenAI-compatible path verified against a local mock; Anthropic and Gemini shapes implemented, untested without keys |
| Scope at the socket | done | MVP for active tools; proxy passthrough/refuse modes |
| Agent approval queue, budgets, audit log | planned | Phase 4, with agent hunt mode |
| Self-hosted OAST | planned | Phase 3 |
| WASM plugins | planned | Phase 4 |
| Import/export HAR, Burp XML, ZAP, Caido | partial | Phase 2: HAR 1.2 export and import. Burp XML, ZAP and Caido import Phase 4 |
| Desktop app (Tauri) | planned | Phase 4. MVP UI is embedded web UI on localhost |
| ASTA integration | partial | MVP: ASTA can drive Fumbo over MCP today. Deeper shared findings model Phase 4 |

## Roadmap

- Phase 1 (this MVP): proxy, history, scope, Repeater, Intruder, Decoder,
  Comparer, Sequencer, match/replace, intercept, API, UI, MCP, BYOK AI slice.
- Phase 2 (delivered): HTTP/2 proxy MITM and upstream client, site map
  tree and UI, Organizer, crawler, passive checks, first active checks
  with negative controls, authenticated session handling with login
  macros, content discovery, HAR import/export, AI triage and site-map
  suggestions.
- Phase 3: full active scanner coverage, API scanning (OpenAPI, GraphQL,
  SOAP), self-hosted OAST, DOM extension, Clickbandit, CSRF PoC, custom
  check rules, scripting, reporting, WebSocket frame intercept,
  browser-driven crawl, parameter discovery.
- Phase 4: WASM plugin system and store, agent hunt mode with approval
  queue, request budgets, kill switch and audit log, Tauri desktop app,
  Burp XML / ZAP / Caido import.

## Architecture

Rust workspace, two crates:

- `fumbo-core`: scope, HTTP message model, SQLite project store, Decoder,
  Comparer, Sequencer, Intruder planning, match/replace, AI redaction,
  URL handling and HTML/JS extraction, passive checks and findings,
  site map, Organizer, cookie jar and session config, HAR import/export,
  soft-404 clustering. No sockets, fully unit tested.
- `fumbo`: the single binary. Custom MITM proxy on tokio and rustls
  (chosen over hudsucker/rama so scope, intercept and history hooks sit
  exactly where Fumbo needs them, and the dependency surface stays small
  and cross-platform), HTTP/2 via the h2 crate translated into the same
  internal message model, CA handling with rcgen, scanner engine
  (crawler, passive runner, active checks, discovery, session handling),
  localhost API with embedded tabbed UI, MCP stdio server, BYOK AI layer
  with OS keyring.

Dependencies are mainstream and free-licensed only. `Cargo.lock` is
committed. CI builds and tests on Ubuntu, macOS and Windows, and uploads a
binary artifact per OS.

## Security notes

- The API and UI bind to localhost by default. Do not expose them to a
  network: they can send requests as you.
- The CA private key is generated locally, stored in your user config
  directory with restricted permissions, and gitignored. Treat it as a
  password.
- Active tools refuse to send with an empty scope or to out-of-scope hosts.
  The proxy can pass out-of-scope traffic through unintercepted, or refuse
  it with `--out-of-scope refuse`.
- `--insecure-upstream` accepts any upstream TLS certificate. Use it only
  for labs with self-signed certs.
- AI keys live in the OS keyring or environment only, and traffic is
  redacted before it is sent to a provider.
- Active scanning requires an explicit request budget in the CLI, API and
  MCP, and every probe is scope-checked. There is no unbounded scan mode.
- A login macro replays recorded requests, so credentials in those history
  entries stay in the project file. Protect the `.fumbo` file. Cookie jar
  values are never shown in CLI, API or UI listings.
- Findings evidence never stores full secrets: secret patterns are
  truncated before saving.

## Tests

```bash
cargo test --workspace
```

Integration tests start local origins and assert: proxy history capture,
scope refusal, Repeater and Intruder; a vulnerable lab app (login,
reflected parameter, SQL error, open redirect, path traversal, missing
headers, weak cookie flags, soft-404 pages) proving crawl, passive
findings with dedup, active findings with baseline/control/probe,
content discovery, session re-login, Organizer and HAR roundtrip; and a
local HTTP/2 origin proving upstream h2 client negotiation and proxy h2
MITM translation. Unit tests cover URL handling, HTML/JS extraction,
passive checks, findings dedup, site map, cookie jar, soft-404
clustering and HAR.

## License

MIT. See LICENSE-MIT.
