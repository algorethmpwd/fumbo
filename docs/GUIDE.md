# Fumbo

Solve web app mysteries. Fumbo is a free, open-source intercepting proxy and
web application security testing toolkit written in Rust. It runs on Debian
and other Linux, macOS, and Windows. It is agent-native: a CLI, a localhost
API with a web UI, and an MCP server, so any MCP agent can drive it
under the same scope rules as a human.

Fumbo is a clean-room implementation. It does not contain code from any
commercial proxy product. The goal is full feature parity with the leading
commercial toolkit, Community and Professional editions, and then more:
scope enforced before any socket opens, a free full-speed Intruder and
scanner, self-hosted out-of-band testing, WASM plugins, and bring-your-own-key
AI help for finding bugs.

Only test systems you own or have written permission to test.

## Download

- Website: https://algorethmpwd.github.io/fumbo/
- Windows installer: https://github.com/algorethmpwd/fumbo/releases/latest
  (fumbo-<version>-setup.exe, per-user, no admin; portable zip also there)
- Linux: .deb and tarball on the same release page. macOS: zip there too.
- Verify SHA256SUMS from the release before running. Builds are unsigned,
  so Windows SmartScreen may warn.
- Update later from inside Fumbo: Settings > Updates, or
  `fumbo update install --yes` (one click/confirm, then silent:
  portable package downloaded, SHA-256 verified, install replaced
  in place, app relaunches. No installer wizard).

## Status

Phase 4 final parity is working and tested on top of the Phase 2 foundation:
MITM proxy for HTTP, HTTPS and HTTP/2, history in a SQLite project file,
scope enforcement, Repeater, Intruder (all four attack types), Decoder,
Comparer, Sequencer, match and replace, intercept hold/forward/drop,
crawler with site map, passive checks, first active checks with negative
controls, content discovery, authenticated session handling, Organizer,
HAR import/export, localhost API plus tabbed web UI, MCP stdio server, and
a BYOK AI layer. Phase 3 adds the expanded active catalog (boolean and
time-based blind SQLi, SSTI, command injection, SSRF and XXE via a
self-hosted OAST server, LDAP/XPath hints, CRLF, CORS, host header, cache
poisoning hint, upload hint), JWT checks, IDOR helper, parameter mining,
OpenAPI/Postman/WSDL import, GraphQL checks, DOM extension and snippet,
CSRF/clickjacking PoC generation, custom check rules, filter expressions,
HTML/JSON/Markdown reporting, WebSocket frame capture and rule edit, and
AI hunt suggestions. Phase 4 adds the remaining active checks
(deserialization, request smuggling timing, race conditions, stored XSS
confirmation, auth bypass, prototype pollution, GraphQL batching/depth,
HTTP parameter pollution, second-order hints), opt-in default credential
and reset-token checks, subprocess and WASM plugins with a registry
index, agent hunt mode with approval queue, budget, kill switch and
audit log, Burp XML / ZAP / Caido import and Burp XML export,
browser-driven crawl via CDP, token extraction, per-user session matrix,
sequencer FIPS-style tests, Logger, Inspector, Locator search, CORS PoC
and SMTP OAST. A Tauri desktop scaffold lives in `desktop/` (not built
or shipped yet). See the parity matrix below - nothing is marked done
unless it is tested.

v0.5.0 adds seven upgrades beyond parity: a deterministic agent hunt
planner loop (crawl, passive, ranked proposals, approval, execution,
next round; generic MCP/BYOK, no agent dependency), three built-in
vulnerable labs served on localhost with scoreboards, an attack graph
view, a HackerOne/Bugcrowd/Intigriti bounty report writer with secret redaction,
phone proxy setup with a locally generated QR code, a completed Tauri
desktop app with sidecar start/stop plus double-click launchers, and a
scanner brain that learns from confirmed findings and false-positive
marks to rank future checks (it never hides a finding).

v0.6.2 redesigns the UI as a compact native desktop tool (menu bar,
toolbar, status bar, open-tool tabs, Project overview instead of a
card dashboard, context menus, toasts, theme/density settings).
v0.6.1 made every tool visible (Dashboard, Repeater, Intruder,
Collaborator, Decoder, Comparer, Sequencer) with request/response
split panes. v0.6.0 built the remaining Burp gaps as real slices with honest
partials: checksum-pinned static plugin store with install/update/
remove, one-click OAST self-host deploy with token-protected
management endpoints (you still need a VPS and domain; no public
infra is provided), context-aware payload variants with WAF-evasion
encodings proven on filtered lab endpoints, DOM clobbering and
prototype-pollution coverage, clickjacking recorder PoC, Infiltrator
agent sources for Java and .NET (not compile-tested in the sandbox:
no JDK or .NET SDK there), isolated browser launcher, HTTP/2 raw
frame view/editor, TLS settings with client certificates and
upstream HTTP/SOCKS5 proxy, session rule chains, scan profiles with
cron scheduling and CI YAML export, team comments/assignees/tokens
with project export/import merge, WebSocket hold-and-edit per frame,
Inspector parameter editor, target analysis report, opt-in update
check with checksum verify, unsigned release scripts plus checksums
(signing certificates cost money), and Academy lessons on the labs.
MCP is 75 tools (v0.8); the UI gains Scoreboard and Bounty tabs.

v0.8.0 surpass pack: a public lab scoreboard with measured recall
(Juice Shop 5/5, DVGA 4/4, DVWA 5/5 against their catalogs, crAPI
not run - needs Docker; honest limits and reproduce instructions in
[docs/SCOREBOARD.md](docs/SCOREBOARD.md), exportable as HTML,
Markdown, JSON and a badge SVG via `fumbo scoreboard export`),
full-speed proof (`fumbo perf`: Intruder and scanner requests/second
on a local lab, zero artificial delay anywhere - limits are user
budget, user delay and user concurrency only), a scope-at-socket
audit (`fumbo scope-audit`) proven by a counting-listener test that
aims every active tool at an out-of-scope target and accepts zero
connections, BYOK local AI first-class (`fumbo ai detect` finds
Ollama and LM Studio and lists models, `fumbo ai use-local` picks
one; no key, no data leaves the machine, cloud BYOK still keyring/env
with redaction), one-binary desktop polish (fumbo-desktop --project /
--scope, first-run wizard for scope, CA and browser, project is one
.fumbo file), phone proxy one-tap cert check, interactive attack
graph (click a node to its history or issue, export SVG/PNG/JSON),
and a bounty writer for HackerOne, Bugcrowd and Intigriti one click
from an issue.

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


Phase 3 commands:

```bash
# Expanded active catalog (baseline/control/probe, budget required)
fumbo scan-active "https://target/item?id=1" --check sqli-bool --check sqli-time --budget 30 --scope target
fumbo scan-active "https://target/tpl?name=x" --check ssti --check cmdi --budget 30 --scope target
fumbo scan-active "https://target/fetch?url=x" --check ssrf --oast-base http://127.0.0.1:18080 --budget 10 --scope target
fumbo scan-active "https://target/xml?x=1" --check xxe --oast-base http://127.0.0.1:18080 --budget 10 --scope target
# Also: ldap, xpath, crlf, cors, host-header, cache, upload, cmdi-time

# Self-hosted OAST (Collaborator equivalent). Local lab:
fumbo serve --scope target --oast-http 127.0.0.1:18080 --oast-dns 127.0.0.1:15353
fumbo oast token --note ssrf-test
fumbo oast list
# On a VPS with your own domain: point the A record and NS delegation at
# the box, then run the listeners on the standard ports (needs root or
# setcap on Linux):
fumbo oast serve --http-addr 0.0.0.0:80 --dns-addr 0.0.0.0:53 --domain oast.example.com
# Callbacks then look like http://<token>.oast.example.com/ and DNS
# queries for <token>.oast.example.com. Interactions are stored in the
# project file; SSRF/XXE checks poll them automatically.

# API scanning
fumbo import-api openapi.json --scope target --send --budget 100
fumbo import-api openapi.yaml --base https://target --scope target
fumbo import-api collection.postman.json --scope target --send --budget 100
fumbo import-api service.wsdl --scope target
fumbo graphql https://target/graphql --budget 10 --scope target

# Parameter discovery, IDOR, JWT
fumbo param-mine "https://target/page" --budget 120 --scope target
fumbo idor "https://target/account?id=1" --cookie-a "session=A" --cookie-b "session=B" --budget 10 --scope target
fumbo jwt <token>                       # offline: alg none, expiry, weak secret
fumbo jwt <token> --wordlist words.txt

# PoC generation (Clickbandit equivalent)
fumbo poc csrf 42 --out csrf-poc.html    # auto-submit form from history
fumbo poc frame https://target/ --out frame-test.html

# Custom checks (BChecks-like) and filter expressions (Bambdas-like)
fumbo checks run my-checks.json "https://target/search?q=x" --budget 50 --scope target
fumbo checks run my-checks.toml --scope target
fumbo filter 'status == 200 && body contains "admin"'
fumbo filter 'method == POST && length > 1000 || header:x-cache contains HIT'

# Reporting, WebSocket frames, DOM
fumbo report --format html --out report.html
fumbo report --format markdown --out report.md
fumbo report --format json --out report.json
fumbo ws list                            # captured WebSocket frames
fumbo dom list                           # DOM extension reports
fumbo dom snippet                        # injectable DOM reporter JS
fumbo ai hunt-suggest                    # BYOK suggestions only, nothing sent
```

Custom check rule files are JSON (array, or `{"checks": [...]}`) or a small
TOML subset with `[[check]]` tables. Fields: `name`, `severity`,
`confidence`, `match_regex`, `location` (response, request, headers),
`payload` (empty means passive only), `cwe`, `remediation`. Active custom
checks send baseline, control and probe and only report when the probe
matches and the others do not.

Filter expressions support `status`, `method`, `host`, `path`, `length`,
`duration`, `body`, `req`, `resp`, `header:<name>` with `==`, `!=`, `>`,
`<`, `>=`, `<=`, `contains`, `matches`, combined with `&&`, `||` and
parentheses. This is the Bambdas-like slice: match/replace rules plus
response filtering. Arbitrary scripting is the plugin system below.

The DOM extension lives in `extension/` (Manifest V3, plain JS, load
unpacked). It hooks innerHTML, outerHTML, document.write/writeln,
insertAdjacentHTML, eval, Function, string setTimeout/setInterval,
location.assign/replace, jQuery.html and postMessage listeners without an
origin check, tracking location.hash/search, document.referrer/URL,
window.name and postMessage data, and reports flows to the local API,
which only accepts in-scope hosts. The injectable snippet (same code,
`fumbo dom snippet`) is proven live in headless Chrome: hash and
postMessage flows reached the API and became a finding. Honest limits:
substring taint tracking, and loading the MV3 extension itself is not yet
proven in a real browser (headless shell ignores extensions). v0.6 adds
clobbering and prototype-pollution coverage plus deeper sources/sinks.
Server-side
passive checks also flag scripts containing both DOM sources and sinks as
tentative hints.

WebSocket frames are captured after the handshake (client and server,
opcode and payload), listed with `fumbo ws list` or `/api/ws`, and client
text frames can be edited live with a match/replace rule whose target is
`websocket` (`fumbo rules add --target websocket --part all hello jambo`).
v0.6 adds hold-and-edit per text frame in the UI More tab and API,
with 120s auto-forward.

API import notes: OpenAPI 3 JSON and a YAML subset (nested maps, lists,
scalars; no anchors or multiline strings - convert those to JSON first),
Postman collection v2, and basic WSDL (operations become SOAP POST
skeletons; types are not resolved). Imported requests land in the site
map; `--send` sends them scope-gated within the budget, then passive
checks run.

Intruder payload positions are marked with section signs in the request
file, for example `GET /?id=` + section-sign + `1` + section-sign +
` HTTP/1.1`. Modes: `sniper`, `battering-ram`, `pitchfork`, `cluster-bomb`.

Phase 4 commands:

```bash
# Remaining active checks (same baseline/control/probe + budget rules)
fumbo scan-active "https://target/comment?text=hi" --check stored-xss --budget 20 --scope target
fumbo scan-active "https://target/redeem?code=X" --check race --budget 30 --scope target
fumbo scan-active "https://target/admin?x=1" --check auth-bypass --budget 10 --scope target
fumbo scan-active "https://target/api/config?x=1" --check prototype-pollution --budget 10 --scope target
fumbo scan-active "https://target/graphql?x=1" --check graphql-batch --budget 10 --scope target
fumbo scan-active "https://target/echo?q=hi" --check hpp --budget 10 --scope target
fumbo scan-active "https://target/api?data=x" --check deserialization --oast-base http://127.0.0.1:18080 --budget 10 --scope target
fumbo scan-active "https://target/page?x=1" --check smuggling --budget 10 --scope target
fumbo scan-active "https://target/profile?name=hi" --check second-order --budget 20 --scope target
# Race and stored-XSS checks plant canaries / spend one-time codes:
# use test accounts and codes you own, and clean up planted entries.

# Auth depth: session matrix, token extraction, opt-in default creds
fumbo session user-add alice --cookie "session=A"
fumbo session user-add bob --cookie "session=B"
fumbo authz-matrix "https://target/account?id=1" --budget 10 --scope target
fumbo session token-rule-add api --kind jsonpath --pattern access_token
fumbo default-creds https://target/login --budget 12 --i-have-permission --scope target
fumbo reset-tokens "https://target/reset?x=1" --samples 20 --budget 20 --scope target

# Plugins: any language over JSON stdin/stdout, or sandboxed WASM
fumbo plugin list
fumbo plugin registry plugins/registry.json
fumbo plugin passive plugins/example-passive/plugin.json
fumbo plugin active plugins/example-active/plugin.json "https://target/tpl?name=x" --param name --budget 10 --scope target
fumbo plugin match-replace plugins/example-active/plugin.json "debug=false"
cargo build --release --features wasm-plugins   # WASM host (wasmi, no imports)

# Agent hunt mode: AI or an MCP agent proposes, a human approves
fumbo hunt start "find auth bugs" --budget 200
fumbo hunt propose-ai 1                  # BYOK AI queues proposals, sends nothing
fumbo hunt status 1
fumbo hunt approve 1                     # only now does traffic flow
fumbo hunt reject 2
fumbo hunt kill 1                        # kill switch
fumbo hunt audit --hunt-id 1
# MCP equivalents: hunt_start, hunt_propose, hunt_status,
# hunt_approve, hunt_kill. Approval is audited with its actor.
# Deterministic planner loop (no AI needed): ranked proposals from the
# site map, params, tech fingerprint and scanner-brain history.
fumbo hunt plan 1 --seed https://target/ --scope target   # queues pending, sends no active traffic
fumbo hunt run 1 --approve-top 1 --scope target           # runs only what you approve, queues next round
# MCP equivalents: hunt_plan, hunt_run (approve_top 0 sends zero).

# Built-in labs (localhost only, intentionally vulnerable)
fumbo lab list
fumbo lab serve shop          # or api, auth; Ctrl-C stops
fumbo lab score shop          # expected vs found, percent

# Attack graph, bounty reports, phone setup, scanner brain
fumbo graph --out graph.json
fumbo report --format bounty --issue 12 --platform hackerone --out report.md
fumbo report --format bounty --issue 12 --platform bugcrowd
fumbo phone --qr-out phone-qr.svg
fumbo brain stats
fumbo brain mark-fp 12 --note "encoded in browser"
fumbo brain rank target.example

# Imports and export
fumbo import burp-xml burp-export.xml
fumbo import zap zap-report.json
fumbo import caido caido-export.json
fumbo import har history.har
fumbo export-burp-xml fumbo-export.xml

# Browser-driven crawl (local Chromium/Chrome only, never downloaded)
fumbo browser-crawl https://target/ --scope target --max-pages 50
# Set FUMBO_CHROME=/path/to/chrome if it is not on PATH.

# Locator, Inspector, Logger, CORS PoC, SMTP OAST
fumbo search "admin panel" --save admin-hunt
fumbo searches
fumbo inspect 42
fumbo logger --source scanner-active
fumbo poc cors https://target/api/me --out cors-poc.html
fumbo serve --scope target --oast-http 127.0.0.1:18080 --oast-smtp 127.0.0.1:12525
```

Import format honesty: Burp XML is the standard items export shape.
ZAP JSON varies by version; Fumbo accepts report/message arrays with
url/method/headers/body fields. Caido exports are not a stable public
spec; Fumbo accepts HAR plus JSON with rawRequest or url fields, and
says so in its error when a shape does not match.

Plugin trust: subprocess plugins run with your privileges, like Burp
extensions - only install plugins you trust. An active plugin only
proposes a payload and match regex; Fumbo sends baseline, control and
probe itself under scope and budget. WASM plugins run sandboxed with
no host imports (no disk, network or environment) when Fumbo is built
with `--features wasm-plugins`. The registry is a plain JSON index
(`plugins/registry.json`) you can host in any git repo; installing is
installing with `fumbo plugin install <name>` from the registry,
checksum-verified when pinned. See `plugins/README.md`.

v0.6 commands:

```bash
# Plugin store: static registry, checksum-pinned, no central store
fumbo plugin install example-headers
fumbo plugin update example-headers
fumbo plugin verify example-headers
fumbo plugin remove example-headers
fumbo plugin hash plugins/example-headers   # bundle sha256 for registry pins

# OAST self-host deploy bundle (Docker/systemd/install). Needs your
# own VPS and domain; management endpoints use FUMBO_OAST_AUTH_TOKEN.
fumbo oast deploy --out deploy/oast --domain oast.example.com

# Clickjacking recorder, browser launcher, HTTP/2 frames
fumbo poc clickjack-recorder https://target/ --out recorder.html
fumbo browser detect
fumbo browser launch --url https://target/ --proxy-addr 127.0.0.1:8080
fumbo h2 frames capture.bin
fumbo h2 build --frame-type PING --payload-hex 0011223344556677

# TLS versions/ALPN, client certificate, upstream proxy
fumbo tls show
fumbo tls set --versions tls13 --alpn h2,http/1.1
fumbo tls set --upstream-proxy socks5://127.0.0.1:1080
fumbo tls set --client-cert client.pem --client-key client-key.pem
# Client key PEM is stored in the project file. Treat it as a secret.

# Session rule chains per tool
fumbo session rule-add auth --tools scanner,crawler --action set-header --header X-Test --value 1 --order 1
fumbo session rule-list

# Profiles, schedules, CI export
fumbo profile list
fumbo profile run quick http://127.0.0.1:18081/ --scope 127.0.0.1
fumbo schedule add nightly --cron "17 3 * * 1" --profile standard --seed https://target/
fumbo schedule list
fumbo schedule run-due --scope target
fumbo ci export github --profile standard --out fumbo-scan.yml
fumbo ci export gitlab --profile standard

# Team collab: comments, assignees, tokens, project merge
fumbo team comment 12 "confirmed" --assignee ken
fumbo team comments --issue-id 12
fumbo team token-create alice
fumbo team export team.fumbo.json
fumbo team import team.fumbo.json
# Shared hunt queue: FUMBO_API_REQUIRE_TOKEN=1 fumbo serve ... then
# send Authorization: Bearer <redacted> on hunt/comment API routes.

# Inspector editor, target analysis, Academy, updates
fumbo inspect-edit 42 --param q=changed --send --scope target
fumbo analyze --out analysis.md
fumbo report --format target-analysis
fumbo academy list
fumbo academy show xss-reflected
fumbo update check
fumbo update verify fumbo-0.6.0-linux-x86_64 --sha256 <hash>
```

WebSocket hold-and-edit lives in the UI More tab and API
(`/api/ws/hold`, `/api/ws/pending`, forward/drop per frame, 120s
auto-forward). Infiltrator agents live in `infiltrator/` (Java source
plus build script, .NET guidance/source; neither compile-tested in
the build sandbox, which has no JDK or .NET SDK). Release process
and the unsigned-plus-checksums rationale: `docs/RELEASE.md`.
Academy lessons: `docs/ACADEMY.md`.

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
fumbo ai hunt-suggest              # hunt plan from issues + site map, suggestions only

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
| Proxy: WebSockets | done | v0.6: handshake, frame capture both directions, websocket match/replace rules, hold-and-edit per text frame with forward/edit/drop and 120s auto-forward, API and UI More tab |
| Proxy: HTTP/2 | done | Phase 2. ALPN h2 MITM with stream translation into the internal model; upstream client negotiates h2 for Repeater, crawler and scanner, HTTP/1.1 fallback. Tested against a local h2 origin both ways |
| Intercept hold/edit/forward/drop | done | MVP. API and UI, 120s auto-forward |
| Match and replace | done | MVP. Regex, request/response, head/body |
| Scope | done | MVP, and stronger: active tools default-deny, checked before any socket |
| Target / site map | done | Phase 2. Host to path tree with methods, params, statuses, in-scope flags. CLI, API, MCP, UI tab |
| Repeater | done | MVP. CLI, API, MCP, from file or history |
| Intruder: 4 attack types, full speed | done | MVP. Free, no throttling, concurrency limit, results saved |
| Decoder | done | MVP. Base64, URL, hex, HTML, MD5, SHA1, SHA256, JWT |
| Comparer | done | MVP. Line diff, files or history responses |
| Sequencer | done | Phase 4: entropy, charset, duplicates plus FIPS-style monobit, block frequency, runs, longest run and byte distribution tests with p-values; reset-token predictability sampling |
| Project files | done | MVP. SQLite `.fumbo` file, free |
| Search / Locator | done | Phase 4: substring search across history, issues and site map with snippets, saved searches, CLI/API/MCP/UI Search tab, plus filter expressions |
| Logger | done | Phase 4: every tool source in one log view, CLI/API/MCP/UI Logger tab, click through to history detail |
| Organizer | done | Phase 2. Collections, notes, colors, tags. CLI, API, UI tab |
| Inspector | done | v0.6: structured view plus in-place parameter editor for query, form and JSON params and headers, preview or scope-gated send. CLI inspect-edit, API, UI |
| Engagement tools (CSRF PoC, target analysis) | done | v0.6: CSRF PoC, clickjacking frame page and recorder PoC, CORS PoC, IDOR helper, authz matrix, target analysis report (hosts, endpoints, tech, auth/upload/API surface, top risks) CLI/API/UI/MCP |
| Scanner: crawler | done | Phase 2 BFS crawl plus Phase 4 browser-driven crawl via CDP to a local Chromium/Chrome (never downloaded), rendered DOM into site map, scope checked before navigation, JS-rendered links discovered in live test |
| Scanner: active audit checks | partial | v0.7 deep verified checks (second-order, auth bypass, deserialization certain with controls; smuggling firm differential) plus v0.6 context-aware payload variants and WAF-evasion encodings for XSS/SQLi/SSTI/cmdi/traversal/redirect, proven on filtered lab endpoints. Phase 4 catalog, Phase 4 catalog, all baseline/control/probe with hard budget and canary-only payloads: reflected and stored XSS, error/boolean/time SQLi, SSTI, command injection, SSRF/XXE via OAST, LDAP/XPath, CRLF, CORS, host header, cache, upload, open redirect, traversal, JWT, IDOR, GraphQL introspection/batch/depth, deserialization hint with OAST canary, request smuggling CL.TE/TE.CL timing hint, race burst, auth bypass hint, prototype pollution, HTTP parameter pollution, second-order hint, opt-in default credentials, reset-token predictability. Hints are labelled tentative; no gadget chains, no data extraction |
| Scanner: passive checks | done | Phase 2 set plus Phase 3 DOM source/sink hints and JWT issues found in traffic. Deduped, severity/confidence/CWE/remediation |
| Authenticated scanning, session handling, macros | done | v0.6: login macros, cookie jar, token extraction rules, per-user session matrix, ordered session rule chains per tool (set/remove header, merge cookie, extract-token) applied to scanner/crawler/hunt traffic |
| Content discovery | partial | Phase 2 path discovery plus Phase 3 parameter mining. No recursive forced browsing with extension lists yet |
| API scanning: OpenAPI, GraphQL, SOAP | partial | Phase 3 import/send plus Phase 4 GraphQL batching and depth checks. Deep schema fuzzing still planned |
| Collaborator / OAST | partial | v0.7: oast doctor (listeners, DNS live, records checklist), Caddy HTTPS deploy. Self-hosted HTTP/DNS/SMTP, token-protected management. SMTP/HTTP proven live; DNS parser unit tested, live UDP blocked in sandbox (EPERM), doctor proves it on your VPS. No public hosted instance: you still need a VPS and domain |
| DOM Invader | partial | v0.6: MV3 extension plus identical snippet, deeper sinks (srcdoc, href/src/action, DOMParser, createContextualFragment, insertAdjacentElement) and sources (cookie, pathname, history.state), DOM clobbering scan plus runtime check, prototype-pollution merge/JSON.parse hooks and canary, static scan hints. Substring taint; extension load itself unproven in a real browser |
| Clickbandit (clickjacking PoC) | done | v0.6: CSRF PoC, frame test page, clickjacking recorder PoC recording click coordinates with markers and standalone export, CLI and API |
| BChecks-like custom scan checks | partial | Phase 3 rule files plus Phase 4 plugin active hooks. No condition language yet |
| Bambdas-like scripting | partial | Phase 3 filter expressions plus Phase 4 plugin match-replace hooks (subprocess or WASM). No in-UI script editor yet |
| Extensions (BApp equivalent) | partial | v0.7: ed25519-signed registry (tamper refused), SHA-256 bundle pins, install/update/remove/verify/update-check CLI/API/UI/MCP, five example plugins. No central hosted store by design; registry is a file you host and sign |
| Reporting | done | Phase 3: HTML, JSON and Markdown reports with severity summary, evidence and history ids. CLI, API and UI tab |
| Agents / MCP | done | v0.8: 75 tools, every tool drivable by an agent inside scope/approval/budget gates, audit log with redacted args, hunt_plan/hunt_run, deep_checks, lab_run_external, oast_doctor, plugins, session, browser_launch, project_export. See docs/AGENT-MCP.md |
| Agent hunt planner loop | done | v0.5: deterministic crawl to passive to ranked proposals (param patterns, tech fingerprint, brain scores) to approval queue to execution to next round. CLI hunt plan/run, API, MCP, UI Hunt tab. Unapproved planning sends zero active traffic, proven in tests; approved run finds real lab vulns |
| Built-in lab targets | done | v0.5: shop (XSS/SQLi/redirect/traversal), api (IDOR/JWT/GraphQL/CORS), auth (password over HTTP, cookie flags, CSRF) served by Fumbo on 127.0.0.1 only, reset endpoint, scoreboard expected vs found. All three score 100 percent in integration tests |
| External lab proof | partial | Independent labs on loopback, budget 300: Juice Shop recall 1.0 (5/5), verified 5, 312 requests, scope escapes 0. DVGA (pinned a961308) recall 1.0 (4/4: graphql-introspection, graphql-batching-depth, missing-csp, reflected-xss), verified 11 of 20 findings, precision 0.55 (verified share, no FP ground truth), 108 requests, scope escapes 0. DVWA native no Docker (pinned 5c41a21, PHP 8.3 + MariaDB 10.11 loopback, authenticated security=low, budget 500) recall 1.0 (5/5: reflected-xss, sqli-error, path-traversal, cmdi, missing-csp), verified 17 of 38, precision 0.45, 559 requests, scope escapes 0. crAPI needs Docker, harness shipped, not run yet |
| Attack graph | done | v0.5: host/page/param/finding nodes, contains/has-param/finding-on/links-to edges, severity colors, click detail, UI Graph tab (inline SVG, no external assets), /api/graph, CLI export, MCP |
| Bounty report writer | done | v0.5: per-finding HackerOne and Bugcrowd markdown, title, severity with CVSS estimate labelled as estimate, summary, steps, redacted proof request/response, impact, remediation. CLI/API/UI/MCP; redaction proven in tests |
| Phone proxy QR | done | v0.5: locally generated QR (qrcode crate, no external service) to a setup page with CA download and Android/iOS steps, LAN IP detection, same-Wi-Fi and CA trust warnings, explicit 0.0.0.0 bind guidance only. UI Phone tab, CLI, API, MCP |
| Scanner brain | done | v0.5: outcome store per check/host/tech fingerprint, false-positive marking CLI/API/UI/MCP, ranking proven checks first and FP-prone demoted, calibration stats. Never suppresses a finding |
| Desktop app (Tauri) | partial | v0.7: fumbo-desktop launcher binary (starts core, chromeless app window, proven on Linux), install scripts Linux (.desktop/.deb) and Windows (per-user + NSIS). Tauri config/icons/sidecar remain; Tauri binary not built in sandbox (missing WebKitGTK), build on a real OS with desktop/build.sh |
| Infiltrator agents | partial | v0.7: Java agent compile-tested with Temurin JDK 21 and run against a local Java lab; callback recording blocked by sandbox TCP policy for Java, needs one normal-machine run. .NET guidance/source, no .NET SDK in sandbox; full bytecode instrumentation not bundled |
| Embedded browser | partial | v0.7: one-click launch loads DOM extension (--load-extension) in isolated proxied profile, CA trust guidance, lab-only insecure flag. Not a bundled browser engine; uses your installed browser |
| HTTP/2 raw frame editor | partial | v0.7: parse/build frames plus live HEADERS injection into an h2c connection (fumbo h2 inject, fixture tested, scope-gated). Injection into an existing TLS MITM h2 connection still not done |
| TLS settings, client certs, upstream proxy | done | v0.6: TLS versions and ALPN, client certificate mutual TLS with PEM validation, upstream HTTP CONNECT and SOCKS5 (no-auth) wired into client paths, fake-upstream tests. Authenticated SOCKS5 not supported yet |
| Scan profiles and scheduling | done | v0.6: quick/standard/deep/api/passive-only plus custom profiles, cron-like schedules checked every minute in serve, run-due, GitHub/GitLab CI YAML export |
| Team collaboration | partial | v0.6: issue comments and assignees, API tokens (hash only), shared hunt queue token auth, project export/import merge with dedup. No realtime multi-user server |
| Auto-update | done | v0.8.4: one click, then silent in-place update. Portable zip/tarball/deb/dmg downloaded, SHA-256 verified (digest or SHA256SUMS, refuses unverified), progress bar, hidden helper closes core+desktop, renames locked exe aside, replaces install, relaunches with What's New. No installer wizard. NSIS closes running Fumbo and upgrades existing installs silently |
| Signed installers | partial | v0.6: unsigned artifacts plus SHA256SUMS and release scripts for Linux/macOS/Windows. Signing certificates cost money; see docs/RELEASE.md. No fake signing claims |
| Academy / training | done | v0.6: seven lessons on the built-in labs with done tracking, CLI/API/UI and docs/ACADEMY.md |
| BYOK AI bug-finding help | partial | Phase 4 plus polish: hunt mode proposals from BYOK AI into the approval queue. OpenAI-compatible, Anthropic and Gemini request shapes, auth headers, redaction and response parsing all verified against local mock providers; live provider keys still untested |
| Scope at the socket | done | MVP for active tools; proxy passthrough/refuse modes |
| Agent approval queue, budgets, audit log | done | Phase 4: approval queue, per-hunt budget, kill switch, audit log table, CLI/API/UI Hunt tab and MCP tools. Nothing auto-sends without approval |
| Self-hosted OAST | done | Phase 3, see Collaborator row. Free, runs on your VPS or laptop |
| WASM plugins | done | Polish: wasmi host behind `--features wasm-plugins`, sandboxed with no imports, real example plugin source plus shipped plugin.wasm in plugins/example-wasm, passive/active/match-replace hooks proven end to end by feature-gated tests, findings land in the store |
| Import/export HAR, Burp XML, ZAP, Caido | partial | Phase 4: HAR import/export, Burp XML import and export, ZAP JSON and Caido JSON/HAR import. ZAP and Caido shapes vary by version, so those two are best-effort with honest errors |

## Roadmap

- Phase 1 (this MVP): proxy, history, scope, Repeater, Intruder, Decoder,
  Comparer, Sequencer, match/replace, intercept, API, UI, MCP, BYOK AI slice.
- Phase 2 (delivered): HTTP/2 proxy MITM and upstream client, site map
  tree and UI, Organizer, crawler, passive checks, first active checks
  with negative controls, authenticated session handling with login
  macros, content discovery, HAR import/export, AI triage and site-map
  suggestions.
- Phase 3 (delivered): expanded active catalog, self-hosted OAST,
  API scanning, parameter mining, DOM extension and snippet, Clickbandit
  and CSRF PoC, custom check rules, filter expressions, reporting,
  WebSocket frame capture and rule edit, JWT checks, IDOR helper, AI
  hunt suggestions.
- Phase 4 (delivered): remaining active checks, plugins, agent hunt
  mode, Burp XML / ZAP / Caido import, browser-driven crawl, session
  matrix and token extraction, sequencer FIPS tests, Logger, Inspector,
  Locator, SMTP OAST, Tauri scaffold, release prep.
- Polish (delivered, repo still private): WASM plugin end to end with
  shipped example, DOM snippet proven in headless Chrome with expanded
  sinks/sources, Anthropic/Gemini mock-verified, HTTP robustness caps
  (head/body/chunk limits, malformed refusal, read timeout), 50-parallel
  proxy and 10k-row history search tests, UI loading/empty states and
  intercept keys, quickstart/security/contributing docs and examples,
  clippy and fmt clean. DNS OAST live loopback still blocked by sandbox
  UDP (EPERM) with an ignored live test ready for a real machine.
- v0.5.0 (delivered): hunt planner loop, built-in labs with
  scoreboards, attack graph, bounty report writer, phone QR setup,
  desktop app completion plus launchers, scanner brain.
- v0.6.0 (delivered): plugin store, OAST self-host deploy with auth,
  payload variants, DOM clobbering/prototype pollution, clickjacking
  recorder, Infiltrator sources, browser launcher, h2 frame editor,
  TLS/client certs/upstream proxy, session rule chains, profiles and
  scheduling with CI export, team collab basics, WebSocket
  hold-and-edit, Inspector editor, target analysis, opt-in update
  check, unsigned release scripts, Academy.
- Beyond v0.6: public release and per-OS CI proof, packaged desktop
  installers built on real OSes, MV3 extension load proof in a real
  browser, live DNS OAST on a VPS domain, deep API schema fuzzing,
  custom check condition language, live AI provider key tests,
  Infiltrator compile proof on JDK/.NET machines, h2 live frame
  injection, authenticated SOCKS5.

## Architecture

Rust workspace, two crates:

- `fumbo-core`: scope, HTTP message model, SQLite project store, Decoder,
  Comparer, Sequencer, Intruder planning, match/replace, AI redaction,
  URL handling and HTML/JS extraction, passive checks and findings,
  site map, Organizer, cookie jar and session config, HAR import/export,
  soft-404 clustering, JWT checks, reporting, PoC generation, custom
  check rules, filter expressions, DOM scanning, API spec parsing
  (OpenAPI/Postman/WSDL), OAST/WebSocket/DOM store. No sockets, unit
  tested.
- `fumbo`: the single binary. Custom MITM proxy on tokio and rustls
  (chosen over hudsucker/rama so scope, intercept and history hooks sit
  exactly where Fumbo needs them, and the dependency surface stays small
  and cross-platform), HTTP/2 via the h2 crate translated into the same
  internal message model, CA handling with rcgen, scanner engine
  (crawler, passive runner, active checks including the Phase 3 catalog,
  discovery, parameter mining, GraphQL, IDOR, session handling), OAST
  HTTP/DNS/SMTP listeners, localhost API with embedded tabbed UI
  (History, Site map, Issues, Organizer, Intercept, OAST, API import,
  Report, Hunt, Logger, Search, Labs, Graph, Phone, More), MCP stdio server,
  BYOK AI layer with
  OS keyring, subprocess/WASM plugin host, agent hunt mode, CDP browser
  crawl. The DOM extension in `extension/` is plain JS with no build
  step; example plugins live in `plugins/`; the Tauri scaffold in
  `desktop/` is excluded from the workspace.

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
- Subprocess plugins are trusted local code with your privileges.
  WASM plugins are sandboxed with no host imports.
- Hunt proposals send nothing until a human approves them; approvals,
  rejections, kills and spend are audit logged with the actor.
- Session user cookies and extracted token values live in the project
  file; listings hide cookie values. Protect the `.fumbo` file.
- Default credential checks are opt-in (`--i-have-permission`), tiny
  list, one login form, budget capped. Race and stored-XSS checks use
  canaries on test accounts you own.
- Browser crawl uses a throwaway profile and never downloads a
  browser. SMTP OAST records callbacks and relays nothing.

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
MITM translation; and a Phase 3 vulnerable fixture proving boolean/time
SQLi, SSTI, command injection, SSRF and XXE OAST callbacks, LDAP/XPath,
CRLF, CORS, host header, cache and upload findings, parameter mining,
GraphQL checks, IDOR compare, OpenAPI import and send, and WebSocket
frame capture with rule edit through the proxy; and a Phase 4 fixture
proving deserialization, smuggling timing, race, stored XSS, auth
bypass, prototype pollution, GraphQL batching, HPP and second-order
findings, the authz matrix, opt-in default credentials, reset-token
predictability, token extraction auto-apply, example plugins, hunt
approval/kill/audit, mock-AI proposals sending nothing, SMTP OAST and
browser crawl against headless Chrome when present and graceful failure without it. Unit tests cover URL
handling, HTML/JS extraction, passive checks, findings dedup, site map,
cookie jar, soft-404 clustering, HAR, JWT weak secrets, reporting, PoC
generation, custom checks, filter expressions, API spec parsing and DNS
packet handling.

## Donate

Fumbo is free and open source. If it saves you a Burp Pro licence,
consider supporting algorethmpwd, its author. Check the network before sending
crypto; transfers cannot be reversed.

- M-Pesa Till: `4402875`
- BTC (Bitcoin): `15MG2nFd9mpx1x2oR2shBfqiNjeo4VWEqk`
- USDT (TRC20): `TKtLZjLbsWa8st3Zr6qwzAewD1x5bdcFGs`
- USDT (ERC20): `0x8c0b61567ab141f129fa114d0d74951b37290ac1`
- USDT (BEP20): `0x8c0b61567ab141f129fa114d0d74951b37290ac1`

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 algorethmpwd
and Fumbo contributors.
