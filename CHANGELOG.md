# Changelog

## 0.8.5 - intercept that explains itself

- Intercept page now shows a big held queue count, an editable raw
  request with Forward edited / Drop / Forward all / Drop all, held
  age, and WebSocket frames in the same place. Refresh is 1s and
  never wipes an edit in progress.
- Why box: if nothing is held it says exactly why - intercept off,
  no traffic reached Fumbo (FoxyProxy profile/bypass steps), last
  host out of scope (one-click add to scope), or TLS failed because
  the Fumbo CA is not trusted yet. Proxy/CONNECT/TLS/held/forwarded/
  dropped/out-of-scope counters included.
- Intercept toggle persists in the project across restarts.
  Turning intercept off forwards everything held instead of
  hanging the browser. An edited request that does not parse is
  refused and stays held instead of silently forwarding the original.
- Proven live: HTTP and HTTPS MITM requests held, edited, forwarded
  and dropped through the real proxy in tests.

## 0.8.4 - silent in-place updates, no installer wizard

- Update button now truly silent after one click: downloads the
  portable package (Windows zip, Linux tarball/deb, macOS dmg),
  verifies SHA-256, shows a progress bar, extracts to temp, then a
  hidden helper closes Fumbo core + desktop, renames any locked exe
  aside, replaces the installed files in place and relaunches with
  What's New. No NSIS wizard, no folder prompt, no terminal.
- Windows installer also closes running Fumbo before writing files
  (fixes "Error opening file for writing" on fumbo.exe), renames
  locked exes aside, and upgrades an existing install silently and
  relaunches, so updating from older versions is silent too.
- Linux: tarball payload replaces the install in place; a .deb
  payload is extracted to a per-user install when the system dir is
  not writable, no dpkg/admin prompt. macOS: dmg is mounted, the app
  copied over the old install, detached, relaunched.

## 0.8.3 - one title bar, clean Settings, AI panel, MCP docs

- One title bar only: Windows desktop app is a native frameless
  window (tao + wry/WebView2, free), Fumbo dark menu bar is the
  title bar with lime icon, drag, minimize/maximize/close and edge
  resize. No white native bar, no terminal. Browser fallback keeps
  the native bar only, in-page controls hidden.
- Decluttered UI: short labels, tables/cards, detail behind
  expandable help. Settings is AI / Plugins / Profiles / Updates,
  advanced collapsed. No more text walls.
- AI Settings panel: provider picker (OpenAI-compatible, Anthropic,
  Gemini, Ollama, LM Studio), model, base URL, API key saved to the
  OS keyring only (never shown or logged), Test connection, local
  detect, and an Ask box that can call Fumbo tools safely: read-only
  tools run at once, scans become hunt proposals needing approval,
  scope and budget enforced, zero traffic before approval.
- Donate button in app (toolbar and Help): M-Pesa Till and crypto
  copy buttons with QR, same as the website.
- Scope is visible: prominent Scope button and add-host input in the
  top bar, scope manager in Target tab, wildcard support, saved in
  the project, empty-scope warning and first-run prompt.
- CA setup wizard in app (Help / CA setup) and docs: download CA,
  Chrome/Edge, Firefox, Windows, macOS, Android/iOS steps, proxy
  127.0.0.1:8080, FoxyProxy profile, verify in History,
  troubleshooting cert warnings.
- Website: MCP section with copy-paste Claude/Codex/generic agent
  setup, Docs section (quickstart, proxy CA, scanner,
  Repeater/Intruder, Collaborator, MCP, AI BYOK, labs, FAQ).

## 0.8.2 - app icon, no terminal, premium website, CI fixes

- Proper Fumbo app icon everywhere: lime F + magnifier on dark,
  multi-size .ico embedded in fumbo.exe and fumbo-desktop.exe,
  installer/uninstaller/shortcut/Add-Remove icons.
- No terminal window: desktop app is a Windows GUI-subsystem app,
  the core server runs hidden with logs in ~/.fumbo/fumbo.log,
  closing the app window stops the core. Linux/macOS launchers
  Terminal=false / nohup. CLI `fumbo serve` unchanged for devs.
- Website: premium lime POWER hero, layered grid/noise/gradient
  mesh background, parallax shapes, combo circle.
- CI fixes: macOS CA race (unique test dirs, atomic CA write,
  corrupt CA regenerates), Windows registry CRLF signature
  normalization plus .gitattributes eol=lf.

## 0.8.1 - installer, auto-update, open source

- Windows installer exe (NSIS, per-user, Start Menu + Desktop
  shortcuts, uninstaller), portable zip, Linux .deb/tarball.
- Auto-update: `fumbo update check|install --yes` and Settings >
  Updates. Public feed at
  https://algorethmpwd.github.io/fumbo/releases/latest.json,
  configurable via --feed / FUMBO_UPDATE_FEED; private-repo token via
  FUMBO_GITHUB_TOKEN. Downloads installer, verifies SHA-256 (release
  digest or SHA256SUMS, refuses unverified), launches on explicit
  user action only. Mock-release tests included.
- CI: release.yml builds/tests/packages Linux, macOS, Windows on a
  v* tag and publishes a GitHub Release with SHA256SUMS.
- Open source: MIT LICENSE, donation wallets in README and website,
  website at https://algorethmpwd.github.io/fumbo/ with lab
  scoreboard proof and downloads.

## 0.8.0 - surpass pack (scoreboard proof, full speed, local AI)

- Lab scoreboard public proof: Scoreboard tab plus
  `fumbo scoreboard export --format markdown|html|json|badge`,
  docs/SCOREBOARD.md and docs/scoreboard-badge.svg generated from
  real results (Juice Shop 5/5 verified 5/12, 312 requests; DVGA
  4/4 verified 11/20, 108 requests; DVWA 5/5 verified 17/38, 559
  requests; scope escapes 0; crAPI not run, needs Docker). Recall
  is vs each lab catalog, verified share is not labelled precision,
  reproduce instructions per lab.
- Free full-speed everything: `fumbo perf` measures Intruder and
  scanner requests/second on a local lab plus history search; no
  artificial delay or throttle in any tool (user budget, user
  delay_ms default 0, user concurrency only; Intruder default
  concurrency raised to 50). Scope-at-socket audit
  (`fumbo scope-audit`) with a counting-listener test proving
  out-of-scope targets receive zero connections from active tools.
- BYOK local AI first-class: `fumbo ai detect` auto-detects Ollama
  (11434) and LM Studio (1234) and lists models, `fumbo ai
  use-local` picks one, model picker in Settings / More. No key,
  no data leaves the machine; cloud BYOK unchanged (keyring/env,
  redacted, optional).
- One binary desktop polish: fumbo-desktop --project/--scope,
  first-run wizard (scope, CA, browser) on the Dashboard, project
  info API. Phone proxy: one-tap cert check page and Phone tab
  status (proxied requests and cert check seen). Attack graph:
  click a node to its history or issue, export SVG/PNG/JSON.
  Bounty writer: HackerOne, Bugcrowd and Intigriti templates one
  click from an issue, evidence, estimated CVSS, redaction.
- MCP grows to 75 tools (scoreboard, perf_benchmark, scope_audit,
  ai_detect_local), generic agent surface.


## Unreleased - DVWA lab proof

- DVWA run natively, free, no Docker (pinned 5c41a21, PHP 8.3 +
  MariaDB 10.11, loopback 127.0.0.1:8081, authenticated admin,
  security=low, budget 500): recall 1.0 (5/5: reflected-xss,
  sqli-error, path-traversal, cmdi, missing-csp), verified 17 of 38
  findings, precision 0.45 (verified share, no FP ground truth),
  559 requests, scope escapes 0. First run recall was 0.25. Fixes,
  no gate weakening: crawler never follows logout/destructive links
  (it logged itself out mid-scan); POST form active checks with a
  reserved budget slice (cmdi exec form is POST); form action="#"
  inventory; sqli status differential for suppressed PHP errors;
  deep/absolute traversal variants; variant budget reserve with
  high-value classes first. Setup: scripts/dvwa-native.sh.
  Recall is vs 5 catalogued classes, not all DVWA modules.
  crAPI still needs Docker.

## Unreleased - DVGA lab proof

- DVGA run on loopback (pinned a961308, budget 300): recall 1.0
  (4/4 expected checks), verified 11 of 20 findings, precision 0.55
  (verified share, no FP ground truth), 108 requests, scope
  escapes 0. First run recall was 0.5; two honest fixes, no gate
  weakening: catalog/mapping used a check id the scanner never emits
  (graphql-batching vs graphql-batching-depth), and the external lab
  runner now sends the GraphQL introspection/suggestion check when a
  GraphQL endpoint is in scope.

## 0.7.0 - Functionality upgrades (all 10 + full MCP)

- External lab scoreboard: Juice Shop, DVGA, crAPI, DVWA catalog with
  run hints; `fumbo lab run-external --lab juice-shop --url ... --budget N`
  crawls, passive and active scans, scores verified/precision/recall/
  requests/scope escapes. UI scoreboard in Labs tab.
- Desktop: `fumbo-desktop` launcher binary (starts core, opens
  chromeless app window), Linux install script + .desktop + .deb,
  Windows per-user install script + NSIS script. Tauri config remains;
  Tauri binary still needs a real OS build (WebKitGTK).
- Collaborator: `fumbo oast doctor` (listeners, DNS live check, exact
  DNS records), deploy bundle gains Caddyfile (free Lets Encrypt) and
  DNS checklist. Public instance still needs your VPS and domain.
- Deep verified checks: second-order, auth bypass and deserialization
  (OAST) confirmed certain with negative controls; smuggling
  differential repeated to firm. `fumbo lab deep`, Scanner tab button.
- Browser: launch loads the DOM extension (--load-extension) in the
  isolated proxied profile.
- Session handling everywhere: token extraction, rule chains, cookie
  jar and auto re-login now apply in Repeater and Intruder too.
- HTTP/2: live HEADERS frame injection into an h2c connection
  (`fumbo h2 inject`), scope-gated, fixture tested.
- Plugin store: ed25519-signed registry (tamper refused), 5 example
  plugins, update check.
- Speed: history/findings indexes, 100k benchmark (`fumbo benchmark`),
  scan pause/resume/cancel, WAL crash recovery state.
- MCP: 71 tools, every tool drivable by an agent (any MCP
  client) inside scope/approval/budget gates, audit log of every
  call with redacted arguments. See docs/AGENT-MCP.md.

## 0.6.2 - Desktop UI redesign

- Rebuilt the shell as a compact native desktop tool: menu bar,
  toolbar, status bar, open-tool tab strip, flat neutral surfaces,
  single orange accent, 12-13px text, sharp corners. No card grid,
  no gradients, no glowing buttons, no emoji icons (inline SVG line
  icons instead).
- Dashboard is now a Project overview: project facts, issues by
  severity with bars, recent activity and latest issues tables,
  quick actions list.
- History: sortable dense table, right-click context menu (Open,
  Send to Repeater/Intruder/Organizer, Copy URL), request/response
  panes with line numbers.
- Repeater: multiple request sub-tabs, editor line-number gutter,
  numbered response pane.
- Toast notifications, dark/light theme and compact/comfortable
  density toggles persisted in the browser, terse empty states.

## 0.6.1 - Visible tools UI

- Burp-like visible top tabs: Dashboard, Proxy / History, Target /
  Site map, Repeater, Intruder, Scanner / Issues, Collaborator,
  Decoder, Comparer, Sequencer, Organizer, Hunt, Labs, Graph, Phone,
  More. Intercept, API import, Report, Logger and Search sit in a
  second row. Nothing important hides in More.
- Dashboard home with a big card per tool and live counts.
- History rows show status, length and time; clicking a row shows
  request AND response side by side with Pretty/Raw toggle and
  Send to Repeater / Intruder / Organizer buttons.
- Repeater tab: editable raw request, host/port/TLS, Send, full
  response pane, send history, load from history. Scope checked.
- Intruder tab: payload positions, payload list, attack type,
  results table with status and length.
- OAST tab renamed Collaborator: explains the server callback,
  Generate payload shows copyable payload URL and host, Poll
  interactions, listener status.
- Decoder, Comparer and Sequencer tabs wired to the engine, with
  new /api/comparer and /api/sequencer endpoints.

## 0.6.0 - Burp gaps

- Plugin store: static git-hostable registry with SHA-256 bundle pins,
  install/update/remove/verify/hash CLI, API and UI More tab, three
  example plugins. Checksum mismatch refuses install. No central
  hosted store, no fake service.
- Collaborator equivalent self-host: `fumbo oast deploy` writes
  Docker, compose, systemd and install bundle; OAST management
  endpoints (mint token, list interactions) require
  FUMBO_OAST_AUTH_TOKEN when set, callbacks stay open. You still need
  a VPS and a domain; Fumbo runs no public infra.
- Scanner depth: context-aware payload variants for XSS, SQLi, SSTI,
  command injection, traversal and redirect, including WAF-evasion
  encodings, each with inert control and budget accounting. Filtered
  lab endpoints (svg stripped, double-quote SQL, double-decode
  traversal, protocol-relative redirect) prove variants catch what
  first payloads miss. Labs still score 100 percent.
- DOM Invader slice: clobbering scan and runtime check, DOM prototype
  pollution merge/JSON.parse hooks plus canary check, deeper sources
  (cookie, pathname, history.state) and sinks (srcdoc, href/src/action
  assignment, DOMParser, createContextualFragment,
  insertAdjacentElement). Snippet and extension stay identical.
- Clickbandit-style clickjacking recorder PoC with click coordinates,
  markers and standalone export. CLI, API.
- Infiltrator agents: Java agent source plus build script and .NET
  guidance/source reporting SQL/command/file events to OAST. Honest
  gap: no JDK or .NET SDK in the build sandbox, so neither is
  compile-tested there; full bytecode instrumentation not bundled.
- Embedded browser launcher: detects Chrome/Chromium/Edge, isolated
  profile, proxy preconfigured, CA trust guidance, lab-only insecure
  flag with loud warning. CLI, API, UI.
- HTTP/2 raw frame view/editor basics: parse frames (preface skipped),
  build frames, CLI and API. Live injection into an existing MITM h2
  connection is not done yet.
- TLS settings (versions, ALPN), client certificates for mutual TLS,
  upstream HTTP CONNECT proxy and SOCKS5 upstream, wired into the
  client paths. CLI tls show/set, API, UI. Client key PEM lives in
  the project file; treat it as a secret.
- Session handling rule chains per tool (set/remove header, merge
  cookie, extract-token) applied in order to scanner/crawler/hunt
  traffic, plus existing login macros and token rules.
- Scan profiles (quick, standard, deep, api, passive-only, custom),
  cron-like schedules checked every minute inside serve, run-due CLI,
  GitHub/GitLab CI YAML export.
- Team collab basics: issue comments and assignees, API tokens (hash
  only stored), shared hunt queue token auth when
  FUMBO_API_REQUIRE_TOKEN=1, project export/import merge with dedup.
- WebSocket hold-and-edit per text frame with forward/edit/drop,
  120s auto-forward, API and UI More tab.
- Inspector in-place parameter editor for query, form and JSON params
  plus headers, preview or scope-gated send. CLI, API, UI.
- Target analysis report: hosts, endpoints, params, tech, auth,
  upload and API surface, top risks, suggested next steps.
- Auto-update check: opt-in GitHub releases check, checksum verify,
  never silent, never installs.
- Signed installer guidance: signing certs cost money, so unsigned
  artifacts plus SHA256SUMS and release scripts. See docs/RELEASE.md.
- Academy: seven built-in lessons using the labs with done tracking,
  CLI, API, UI, docs/ACADEMY.md.
- MCP grows to 50 tools. UI gains a More tab.

## 0.5.0 - seven upgrades beyond parity

- Agent hunt planner loop: deterministic crawl, passive, ranked
  proposals from site map/params/tech fingerprint/scanner brain,
  approval queue, execution of approved proposals only, next-round
  proposals. CLI `hunt plan` / `hunt run --approve-top N`, API, UI,
  MCP hunt_plan/hunt_run. Generic: any MCP agent or BYOK AI can add
  proposals; neither is required. Unapproved planning sends zero
  active traffic (tested); approved runs find real lab vulns.
- Built-in labs: shop, api and auth vulnerable apps served by Fumbo
  on 127.0.0.1 only, reset endpoint, expected-findings scoreboard
  (`fumbo lab list|serve|score`, UI Labs tab, API, MCP). All three
  labs score 100 percent in integration tests.
- Attack graph: host/page/param/finding nodes with contains,
  has-param, finding-on and links-to edges, severity colors, click
  detail. UI Graph tab (inline SVG), /api/graph, `fumbo graph`, MCP.
- Bounty report writer: HackerOne and Bugcrowd markdown per finding
  with CVSS estimate labelled as an estimate, steps, redacted proof
  traffic, impact and remediation. CLI, API, UI buttons, MCP.
- Phone proxy setup: locally generated QR code (free qrcode crate)
  to a setup page with CA download and Android/iOS steps, LAN IP
  detection, trust warnings, explicit bind guidance. UI Phone tab.
- Desktop app: complete Tauri config, favicon icons
  (PNG/ICO/ICNS), Win/mac/Linux bundle config, sidecar start/stop,
  loading frontend, build scripts, double-click launchers for
  Windows/macOS/Linux. Sandbox cargo check stops on missing
  gdk-3.0/WebKitGTK; build on a real OS.
- Scanner brain: outcome store per check/host/tech fingerprint,
  false-positive marking, ranking that promotes proven checks and
  demotes FP-prone ones, calibration stats. Never hides a finding.
- MCP grows from 35 to 44 tools. Bare-host crawl seeds accept
  example.com and assume https.

## Unreleased - polish pass (repo still private)

- WASM plugin end to end: real example source plus shipped 38 KB
  plugin.wasm, passive/active/match-replace proven by feature-gated
  tests, findings land in the store.
- DOM reporter expanded sinks (eval, Function, string timers,
  location.assign/replace, jQuery.html, postMessage listeners) and
  sources (postMessage, document.URL, window.name); snippet proven
  live in headless Chrome, extension load still unproven.
- Anthropic and Gemini providers verified against local mocks:
  request shape, auth headers, redaction, response parsing.
- HTTP robustness: head/body/chunk caps with plain errors, malformed
  start line and chunk size refused, truncated body is an error,
  configurable read timeout. 50-parallel proxy and 10k-row history
  search tests.
- UI: header logo, loading and empty states, busy buttons, intercept
  forward/drop keys (f/d), issue evidence history link.
- Docs: quickstart, SECURITY, CONTRIBUTING, issue templates in docs/,
  examples (custom check, hunt, plugin).
- clippy clean, cargo fmt clean. DNS OAST live loopback still blocked
  by sandbox UDP (EPERM); ignored live test ready for a real machine.

## 0.4.0 - Phase 4 final parity

- Active checks: deserialization hints (marker plus OAST canary),
  request smuggling CL.TE/TE.CL timing probes, race condition bursts,
  stored XSS confirmation, auth bypass hints, prototype pollution,
  GraphQL batching/depth, HTTP parameter pollution, second-order hints.
- Opt-in default credential check (tiny list, one form, permission
  flag required) and reset-token predictability sampling.
- Plugins: subprocess protocol for any language (passive, active,
  match-replace hooks), sandboxed WASM host behind the
  `wasm-plugins` cargo feature, example plugins, JSON registry index.
- Agent hunt mode: approval queue, per-hunt budget, kill switch,
  audit log, CLI/API/UI and MCP tools hunt_start, hunt_propose,
  hunt_status, hunt_approve, hunt_kill. AI proposes, human approves.
- Imports: Burp XML (import and export), ZAP JSON, Caido JSON/HAR.
- Browser-driven crawl via CDP with a local Chromium/Chrome.
- Session depth: token extraction rules auto-applied, per-user
  session matrix for authorization comparison.
- Sequencer FIPS-style tests (monobit, block frequency, runs,
  longest run, byte distribution), Logger tab, Inspector, Locator
  search with saved searches, CORS PoC generator.
- SMTP OAST listener. DNS OAST live loopback retested.
- Tauri desktop scaffold in desktop/ (not built or shipped yet).
- Cross-compile checks for Windows GNU and macOS arm64 targets.

## 0.3.0 - Phase 3 full scanner

- Expanded active catalog, self-hosted OAST, API scanning, parameter
  mining, DOM extension, reporting, WebSocket frames, JWT checks,
  IDOR helper, AI hunt suggestions.

## 0.2.0 - Phase 2 scanner foundation

- Crawler, site map, passive checks, first active checks, HTTP/2,
  authenticated sessions, content discovery, Organizer, HAR.

## 0.1.0 - MVP

- MITM proxy, history, scope, Repeater, Intruder, Decoder, Comparer,
  Sequencer, intercept, API, UI, MCP, BYOK AI slice.
