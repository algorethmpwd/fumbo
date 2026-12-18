# Changelog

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
