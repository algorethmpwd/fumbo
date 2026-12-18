# Changelog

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
