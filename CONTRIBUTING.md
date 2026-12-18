# Contributing to Fumbo

Thanks for helping. Fumbo is a free, clean-room, Rust intercepting
proxy and web security testing toolkit. The floor is full feature
parity with the leading commercial toolkit, Community and Professional
editions, and then more - with scope enforced before any socket opens,
a free full-speed Intruder and scanner, self-hosted out-of-band
testing, WASM plugins, and optional bring-your-own-key AI help.

Rules that apply to every contribution:

- Free only. No paid tools, paid plans, trials that turn paid, or
  paid-only dependencies. Dependencies must be free-licensed and
  mainstream; prefer the standard library and crates already in the
  workspace.
- Clean room. Do not copy code, text, icons, or assets from any
  commercial proxy product, and do not use their trademarks. Implement
  from behaviour, public specs, and your own testing against labs you
  own.
- Honest docs. Nothing is marked done unless it is tested. Partial
  means a working slice with named gaps. If a check only produces a
  hint, label it tentative in code, UI, and docs.
- No em dashes anywhere - plain hyphens only, in code, docs, comments,
  commit messages, and UI text. This includes en dashes used as
  punctuation. Check your diff before you open a pull request.
- Safety gates are not optional. Active traffic must be scope-checked
  before any socket opens, must respect an explicit request budget,
  and must use canary payloads. No data extraction, no gadget chains,
  no unbounded scan mode. AI keys stay in the OS keyring or
  environment, never in the project database, config, logs, or tests.
- Only test against systems you own or have written permission to
  test. Fixtures and labs in this repo are local and self-hosted.

## Build

You need Rust stable from https://rustup.rs (free). On Windows use the
MSVC toolchain. See `docs/INSTALL.md` for per-OS notes.

```bash
git clone <your-fumbo-repo> fumbo
cd fumbo
cargo build --release
./target/release/fumbo serve --scope example.com
```

Optional WASM plugin host:

```bash
cargo build --release --features wasm-plugins
```

Fumbo must run on Debian and other Linux, macOS, and Windows. Do not
add OS-specific code without a fallback or a clear cfg gate, and say
in your pull request which OSes you actually tested on. CI builds and
tests on Ubuntu, macOS, and Windows; a green local run on one OS is
not proof for the other two.

## Test, clippy, fmt

Run all of these before you open a pull request, and paste the real
output summary (test counts, failures) in the pull request. Proof, not
praise: if something fails or is untested, say so plainly.

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

To fix formatting: `cargo fmt --all`. Do not hand-format around rustfmt,
and do not silence a clippy warning without a comment that explains why.

Tests live next to the code (unit tests in `fumbo-core`, which has no
sockets) and in `crates/fumbo/tests/` (integration tests that start
local origins and a vulnerable lab fixture). New behaviour needs a test
at the lowest level that proves it:

- Parsing, matching, findings, reporting, scope logic: unit test in
  `fumbo-core`.
- Proxy, crawler, scanner, OAST, plugins, hunt mode: integration test
  against a local fixture. Assert the negative control too - a check
  that fires on the control or baseline is a false positive factory.
- Scope and budget gates: a test that proves refusal, not just a test
  that proves the happy path sends.

Do not add tests that reach the public internet, need a paid service,
or need a real API key. Mock providers locally, as the existing AI and
hunt tests do. Anthropic and Gemini request shapes are still untested
without keys; if you test them with your own key, say so and never
commit the key.

## The parity rule

The parity matrix in `README.md` is the scoreboard. The rule is strict:

- Done means implemented and tested. A command that exists but has no
  test is not done. A check that fires without a negative control is
  not done.
- Partial means a working slice with the gaps named in the matrix row.
  Name the gap in the same pull request that adds the slice.
- Planned means a named phase delivers it. Do not mark work planned
  without a phase or issue that owns it.

When your change moves a matrix row, update the row in the same pull
request and point at the test that proves the new status. When you find
a row that overclaims, downgrade it and say why; honest downgrades are
welcome contributions.

## Making a change

1. Open or find an issue first for anything larger than a small fix.
   Templates live in `docs/issue-templates/`.
2. Branch from main. Keep the change to one topic; small pull requests
   get reviewed, giant ones stall.
3. Write the test, then the code, then run test, clippy, and fmt.
4. Update docs in the same pull request: `README.md` commands and
   parity matrix, `docs/QUICKSTART.md` if the first-run flow changed,
   `SECURITY.md` if trust boundaries changed, `CHANGELOG.md` for
   user-visible changes.
5. Check the diff for em dashes, secrets, CA keys, project files, and
   target data. None of those belong in git.
6. In the pull request, state: what changed, how you tested it (exact
   commands and counts), which OSes you tested on, what is still
   unproven, and any parity matrix rows that moved.

Commit messages: short plain subject, hyphens only, say what changed
and why. Example: `scanner: refuse active checks with empty scope`.

## Code layout

- `crates/fumbo-core` - scope, HTTP message model, SQLite project
  store, Decoder, Comparer, Sequencer, Intruder planning, match and
  replace, AI redaction, passive checks and findings, site map,
  Organizer, session config, HAR import/export, JWT checks, reporting,
  PoC generation, custom check rules, filter expressions, DOM
  scanning, API spec parsing, OAST/WebSocket/DOM store. No sockets,
  unit tested. Put pure logic here.
- `crates/fumbo` - the single binary: MITM proxy, HTTP/2 translation,
  CA handling, scanner engine, OAST listeners, localhost API and
  embedded UI, MCP stdio server, BYOK AI layer, plugin host, hunt
  mode, browser crawl.
- `extension/` - DOM extension, Manifest V3, plain JS, no build step.
- `plugins/` - example subprocess and WASM plugins plus the registry
  index format.
- `desktop/` - Tauri scaffold, excluded from the workspace, not built
  or shipped yet. Do not claim desktop support until it builds and is
  tested per OS.
- `examples/` - runnable examples for custom checks, hunt mode, and
  plugins. Keep them matching the real formats in code.

## Security contributions

Found a vulnerability in Fumbo itself? Do not open a public issue with
details. Follow `SECURITY.md` and report it privately. A scope escape,
a key leak into a file or log, or the localhost API answering on a
network interface by default are all security bugs.

## License

By contributing, you agree your contribution is licensed under the MIT
license, the same as the project. See `LICENSE-MIT`.
