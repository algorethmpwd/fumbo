# Example WASM plugin

A real, buildable WASM plugin for Fumbo: Rust source in `src/lib.rs`,
manifest in `plugin.json`, and build scripts that produce
`plugin.wasm`. It implements all three hooks:

- `passive`: flags `fumbo-wasm-canary` and `DEBUG=true`
  (case-insensitive) in the entry `resp_body`, returning a
  `findings` array.
- `active`: proposes payload `${997*991}` with match regex `988027`.
  Fumbo itself sends baseline/control/probe under scope and budget;
  the plugin never sends traffic.
- `match-replace`: flips `debug=false` to `debug=true`
  (also `DEBUG=false` and `Debug=false`).

## ABI

The module is a `cdylib` for `wasm32-unknown-unknown` exporting
`memory`, `alloc(i32) -> i32` and `fumbo_hook(i32, i32) -> i64`.
The host writes one JSON object at the pointer from `alloc`, calls
`fumbo_hook`, and reads the JSON response from the packed return
value `(ptr << 32) | len`. The JSON protocol is identical to
subprocess plugins (see `../README.md`). No host imports are
provided, so the plugin cannot touch disk, network or environment.

There are no dependencies: `src/lib.rs` hand-rolls the minimal JSON
string reading (with escape handling) and writing it needs. That
reader extracts string fields by key and is not a general JSON
parser, so do not copy it blindly into a plugin that must parse
untrusted nested JSON.

## Build

Linux/macOS:

```bash
./build.sh
```

Windows (PowerShell):

```powershell
.\build.ps1
```

Both scripts add the `wasm32-unknown-unknown` rustup target, run
`cargo build --release --target wasm32-unknown-unknown`, copy the
result to `plugin.wasm` next to `plugin.json`, and strip it when
`wasm-strip` or `strip` is available (the release profile already
strips symbols). `Cargo.toml` carries an empty `[workspace]` table
so the package builds standalone, outside the Fumbo workspace.

## Run

Build Fumbo with the sandboxed WASM host, then point the plugin
commands at this folder's manifest:

```bash
cargo build --release --features wasm-plugins
fumbo plugin list
fumbo plugin passive plugins/example-wasm/plugin.json
fumbo plugin active plugins/example-wasm/plugin.json "https://target/tpl?name=x" --param name --budget 10 --scope target
fumbo plugin match-replace plugins/example-wasm/plugin.json "debug=false"
```

Without `--features wasm-plugins`, Fumbo refuses WASM plugins with a
message telling you to rebuild with the feature.

## Honest status

Verified 2026-12-18: `./build.sh` builds cleanly and produces a
38,571 byte `plugin.wasm` (size will vary a little by rustc
version). The built module was instantiated outside Fumbo and
checked directly: it has zero imports, exports exactly `memory`,
`alloc` and `fumbo_hook`, and all three hooks returned the expected
JSON for canary/debug passive inputs, a clean passive input, the
active payload, and a match-replace flip. It is also proven end to
end through Fumbo's wasmi host: the feature-gated test
`wasm_plugin_end_to_end` runs passive (findings land in the store),
active (payload sent under scope and budget, finding confirmed) and
match-replace hooks. Run it with:
`cargo test -p fumbo --features wasm-plugins --test polish_integration wasm` The `target/` build directory is not part of
the example and can be deleted; `plugin.wasm` is the built artifact
the manifest points at, rebuild it any time with the scripts above.
