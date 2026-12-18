# Fumbo plugins

Free, local, no store account. A plugin is a folder with `plugin.json`
plus either a subprocess command (any language) or a `.wasm` module.

## Subprocess protocol

The command reads one JSON object on stdin, writes one JSON object on
stdout, and exits. Hooks:

- `passive`: input `{"hook":"passive","entry":{...}}`, output
  `{"findings":[{"title":...,"severity":...,"evidence":...}]}`.
  Sends nothing.
- `active`: input `{"hook":"active","url":...,"param":...}`,
  output `{"payload":"...","match_regex":"..."}`. Fumbo sends
  baseline/control/probe itself under scope and budget, so a plugin
  can never send traffic on its own.
- `match-replace`: input `{"hook":"match-replace","target":"request",
  "part":"body","text":"..."}`, output `{"text":"..."}`.

Run them:

```bash
fumbo plugin list
fumbo plugin passive plugins/example-passive/plugin.json
fumbo plugin active plugins/example-active/plugin.json "https://target/tpl?name=x" --param name --budget 10 --scope target
fumbo plugin match-replace plugins/example-active/plugin.json "debug=false"
```

Subprocess plugins run with your privileges, like Burp extensions.
Only install plugins you trust.

## WASM plugins

Build Fumbo with `--features wasm-plugins` for the sandboxed wasmi
host. The module must export `memory`, `alloc(len) -> ptr` and
`fumbo_hook(ptr, len) -> i64` returning packed `(ptr << 32) | len` of
a JSON response in the same protocol. No host imports are provided:
no disk, no network, no environment. See `example-wasm/` for a real
Rust example with a shipped compiled plugin.wasm, proven end to end
by feature-gated tests.

## Registry

`registry.json` is the store index format: a plain JSON file you can
host in any git repo. `fumbo plugin registry plugins/registry.json`
lists it. Installing is copying a plugin folder into `plugins/`.
