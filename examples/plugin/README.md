# Plugin examples

The working example plugins live in `plugins/` at the repo root, next
to the full plugin documentation. This file is a pointer so the
examples folder is complete; it does not duplicate the protocol docs,
which would drift.

Start here:

- `../../plugins/README.md` - the subprocess protocol (passive, active,
  and match-replace hooks over JSON on stdin and stdout), the WASM
  plugin ABI, and the registry index format.
- `../../plugins/example-passive/` - a passive plugin that flags
  responses mentioning internal hostnames or debug endpoints. Sends
  nothing.
- `../../plugins/example-active/` - an active plugin that proposes a
  template-injection style payload plus a match regex, and a
  match-replace demo. Fumbo sends baseline, control, and probe itself
  under scope and budget.
- `../../plugins/example-wasm/` - a Rust skeleton for a sandboxed WASM
  plugin. Needs Fumbo built with `--features wasm-plugins`.
- `../../plugins/registry.json` - the registry index format: a plain
  JSON file you can host in any git repo.

Try them, against a target you own or have written permission to test:

```bash
fumbo plugin list
fumbo plugin registry plugins/registry.json
fumbo plugin passive plugins/example-passive/plugin.json
fumbo plugin active plugins/example-active/plugin.json "https://example.com/tpl?name=x" --param name --budget 10 --scope example.com
fumbo plugin match-replace plugins/example-active/plugin.json "debug=false"
```

Trust rules, in short (full version in `SECURITY.md`):

- Subprocess plugins run with your privileges, like extensions in
  other proxy tools. Only install plugins you trust, and read the code
  first. Installing is copying a folder into `plugins/`; there is no
  hosted store and no signature check.
- An active plugin only proposes a payload and a match regex. Fumbo
  sends the traffic itself under scope and budget, so the hook cannot
  send on its own - but a subprocess plugin could still use your
  network outside Fumbo, which is why trust matters.
- WASM plugins run sandboxed with no host imports: no disk, no
  network, no environment. Prefer WASM for plugins you do not fully
  trust. Honest status: the WASM host compiles behind the cargo
  feature; end-to-end `.wasm` execution is not yet covered by tests,
  and no example `.wasm` binary ships yet.

Writing your own: copy an example folder, edit `plugin.json` (name,
version, description, hooks, command, author), and implement the hook
in any language. Keep payloads canary-only, and add a test before
calling a plugin done.
