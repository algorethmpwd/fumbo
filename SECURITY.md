# Security policy

Fumbo is a security testing tool, so its own security matters. This
file covers how to report a vulnerability in Fumbo, and the safety
rules Fumbo is built around. Fumbo is free and clean-room: it contains
no code from any commercial proxy product.

Only test systems you own or have written permission to test. Fumbo
gives you scope gates and budgets; it cannot give you permission.

## Reporting a vulnerability in Fumbo

Please report vulnerabilities privately first, not in a public issue.

- If the repository host offers private vulnerability reporting (for
  example a "Report a vulnerability" button under the Security tab),
  use that.
- If no private channel is visible, open a minimal public issue that
  asks for a private contact and says only that you have a security
  report. Do not include the vulnerability details, proof of concept,
  or any secrets in that public issue.

A useful report includes:

- Fumbo version or commit, and your OS.
- What an attacker can do, and what access they need first (for
  example: a malicious target server, a malicious plugin, a malicious
  project file, or local network access).
- Steps to reproduce, ideally against a local lab target you own.
- Logs or output with secrets, cookies, tokens and target data removed.

Please do not test a suspected Fumbo vulnerability against systems you
do not own, and do not include real credentials, CA private keys, API
keys, or third-party data in a report. We will confirm receipt, work
on a fix, and credit you if you want credit. There is no paid bounty;
Fumbo is a free project.

Scope of this policy: the Fumbo binary, its localhost API and UI, the
MCP server, the DOM extension in `extension/`, the example plugins in
`plugins/`, and the desktop scaffold in `desktop/`. Vulnerabilities in
a target you tested with Fumbo belong to that target's owner, not here.

## Scope safety

Scope is enforced before any socket opens.

- Active tools (Repeater, Intruder, crawler, scanner, content
  discovery, parameter mining, hunt approvals, plugin active hooks,
  MCP sends) refuse to send with an empty scope, and refuse to send to
  out-of-scope hosts. There is no unbounded scan mode: active scanning
  requires an explicit request budget in the CLI, API and MCP.
- The proxy intercepts in-scope traffic. Out-of-scope traffic passes
  through unintercepted by default, or is refused with
  `--out-of-scope refuse`.
- Active checks use baseline, control and probe requests and report
  only when the probe differs as expected and the control does not.
  Payloads are canaries. Fumbo does not extract data, run gadget
  chains, or dump databases. Findings that are only hints are labelled
  tentative.
- Checks that can change state need extra care. Race and stored-XSS
  checks can plant entries or spend one-time codes; default credential
  checks are opt-in (`--i-have-permission`), use a tiny list against
  one login form, and are budget capped. Use test accounts and test
  data you own, and clean up what a check plants.
- `--insecure-upstream` accepts any upstream TLS certificate. Use it
  only for labs with self-signed certs, never as a default.
- Agent hunt mode sends nothing until a human approves a proposal.
  Approvals, rejections, kills and budget spend are audit logged with
  the actor. Scope and budget still gate the approved run. See
  `examples/hunt.md`.

A scope escape - Fumbo sending active traffic to a host outside the
configured scope, or sending with no scope set - is a security bug.
Please report it through the private channel above.

## CA private key

Fumbo generates a local CA on first run. The private key never leaves
your machine: it is stored in your user config directory (Linux
`~/.config/fumbo/ca/`, macOS
`~/Library/Application Support/dev.Fumbo.Fumbo/ca/`, Windows
`%APPDATA%\Fumbo\Fumbo\config\ca\`), with owner-only permissions on
Unix, and it is gitignored. Anyone with that key can intercept your
traffic. Protect it like a password, never commit it, never share it,
and remove the CA from your browser or OS trust store when you stop
using Fumbo on that profile. If you think the key leaked, delete it,
generate a fresh CA, and remove the old CA from every trust store.

## BYOK key handling

AI help is optional and bring-your-own-key (BYOK). There is no paid
Fumbo tier and Fumbo never needs your key to work.

- Keys are read from the `FUMBO_AI_API_KEY` environment variable or
  the OS keyring (Windows Credential Manager, macOS Keychain, Linux
  Secret Service). Never from the project database, config file, logs
  or history. Config stores only provider, model, base URL and a key
  reference name.
- Keys are never printed back, and never written to the project file.
- Before traffic is sent to a provider, cookies, authorization
  headers, bearer tokens, passwords, secret fields and JWTs are
  redacted. The CLI prints the exact redacted prompt before sending.
  Redaction is a safety net, not a guarantee: read the printed prompt,
  and do not send traffic you are not allowed to share with that
  provider.
- With a local Ollama or LM Studio endpoint, no key is needed and
  nothing leaves the machine.
- If a key leaks, revoke it at the provider first, then remove it from
  your environment and keyring. A leaked key in a Fumbo file, log or
  report is a security bug; report it privately and rotate the key.

## Plugin trust

- Subprocess plugins are trusted local code. They run with your
  privileges, like extensions in other proxy tools, and can read your
  files and use your network. Only install plugins you trust, and read
  the plugin code before you run it. Installing is copying a folder
  into `plugins/`; there is no hosted store and no signature check, so
  the trust decision is yours.
- An active plugin only proposes a payload and a match regex. Fumbo
  sends the baseline, control and probe itself, under scope and
  budget, so a plugin cannot use the active hook to send traffic on
  its own. A subprocess plugin could still send traffic itself outside
  Fumbo, which is why the trust rule above matters.
- WASM plugins, when Fumbo is built with `--features wasm-plugins`,
  run sandboxed in wasmi with no host imports: no disk, no network, no
  environment. Prefer WASM for plugins you do not fully trust.
- The plugin registry is a plain JSON index you can host in any git
  repo. Listing in a registry is not a safety endorsement.

## Localhost API warning

The API and web UI bind to `127.0.0.1:8090` by default, and the proxy
to `127.0.0.1:8080`. Do not expose them to a network.

- The API can send requests as you, read your history and issues, and
  approve hunt proposals. Anyone who can reach it can do those things.
  There is no login in front of it; localhost binding is the boundary.
- Do not change `--api-addr` or `--proxy-addr` to a non-localhost
  address on an untrusted network, and do not port-forward them. If
  you need remote access, use a tunnel you control and treat the far
  end as fully trusted.
- The same applies to the OAST listeners. Local lab listeners on
  localhost are fine. A public OAST server on your own VPS and domain
  is a deliberate deployment: it records callbacks and relays nothing,
  but keep it patched and do not run the API or proxy next to it in
  public.
- Browser crawl uses a throwaway profile and never downloads a
  browser. The DOM extension reports to the local API, which only
  accepts in-scope hosts.

## Project file

The `.fumbo` project file is a SQLite database holding history,
findings, scope, session data and audit logs. A login macro replays
recorded requests, so credentials in those history entries stay in the
project file. Session user cookies and extracted token values also
live there, even though listings hide cookie values. Findings evidence
truncates secret patterns before saving, but the file is still
sensitive. Protect it like a password file, keep it out of git, and
share reports - after reading them - instead of raw project files.

## Supported versions

Fumbo is pre-1.0 and moving fast. Security fixes land on the main
branch; please test against the latest main before reporting, and say
which commit you tested.
