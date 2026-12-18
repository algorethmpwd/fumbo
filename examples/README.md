# Fumbo examples

Runnable examples for the parts of Fumbo you extend yourself. Every
example here matches the real formats in code; if an example and the
code disagree, the code wins and the example is a bug - please report
it.

Safety first: only test systems you own or have written permission to
test. Set scope before any active example, and keep budgets small.

## Custom checks: `custom-check.json`

Custom checks are rule files, JSON or a small TOML subset. The JSON
form is an array of checks, or an object with a `checks` array as in
`custom-check.json`. Each check has these fields:

- `name` (required): shown in the finding title.
- `match_regex` (required): regex matched against the response, or
  against the probe response for an active check.
- `severity`: `critical`, `high`, `medium`, `low`, or `info`.
  Defaults to `medium`.
- `confidence`: `certain`, `firm`, or `tentative`. Defaults to `firm`
  for passive findings. Active custom findings are always reported as
  `firm`, because the control and baseline must not match.
- `location`: `response` (default, response head plus body), `headers`
  (response head only), or `request` (request head plus body). This
  applies to passive matching. Active probes match the response body.
- `payload`: empty or omitted means passive only. A non-empty payload
  makes the check active: Fumbo replaces the first query parameter
  value of each URL you pass with the payload and sends baseline,
  control, and probe requests under scope and budget. It reports only
  when the probe matches `match_regex` and the baseline and control do
  not.
- `cwe`: for example `CWE-215`.
- `remediation`: what to do about a finding.

The example file has two passive checks (debug output in responses,
internal hostnames in headers) and one active canary check (a template
expression that evaluates to a distinctive number). The canary is
harmless arithmetic; keep your own payloads canary-only too. No data
extraction, no state changes on targets you do not own.

Run it:

```bash
# Passive checks over history, plus active probes on the URLs given.
# Budget caps total active requests; each active check and URL costs 3.
fumbo checks run examples/custom-check.json "https://example.com/tpl?name=x" --budget 30 --scope example.com

# Passive only: pass no URLs, nothing is sent
fumbo checks run examples/custom-check.json --scope example.com

fumbo issues
```

Passive matching runs over up to 5000 history entries in the project
file, so browse or crawl your target first. Replace `example.com` with
a target you are authorized to test.

TOML form, same fields, one `[[check]]` table per check:

```toml
[[check]]
name = "done marker"
severity = "low"
match_regex = "done"
```

## Hunt mode: `hunt.md`

Agent hunt mode lets the BYOK AI, or an MCP agent, propose batches of
active checks that a human approves before anything is sent. The
walkthrough in `hunt.md` covers starting a hunt, proposing manually
and with AI, approving, rejecting, the kill switch, and the audit log.

## Plugins: `plugin/README.md`

Plugins extend Fumbo in any language over JSON on stdin and stdout, or
as sandboxed WASM modules. The working example plugins live in
`plugins/` at the repo root; `plugin/README.md` in this folder points
to them and summarises the trust rules. Read the trust rules before
running any plugin: subprocess plugins run with your privileges.

## More

- `docs/QUICKSTART.md` - build, serve, CA trust, crawl, scan, report.
- `README.md` - full command list and the honest parity matrix.
- `SECURITY.md` - scope safety, BYOK key handling, plugin trust, and
  the localhost API warning.
