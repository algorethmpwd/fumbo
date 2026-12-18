# Fumbo quickstart

Five minutes from clone to your first report. Fumbo is free and open
source, and it runs on Debian and other Linux, macOS, and Windows.

Safety first: only test systems you own or have written permission to
test. Active checks send real requests. Set a tight scope and a small
budget, and use test accounts and test data where a check can create
or change anything.

## 1. Build

You need Rust stable from https://rustup.rs (free). On Windows use the
MSVC toolchain; the installer offers the free Visual Studio C++ build
tools if they are missing.

```bash
git clone <your-fumbo-repo> fumbo
cd fumbo
cargo build --release
```

The binary is `target/release/fumbo` (`target\release\fumbo.exe` on
Windows). The examples below write `fumbo`; use the full path, or copy
the binary onto your PATH. See `docs/INSTALL.md` for per-OS notes.

## 2. Serve

```bash
fumbo serve --scope example.com --scope "*.example.com"
```

Replace `example.com` with a target you are authorized to test.

- Proxy: `127.0.0.1:8080`. Point your browser proxy settings at it.
- Web UI and API: `http://127.0.0.1:8090` (localhost only).
- Project history is saved in `project.fumbo` (SQLite) in the working
  directory. Use `--project path/to/file.fumbo` to choose another file.

Keep `serve` running in its own terminal. The other commands below run
in a second terminal and work on the same project file.

## 3. Trust the CA certificate

Fumbo generates a local CA on first run so it can intercept HTTPS.
Export it and install it in your browser, or HTTPS will warn:

```bash
fumbo ca --export fumbo-ca.pem
```

You can also fetch it at `http://127.0.0.1:8090/ca.pem` or through the
proxy at `http://fumbo.local/`.

- Debian / Linux: Firefox - Settings, Privacy and Security,
  Certificates, View Certificates, Authorities, Import, choose
  `fumbo-ca.pem`, trust for websites. Chrome - Settings, Privacy and
  security, Security, Manage certificates, Authorities, Import. For
  system-wide trust: copy it to
  `/usr/local/share/ca-certificates/fumbo-ca.crt` and run
  `sudo update-ca-certificates`.
- macOS: open `fumbo-ca.pem` in Keychain Access, add it to the System
  keychain, and set trust to Always Trust. Firefox uses its own store,
  so import it there as above.
- Windows: Chrome/Edge - Settings, Privacy and security, Security,
  Manage certificates, Trusted Root Certification Authorities, Import.
  Firefox uses its own store, so import it there as above.

The CA private key stays on your machine, in your user config
directory. Anyone with that key can intercept your traffic, so protect
it like a password and never commit it to git. Remove the CA from your
trust store when you stop using Fumbo on that browser profile. A
dedicated browser profile for testing is a good habit.

Now browse your target through the proxy and watch the History tab fill
up in the UI.

## 4. Scope

Scope is the safety boundary. Active tools (Repeater, Intruder,
crawler, scanner, hunt approvals, MCP sends) refuse to send to
out-of-scope hosts, and refuse to send at all when no scope is set.
The check happens before any socket opens.

```bash
fumbo scope list
fumbo scope add example.com
fumbo scope add "*.example.com"
fumbo scope set example.com "*.example.com"
fumbo scope clear
```

Most active commands also accept `--scope` to add entries for that run.
Keep scope as narrow as the job allows. A wildcard is convenient and
also wider than you may have permission for.

## 5. Crawl

```bash
fumbo crawl https://example.com/ --scope example.com --depth 3 --max-pages 200
fumbo sitemap
```

The crawler is a scope-checked BFS crawl. It honours robots.txt and
sitemap.xml (`--ignore-robots` overrides), extracts links, forms,
scripts and JS endpoints, crawls GET forms, and inventories POST forms
without submitting them. Fetched exchanges land in history, passive
checks run over them, and the site map shows hosts, paths, parameters
and statuses.

## 6. Scan, with a budget

Passive checks send nothing; they run over history you already have:

```bash
fumbo scan-passive
```

Active checks send probes, so they need an explicit request budget.
There is no unbounded scan mode. Start small:

```bash
# One URL, one check, at most 10 requests
fumbo scan-active "https://example.com/search?q=x" --check xss --budget 10 --scope example.com

# From the crawl inventory, at most 100 requests
fumbo scan-active --budget 100 --scope example.com
```

Each active check sends a baseline, a control and a probe, and only
reports when the probe differs as expected and the control does not.
Payloads are canaries; Fumbo does not extract data. Some checks need
extra care: race and stored-XSS checks can plant entries or spend
one-time codes, and default credential checks are opt-in with
`--i-have-permission`. Use test accounts you own and clean up what a
check plants.

## 7. Issues

```bash
fumbo issues
fumbo issues --severity high
fumbo issues --host example.com
fumbo issues --id 19
```

Findings carry severity, confidence, CWE, remediation, evidence and
the history id behind them. Hints are labelled tentative. Verify a
finding by hand before you report it to anyone: a scanner result is a
lead, not proof.

## 8. Report

```bash
fumbo report --format html --out report.html
fumbo report --format markdown --out report.md
fumbo report --format json --out report.json
```

Reports contain the scope, a severity summary, and each finding with
its evidence. Read the report before sharing it; evidence can contain
details from your target, so share it only with people authorized to
see them.

## 9. Optional: BYOK AI help

AI is optional. Fumbo works fully with no key, and there is no paid
Fumbo tier. If you want AI help, bring your own key (BYOK) for an
OpenAI-compatible endpoint, Anthropic, or Gemini, or run a local model
with Ollama or LM Studio so nothing leaves your machine.

```bash
# Local Ollama: no key, no data leaves the machine
fumbo ai config --provider openai-compatible --model llama3.1 --base-url http://localhost:11434/v1

# Hosted provider: key from the environment, stored in the OS keyring
export FUMBO_AI_API_KEY=...
fumbo ai config --provider openai-compatible --model <model> --store-key-from-env
fumbo ai test
fumbo ai explain 42
fumbo ai triage 19
```

Keys live in the OS keyring or the environment only, never in the
project database, config file, logs or history, and they are never
printed back. Before traffic is sent to a provider, cookies,
authorization headers, bearer tokens, passwords, secret fields and
JWTs are redacted, and the CLI prints the exact redacted prompt first.
See `SECURITY.md` for the full key-handling rules.

## Where next

- `README.md` - full command list and the honest parity matrix.
- `docs/INSTALL.md` - per-OS install notes.
- `examples/README.md` - custom checks, hunt mode, and plugins.
- `SECURITY.md` - scope safety, key handling, and how to report a
  vulnerability in Fumbo itself.
