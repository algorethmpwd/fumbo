# Bug report

Copy this template into a new issue and fill in every section. Delete
the guidance lines as you go.

Security note: if the bug is a vulnerability in Fumbo itself - a scope
escape, a leaked AI key or CA key, the localhost API answering on a
network interface - do not post details here. Follow `SECURITY.md` and
report it privately. Never paste real credentials, cookies, tokens,
API keys, CA private keys, or third-party target data into an issue.
Redact first, then check again.

## Summary

One or two sentences: what broke, and what you expected instead.

## Environment

- Fumbo version or commit:
- OS and version (Debian/Linux, macOS, or Windows):
- Rust version (`rustc --version`), if you built from source:
- Built with `--features wasm-plugins`? yes / no
- Browser and version, if the bug involves the proxy or UI:

## Steps to reproduce

Use a target you own or have written permission to test. A local lab
target is best.

1.
2.
3.

Exact command lines help. For example:

```bash
fumbo serve --scope example.com
fumbo scan-active "https://example.com/search?q=x" --check xss --budget 10 --scope example.com
```

## Expected behaviour

What should have happened.

## Actual behaviour

What happened instead. Paste the exact error message and the relevant
output. For scanner bugs, include the issue id, check name, severity,
and confidence, and say whether the baseline and control also matched.

## Scope and budget at the time

- Scope entries configured:
- Budget given, and requests Fumbo said it sent:
- Did any traffic go to a host outside scope? If yes, stop and report
  it privately per `SECURITY.md` instead of continuing here.

## Logs and evidence

Attach redacted logs, screenshots, or a minimal project export if they
help. Remove cookies, authorization headers, tokens, passwords, and
target data that is not yours to share. Do not attach a raw `.fumbo`
project file unless a maintainer asks for one through a private
channel.

## Workaround

Anything that avoids the bug, if you found one.

## Anything else

Related issues, recent changes, or a guess at the cause. Guesses are
fine if labelled as guesses.
