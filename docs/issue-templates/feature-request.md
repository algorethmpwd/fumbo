# Feature request

Copy this template into a new issue and fill in every section. Delete
the guidance lines as you go.

Fumbo rules that shape every feature: free only (no paid tools, plans,
or dependencies), clean room (no code, text, or assets from commercial
products), honest status (done only if tested), and safety gates
(scope checked before any socket opens, explicit request budgets,
canary payloads, no data extraction). A request that needs breaking
one of these needs to say so up front.

## Summary

One or two sentences: the feature, and who it helps.

## Problem

What are you trying to do today, and where does Fumbo fall short?
Describe the workflow, not just the missing button. Use targets you own
or have written permission to test in any example.

## Proposed behaviour

What Fumbo should do, step by step:

- Command, API, MCP tool, or UI surface:
- Inputs and outputs:
- What it sends over the network, if anything:
- How scope and budget gate it:
- What a finding looks like (severity, confidence, evidence), if it
  produces findings:

## Parity

- Which parity matrix row in `README.md` does this move, if any?
- Is this parity with the leading commercial toolkit, or a Fumbo-only
  extra?
- What would "done" mean here, and what test would prove it? Done
  means implemented and tested; partial means a working slice with
  named gaps. Say which one you are asking for.

## Alternatives considered

Workarounds you use now, other tools that do this (describe behaviour
only, clean room), or a plugin or custom check that covers part of it.
See `examples/` for custom checks, hunt mode, and plugins - sometimes
the feature already exists as an example.

## Safety and cost

- Could this send traffic, change state on a target, or store secrets?
  How should that be gated, approved, or redacted?
- Does it need any new dependency? It must be free-licensed and
  mainstream, and work on Debian/Linux, macOS, and Windows.
- Does it need an AI provider or any network service? AI stays
  optional and bring-your-own-key, with a local-model path.

## Anything else

Links to public specs or docs, related issues, or an offer to build it.
If you plan to send a pull request, say so; see `CONTRIBUTING.md`.
