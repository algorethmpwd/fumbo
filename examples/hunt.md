# Hunt mode walkthrough

Hunt mode is how an agent helps you look for bugs without sending
traffic on its own. The BYOK AI, or an MCP agent such as ASTA, proposes
batches of active checks. A human approves each proposal. Approval is
the only path from proposal to traffic, and scope plus budget still
gate the actual scan. Every proposal, approval, rejection, kill, and
budget spend is audit logged with its actor.

Only test systems you own or have written permission to test. Replace
`example.com` below with your authorized target.

## Before you start

Hunt mode works on the project file, so build some context first:
set scope, crawl, and let passive checks run. Proposals are only as
good as the site map and issues behind them.

```bash
fumbo scope set example.com "*.example.com"
fumbo crawl https://example.com/ --scope example.com --depth 3 --max-pages 200
fumbo issues
```

AI proposals need BYOK AI configured (see `docs/QUICKSTART.md` step 9).
Manual and MCP proposals need no AI key at all. AI is optional; hunt
mode works fully without it.

## 1. Start a hunt

A hunt has a goal and a hard request budget for the whole hunt.

```bash
fumbo hunt start "find auth bugs" --budget 200
# hunt 1 started: find auth bugs (budget 200 requests). Proposals need your approval before anything is sent.
```

The hunt id (`1` here) is used by the next commands. Start with a
small budget. You can always start another hunt; you cannot unsend
requests.

## 2. Get proposals

With BYOK AI, ask for proposals. Traffic sent to the provider is
redacted first, like every AI call, and nothing is sent to the target.
Proposals land in the queue as pending.

```bash
fumbo hunt propose-ai 1
# AI queued 3 pending proposals: [1, 2, 3]. Review with: fumbo hunt status 1
```

Or add a proposal yourself. This is also how MCP agents propose, via
the `hunt_propose` tool; the actor is recorded either way.

```bash
fumbo hunt propose 1 "check reflected xss on search" "https://example.com/search?q=x" \
  --check xss --budget 10 --rationale "q is reflected in the results page"
# proposal 4 pending approval
```

Check names are the active scanner names: `xss`, `sqli`, `sqli-bool`,
`sqli-time`, `ssti`, `cmdi`, `cmdi-time`, `ssrf`, `xxe`, `ldap`,
`xpath`, `crlf`, `cors`, `host-header`, `cache`, `upload`, `redirect`,
`traversal`, `deserialization`, `smuggling`, `race`, `stored-xss`,
`auth-bypass`, `prototype-pollution`, `graphql-batch`, `hpp`,
`second-order`. Repeat `--check` for more than one. The proposal budget
defaults to 30 requests and is capped by the hunt budget left.

Give extra thought before approving proposals that can change state:
`race` and `stored-xss` can plant entries or spend one-time codes. Use
test accounts and test data you own, and clean up afterwards.

## 3. Review before anything is sent

```bash
fumbo hunt status 1
fumbo hunt list
```

Status shows the hunt, its remaining budget, and every proposal with
its title, URL, checks, budget, rationale, and state. Read each
proposal like a change request: is the URL in scope, are the checks
proportionate, is the budget sane, does the rationale make sense? A
proposal is a suggestion from a model or an agent, not a finding.

## 4. Approve or reject

Approving runs that one proposal now, inside the hunt budget and the
normal scope gate. The run budget is the smaller of the proposal budget
and the hunt budget remaining. When the hunt budget is spent, the hunt
is marked done.

```bash
fumbo hunt approve 4
# {"proposal_id": 4, "hunt_id": 1, "requests_sent": 3, "findings": [...], "spent": 3, "budget": 200}
fumbo hunt reject 2
# proposal 2 rejected; nothing was sent
```

Approve one proposal at a time and look at the result before approving
the next. Findings land in the normal issues list:

```bash
fumbo issues --severity high
fumbo report --format markdown --out report.md
```

Verify a finding by hand before reporting it to anyone. Hints are
labelled tentative for a reason.

## 5. Kill switch and audit log

```bash
fumbo hunt kill 1
# hunt 1 killed; no further proposals can run
fumbo hunt audit --hunt-id 1
```

Kill stops the hunt immediately: pending proposals can no longer run,
even if approved afterwards. Use it the moment a hunt heads somewhere
you did not authorize. The audit log records who proposed, approved,
rejected, killed, and how much budget each run spent, so you can
reconstruct exactly what was sent and why.

## MCP agents

The same flow is available to agents over MCP: `hunt_start`,
`hunt_propose`, `hunt_status`, `hunt_approve`, `hunt_kill`. The safety
shape does not change: proposals queue as pending, a human approves,
scope and budget gate the run, and the actor is audit logged. Do not
delegate approval to an agent unless you mean it; an approval call is
the moment traffic starts.

## Honest limits

- AI proposals are tested against a local mock provider.
  OpenAI-compatible endpoints and local Ollama are verified; Anthropic
  and Gemini request shapes are still untested without keys.
- Hunt mode runs the existing active checks. It does not invent new
  payloads beyond what the scanner and your proposals specify, and it
  never extracts data.
- Approval is per proposal, not per request. A large proposal budget
  is a large approval. Keep budgets small and proposals narrow.
