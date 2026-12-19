# Driving Fumbo from an agent (MCP)

Fumbo is agent-native. Any MCP client (
Fumbo has no dependency on it) can fully drive Fumbo over stdio
JSON-RPC, inside the gates the human set:

- **Scope enforced before any socket opens.** Active tools refuse
  out-of-scope hosts, default deny. Set scope with `set_scope` or at
  launch; the agent cannot widen it past what the human allows
  without that being visible in the audit log.
- **Approval queue for active traffic.** Hunt proposals send nothing
  until approved (`hunt_propose` then human approval, then
  `hunt_approve`). `hunt_run` with `approve_top: 0` sends zero
  active traffic.
- **Hard budgets.** Active scan, deep checks, external lab runs,
  param mining, GraphQL and hunt all require a request budget.
- **Kill switch.** `hunt_kill` stops a hunt; `scan_control` with
  `cancel` stops a running scan; `pause`/`resume` hold it.
- **Audit log.** Every MCP tool call is recorded (arguments redacted
  with the same redactor used before BYOK AI calls) and readable via
  `audit_log`.
- **BYOK redaction.** AI tools redact cookies, auth headers, tokens
  and passwords before anything leaves the machine. Keys live in the
  OS keyring or environment only, never in the project file.

## Start

```sh
fumbo --project hunt.fumbo serve --scope example.com --scope "*.example.com"
fumbo --project hunt.fumbo mcp
```

## Example MCP client config (generic)

```json
{
  "mcpServers": {
    "fumbo": {
      "command": "fumbo",
      "args": ["--project", "hunt.fumbo", "mcp"]
    }
  }
}
```

Windows: use the full path to `fumbo.exe` as `command`.

## Tool surface (75 tools)

Proxy and project: `proxy_status`, `intercept_toggle`, `set_scope`,
`list_history`, `get_request`, `search`, `inspect`, `logger`,
`project_export`, `audit_log`, `benchmark`.

Manual tools: `send_repeater`, `run_intruder`, `decoder`, `comparer`,
`sequencer`, `organizer_add`, `organizer_list`, `ws_frames`.

Scanner: `crawl`, `browser_crawl`, `scan_passive`, `scan_active`,
`scan_control`, `deep_checks`, `discover`, `param_mine`,
`graphql_check`, `authz_matrix`, `list_issues`, `sitemap`,
`target_analysis`, `scan_profiles`, `run_profile`.

Collaborator: `oast_token`, `oast_interactions`, `oast_doctor`.

Hunt (approval-gated): `hunt_start`, `hunt_plan`, `hunt_propose`,
`hunt_status`, `hunt_approve`, `hunt_run`, `hunt_kill`,
`ai_hunt_suggest`, `ai_triage`, `ai_suggest_sitemap`, `ai_explain`.

Labs and graph: `lab_list`, `lab_start`, `lab_score`, `lab_external`,
`lab_run_external`, `attack_graph`, `academy`.

Reports and team: `report`, `bounty_report`, `issue_comment`,
`brain_stats`, `brain_mark_fp`, `clickjack_recorder`, `phone_setup`.

Plugins, session, browser, h2: `plugins_list`, `plugin_install`,
`plugin_remove`, `plugin_updates`, `session_status`, `session_login`,
`browser_launch`, `h2_inject`, `import_api`.

Every result is structured JSON text with evidence history IDs where
traffic was sent, so an agent can cite proof, not vibes.

## A safe agent hunt, step by step

1. `proxy_status` and `set_scope` (human-approved scope).
2. `lab_start` or `crawl` the scoped seed, `scan_passive`.
3. `hunt_start` with goal and budget, `hunt_plan` queues proposals.
4. Human reviews the queue in the UI. Nothing active has sent yet.
5. `hunt_approve` per proposal, or `hunt_run` with `approve_top`.
6. `list_issues`, `get_request` for evidence, `bounty_report`.
7. `hunt_kill` any time. `audit_log` shows everything the agent did.

New in v0.8: `scoreboard` (public lab proof), `perf_benchmark` (full-speed local lab rates), `scope_audit` (scope-at-socket gates), `ai_detect_local` (Ollama/LM Studio models).
