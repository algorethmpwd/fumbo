use crate::ai;
use crate::state::AppState;
use crate::{cdp, gaps, hunt, labs, scanner, scanner4, tools, v07, v08};
use anyhow::Result;
use fumbo_core::{HistoryFilter, IntruderMode, Scope};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// MCP server over stdio (JSON-RPC 2.0, newline delimited). This is how
/// agents drive Fumbo: any MCP client.
/// Active tools are scope-checked exactly like the CLI and API.
pub async fn serve_mcp(state: Arc<AppState>) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(request) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let id = request.get("id").cloned();
        let method = request["method"].as_str().unwrap_or("");
        let params = request
            .get("params")
            .cloned()
            .unwrap_or(serde_json::json!({}));
        let response = match method {
            "initialize" => Some(serde_json::json!({
                "protocolVersion": params["protocolVersion"].as_str().unwrap_or("2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fumbo", "version": env!("CARGO_PKG_VERSION")},
            })),
            "ping" => Some(serde_json::json!({})),
            "tools/list" => Some(serde_json::json!({"tools": tool_definitions()})),
            "tools/call" => {
                let name = params["name"].as_str().unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or(serde_json::json!({}));
                let audit_detail = fumbo_core::redact_for_ai(&args.to_string());
                let result = Box::pin(call_tool(&state, name, &args)).await;
                let _ = state.store.lock().unwrap().audit(
                    0,
                    "mcp",
                    name,
                    &format!(
                        "{} -> {}",
                        audit_detail.chars().take(300).collect::<String>(),
                        if result.is_ok() { "ok" } else { "error" }
                    ),
                );
                match result {
                    Ok(text) => Some(serde_json::json!({
                        "content": [{"type": "text", "text": text}],
                        "isError": false,
                    })),
                    Err(e) => Some(serde_json::json!({
                        "content": [{"type": "text", "text": format!("error: {e:#}")}],
                        "isError": true,
                    })),
                }
            }
            _ => None, // notifications and unknown methods get no reply
        };
        if let (Some(id), Some(result)) = (id, response) {
            let out = serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result});
            stdout.write_all(out.to_string().as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

fn tool_definitions() -> serde_json::Value {
    serde_json::json!([
        {"name": "list_history", "description": "List/search proxied history. Args: host, method, status, text, limit.",
         "inputSchema": {"type": "object", "properties": {
            "host": {"type": "string"}, "method": {"type": "string"},
            "status": {"type": "integer"}, "text": {"type": "string"}, "limit": {"type": "integer"}}}},
        {"name": "get_request", "description": "Get one history entry by id, with request and response.",
         "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]}},
        {"name": "send_repeater", "description": "Send a raw HTTP request (scope-checked, default deny). Args: scheme, host, port, raw.",
         "inputSchema": {"type": "object", "properties": {
            "scheme": {"type": "string"}, "host": {"type": "string"},
            "port": {"type": "integer"}, "raw": {"type": "string"}},
            "required": ["host", "raw"]}},
        {"name": "run_intruder", "description": "Run an Intruder attack. Mark positions with section signs. Args: scheme, host, port, raw, mode (sniper|battering-ram|pitchfork|cluster-bomb), payload_sets (array of arrays), concurrency.",
         "inputSchema": {"type": "object", "properties": {
            "scheme": {"type": "string"}, "host": {"type": "string"}, "port": {"type": "integer"},
            "raw": {"type": "string"}, "mode": {"type": "string"},
            "payload_sets": {"type": "array"}, "concurrency": {"type": "integer"}},
            "required": ["host", "raw", "payload_sets"]}},
        {"name": "set_scope", "description": "Replace the scope allowlist. Args: scope (array of host patterns, *.example.com wildcards).",
         "inputSchema": {"type": "object", "properties": {"scope": {"type": "array"}}, "required": ["scope"]}},
        {"name": "decoder", "description": "Decoder ops: base64-encode/decode, url-encode/decode, hex-encode/decode, html-encode/decode, md5, sha1, sha256, jwt.",
         "inputSchema": {"type": "object", "properties": {
            "op": {"type": "string"}, "input": {"type": "string"}}, "required": ["op", "input"]}},

        {"name": "crawl", "description": "Scope-checked BFS crawl from seed URLs into the site map, then passive checks. Args: seeds (array), depth, max_pages, concurrency, ignore_robots, delay_ms.",
         "inputSchema": {"type": "object", "properties": {
            "seeds": {"type": "array"}, "depth": {"type": "integer"}, "max_pages": {"type": "integer"},
            "concurrency": {"type": "integer"}, "ignore_robots": {"type": "boolean"}, "delay_ms": {"type": "integer"}},
            "required": ["seeds"]}},
        {"name": "scan_passive", "description": "Run passive checks over captured history. Sends nothing. Args: limit.",
         "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}}},
        {"name": "scan_active", "description": "Active checks xss/sqli/redirect/traversal with baseline/control/probe. Scope-gated, budget required. Args: urls (array, empty uses inventory), checks (array), budget, delay_ms, param.",
         "inputSchema": {"type": "object", "properties": {
            "urls": {"type": "array"}, "checks": {"type": "array"}, "budget": {"type": "integer"},
            "delay_ms": {"type": "integer"}, "param": {"type": "string"}},
            "required": ["budget"]}},
        {"name": "discover", "description": "Content discovery with soft-404 clustering. Args: base_url, words (array, empty uses built-in), concurrency, delay_ms.",
         "inputSchema": {"type": "object", "properties": {
            "base_url": {"type": "string"}, "words": {"type": "array"},
            "concurrency": {"type": "integer"}, "delay_ms": {"type": "integer"}},
            "required": ["base_url"]}},
        {"name": "list_issues", "description": "List scanner findings. Args: severity, host, limit.",
         "inputSchema": {"type": "object", "properties": {
            "severity": {"type": "string"}, "host": {"type": "string"}, "limit": {"type": "integer"}}}},
        {"name": "sitemap", "description": "Site map tree: hosts, paths, methods, params, statuses, in-scope flags.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "organizer_add", "description": "Save a history item to an Organizer collection with note/color/tags. Args: collection, history_id, note, color, tags.",
         "inputSchema": {"type": "object", "properties": {
            "collection": {"type": "string"}, "history_id": {"type": "integer"},
            "note": {"type": "string"}, "color": {"type": "string"}, "tags": {"type": "string"}},
            "required": ["collection", "history_id"]}},
        {"name": "organizer_list", "description": "List Organizer collections and items. Args: collection.",
         "inputSchema": {"type": "object", "properties": {"collection": {"type": "string"}}}},
        {"name": "ai_triage", "description": "Triage one finding with the user BYOK AI provider. Evidence is redacted first. Args: issue_id.",
         "inputSchema": {"type": "object", "properties": {"issue_id": {"type": "integer"}}, "required": ["issue_id"]}},
        {"name": "ai_suggest_sitemap", "description": "Suggest next tests from the site map with the user BYOK AI provider. Redacted first.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "oast_token", "description": "Mint an OAST callback token for SSRF/XXE probes. Args: note.",
         "inputSchema": {"type": "object", "properties": {"note": {"type": "string"}}}},
        {"name": "oast_interactions", "description": "List OAST interactions. Args: token, limit.",
         "inputSchema": {"type": "object", "properties": {"token": {"type": "string"}, "limit": {"type": "integer"}}}},
        {"name": "report", "description": "Export findings report. Args: format (html|json|markdown).",
         "inputSchema": {"type": "object", "properties": {"format": {"type": "string"}}}},
        {"name": "import_api", "description": "Import OpenAPI/Postman/WSDL text into sitemap. Args: text, kind, base, send, budget.",
         "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}, "kind": {"type": "string"}, "base": {"type": "string"}, "send": {"type": "boolean"}, "budget": {"type": "integer"}}, "required": ["text"]}},
        {"name": "graphql_check", "description": "GraphQL introspection and suggestion checks. Args: url, budget (required).",
         "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "budget": {"type": "integer"}}, "required": ["url", "budget"]}},
        {"name": "param_mine", "description": "Discover hidden query/header/cookie params. Args: url, budget (required), delay_ms.",
         "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "budget": {"type": "integer"}, "delay_ms": {"type": "integer"}}, "required": ["url", "budget"]}},
        {"name": "ws_frames", "description": "List captured WebSocket frames. Args: history_id, limit.",
         "inputSchema": {"type": "object", "properties": {"history_id": {"type": "integer"}, "limit": {"type": "integer"}}}},
        {"name": "ai_hunt_suggest", "description": "BYOK AI hunt suggestions from issues plus sitemap. Suggestions only, redacted first.",
         "inputSchema": {"type": "object", "properties": {}}},

        {"name": "hunt_start", "description": "Start an agent hunt with goal and hard request budget. Proposals need human approval before anything is sent. Args: goal, budget.",
         "inputSchema": {"type": "object", "properties": {"goal": {"type": "string"}, "budget": {"type": "integer"}}, "required": ["goal", "budget"]}},
        {"name": "hunt_propose", "description": "Queue a hunt proposal for human approval. Sends nothing. Args: hunt_id, title, url, checks (array), budget, rationale.",
         "inputSchema": {"type": "object", "properties": {"hunt_id": {"type": "integer"}, "title": {"type": "string"}, "url": {"type": "string"}, "checks": {"type": "array", "items": {"type": "string"}}, "budget": {"type": "integer"}, "rationale": {"type": "string"}}, "required": ["hunt_id", "title", "url"]}},
        {"name": "hunt_status", "description": "Hunt status: budget spent/remaining and proposal queue. Args: hunt_id.",
         "inputSchema": {"type": "object", "properties": {"hunt_id": {"type": "integer"}}, "required": ["hunt_id"]}},
        {"name": "hunt_approve", "description": "Approve one pending proposal and run it inside hunt budget and scope. Only call when the human approved. Args: proposal_id.",
         "inputSchema": {"type": "object", "properties": {"proposal_id": {"type": "integer"}}, "required": ["proposal_id"]}},
        {"name": "hunt_kill", "description": "Kill switch: stop a hunt so no proposal can run. Args: hunt_id.",
         "inputSchema": {"type": "object", "properties": {"hunt_id": {"type": "integer"}}, "required": ["hunt_id"]}},
        {"name": "search", "description": "Locator search across history, issues and site map. Args: query, limit.",
         "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["query"]}},
        {"name": "inspect", "description": "Inspector structured view of one history entry. Args: id.",
         "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]}},
        {"name": "logger", "description": "Logger: all tool traffic with source tags. Args: source, limit.",
         "inputSchema": {"type": "object", "properties": {"source": {"type": "string"}, "limit": {"type": "integer"}}}},
        {"name": "browser_crawl", "description": "Browser-driven crawl with local Chromium via CDP, JS renders, scope-gated. Args: seeds (array), max_pages, wait_ms.",
         "inputSchema": {"type": "object", "properties": {"seeds": {"type": "array", "items": {"type": "string"}}, "max_pages": {"type": "integer"}, "wait_ms": {"type": "integer"}}, "required": ["seeds"]}},
        {"name": "authz_matrix", "description": "Per-user authorization matrix across stored session users. Args: url, budget (required).",
         "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "budget": {"type": "integer"}}, "required": ["url", "budget"]}},
        {"name": "hunt_plan", "description": "Deterministic planner round: optional crawl seed + passive, then ranked proposals queued pending. Sends no active traffic. Args: hunt_id, seed, max_proposals.",
         "inputSchema": {"type": "object", "properties": {"hunt_id": {"type": "integer"}, "seed": {"type": "string"}, "max_proposals": {"type": "integer"}}, "required": ["hunt_id"]}},
        {"name": "hunt_run", "description": "Full hunt round: plan, run only top approve_top proposals (human approval), queue next round. approve_top 0 sends zero active traffic. Args: hunt_id, seed, max_proposals, approve_top.",
         "inputSchema": {"type": "object", "properties": {"hunt_id": {"type": "integer"}, "seed": {"type": "string"}, "max_proposals": {"type": "integer"}, "approve_top": {"type": "integer"}}, "required": ["hunt_id"]}},
        {"name": "attack_graph", "description": "Attack graph JSON: host/page/param/finding nodes, contains/has-param/finding-on/links-to edges.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "lab_list", "description": "Built-in vulnerable labs (shop, api, auth), localhost only, with expected findings.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "lab_score", "description": "Score findings against a lab expected list. Args: lab, host.",
         "inputSchema": {"type": "object", "properties": {"lab": {"type": "string"}, "host": {"type": "string"}}, "required": ["lab"]}},
        {"name": "bounty_report", "description": "Platform-ready bounty markdown for one finding, secrets redacted. Args: issue_id, platform (hackerone|bugcrowd).",
         "inputSchema": {"type": "object", "properties": {"issue_id": {"type": "integer"}, "platform": {"type": "string"}}, "required": ["issue_id"]}},
        {"name": "brain_stats", "description": "Scanner brain calibration stats per check/host/fingerprint.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "brain_mark_fp", "description": "Mark a finding false positive (stays visible, ranking demotes). Args: issue_id, note.",
         "inputSchema": {"type": "object", "properties": {"issue_id": {"type": "integer"}, "note": {"type": "string"}}, "required": ["issue_id"]}},
        {"name": "phone_setup", "description": "Phone proxy setup URL, QR SVG and warnings. Args: api_port, proxy_port, host.",
         "inputSchema": {"type": "object", "properties": {"api_port": {"type": "integer"}, "proxy_port": {"type": "integer"}, "host": {"type": "string"}}}},
        {"name": "target_analysis", "description": "Target analysis: hosts, endpoints, params, tech, auth/upload/API surface, top risks, suggested next steps.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "academy", "description": "Built-in Academy lessons using labs, with done state from findings.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "scan_profiles", "description": "Scan config profiles: quick, standard, deep, api, passive-only plus custom.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "run_profile", "description": "Run a scan profile on a seed: crawl, passive, active inside profile budget and scope. Args: name, seed.",
         "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}, "seed": {"type": "string"}}, "required": ["name", "seed"]}},
        {"name": "issue_comment", "description": "Add a team comment or assignee to a finding. Args: issue_id, author, body, assignee.",
         "inputSchema": {"type": "object", "properties": {"issue_id": {"type": "integer"}, "author": {"type": "string"}, "body": {"type": "string"}, "assignee": {"type": "string"}}, "required": ["issue_id", "body"]}},
        {"name": "clickjack_recorder", "description": "Clickbandit-style clickjacking recorder PoC HTML for a URL. Args: url.",
         "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},

        {"name": "proxy_status", "description": "Proxy/scope/intercept/counts status. Sends nothing.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "intercept_toggle", "description": "Turn proxy intercept on or off. Args: on (bool).",
         "inputSchema": {"type": "object", "properties": {"on": {"type": "boolean"}}, "required": ["on"]}},
        {"name": "comparer", "description": "Diff two texts. Args: left, right.",
         "inputSchema": {"type": "object", "properties": {"left": {"type": "string"}, "right": {"type": "string"}}, "required": ["left", "right"]}},
        {"name": "sequencer", "description": "Token randomness analysis. Args: tokens (array).",
         "inputSchema": {"type": "object", "properties": {"tokens": {"type": "array", "items": {"type": "string"}}}, "required": ["tokens"]}},
        {"name": "scan_control", "description": "Pause/resume/cancel/status/recovery for running scans. Args: action.",
         "inputSchema": {"type": "object", "properties": {"action": {"type": "string"}}, "required": ["action"]}},
        {"name": "deep_checks", "description": "Deep verified checks: second-order, auth bypass, deserialization OAST, smuggling differential. Scope-gated, budget required. Args: url, budget, oast_base.",
         "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "budget": {"type": "integer"}, "oast_base": {"type": "string"}}, "required": ["url", "budget"]}},
        {"name": "lab_start", "description": "Start a built-in lab (shop|api|auth) on loopback. Args: lab.",
         "inputSchema": {"type": "object", "properties": {"lab": {"type": "string"}}, "required": ["lab"]}},
        {"name": "lab_external", "description": "External lab catalog (juice-shop, dvga, crapi, dvwa) with run hints and expected checks.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "lab_run_external", "description": "Crawl+passive+active a running external lab and score verified/precision/recall/requests. Scope-gated, budget required. Args: lab, url, budget.",
         "inputSchema": {"type": "object", "properties": {"lab": {"type": "string"}, "url": {"type": "string"}, "budget": {"type": "integer"}}, "required": ["lab", "url", "budget"]}},
        {"name": "oast_doctor", "description": "Diagnose Collaborator deployment: listeners, DNS live, records needed. Args: domain, dns.",
         "inputSchema": {"type": "object", "properties": {"domain": {"type": "string"}, "dns": {"type": "string"}}}},
        {"name": "plugins_list", "description": "List discovered plugins. Args: dir.",
         "inputSchema": {"type": "object", "properties": {"dir": {"type": "string"}}}},
        {"name": "plugin_install", "description": "Install a plugin from the signed registry (signature + checksum verified, tamper refused). Args: name, registry, dir.",
         "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}, "registry": {"type": "string"}, "dir": {"type": "string"}}, "required": ["name"]}},
        {"name": "plugin_remove", "description": "Remove an installed plugin. Args: name, dir.",
         "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}, "dir": {"type": "string"}}, "required": ["name"]}},
        {"name": "plugin_updates", "description": "Check installed plugins against the signed registry. Args: registry, dir.",
         "inputSchema": {"type": "object", "properties": {"registry": {"type": "string"}, "dir": {"type": "string"}}}},
        {"name": "session_status", "description": "Session config, cookie names, token rule names (values never returned).",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "session_login", "description": "Replay the login macro chain and refresh cookies/tokens. Scope-gated.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "browser_launch", "description": "Launch isolated Chrome/Chromium/Edge through Fumbo with DOM extension. Args: url, proxy_addr, insecure_lab.",
         "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}, "proxy_addr": {"type": "string"}, "insecure_lab": {"type": "boolean"}}}},
        {"name": "project_export", "description": "Export project bundle JSON (findings, sitemap, optional history). Args: include_history.",
         "inputSchema": {"type": "object", "properties": {"include_history": {"type": "boolean"}}}},
        {"name": "audit_log", "description": "Audit log of MCP/hunt actions (redacted). Args: limit.",
         "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}}},
        {"name": "h2_inject", "description": "Inject raw HEADERS frame into live h2c connection. Scope-gated. Args: host, port, path.",
         "inputSchema": {"type": "object", "properties": {"host": {"type": "string"}, "port": {"type": "integer"}, "path": {"type": "string"}}, "required": ["host"]}},
        {"name": "benchmark", "description": "100k history benchmark timings. Args: rows.",
         "inputSchema": {"type": "object", "properties": {"rows": {"type": "integer"}}}},
        {"name": "scoreboard", "description": "Public lab scoreboard proof: recall, verified, requests, scope escapes per independent lab, honest limits included.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "perf_benchmark", "description": "Full-speed proof on a local lab: Intruder and scanner requests/second, history search timings. No throttling. Args: intruder_requests, history_rows.",
         "inputSchema": {"type": "object", "properties": {"intruder_requests": {"type": "integer"}, "history_rows": {"type": "integer"}}}},
        {"name": "scope_audit", "description": "Scope-at-socket audit: every active tool and where its scope gate sits.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "ai_detect_local", "description": "Auto-detect local AI servers (Ollama, LM Studio) and list models. No key, nothing leaves the machine.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "ai_explain", "description": "Explain a history entry with the user BYOK AI provider. Traffic is redacted first.",
         "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]}},
    ])
}

async fn call_tool(state: &Arc<AppState>, name: &str, args: &serde_json::Value) -> Result<String> {
    match name {
        "list_history" => {
            let filter = HistoryFilter {
                host: args["host"].as_str().map(|s| s.to_string()),
                method: args["method"].as_str().map(|s| s.to_string()),
                status: args["status"].as_u64().map(|s| s as u16),
                text: args["text"].as_str().map(|s| s.to_string()),
                limit: args["limit"].as_i64(),
            };
            let entries = state.store.lock().unwrap().history(&filter)?;
            let summary: Vec<_> = entries
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "id": e.id, "method": e.method, "scheme": e.scheme,
                        "host": e.host, "port": e.port, "path": e.path,
                        "status": e.status, "source": e.source,
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&summary)?)
        }
        "get_request" => {
            let id = args["id"].as_i64().unwrap_or(0);
            let entry = state
                .store
                .lock()
                .unwrap()
                .history_one(id)?
                .ok_or_else(|| anyhow::anyhow!("history id {id} not found"))?;
            Ok(serde_json::to_string_pretty(&entry)?)
        }
        "send_repeater" => {
            let scheme = args["scheme"].as_str().unwrap_or("https");
            let host = args["host"].as_str().unwrap_or("");
            let port = args["port"]
                .as_u64()
                .unwrap_or(if scheme == "https" { 443 } else { 80 }) as u16;
            let raw = args["raw"].as_str().unwrap_or("");
            let outcome =
                tools::send_repeater(state, scheme, host, port, raw, "mcp-repeater").await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "run_intruder" => {
            let scheme = args["scheme"].as_str().unwrap_or("https").to_string();
            let host = args["host"].as_str().unwrap_or("").to_string();
            let port = args["port"].as_u64().unwrap_or(443) as u16;
            let raw = args["raw"].as_str().unwrap_or("").to_string();
            let mode = IntruderMode::parse(args["mode"].as_str().unwrap_or("sniper"))?;
            let payload_sets: Vec<Vec<String>> = args["payload_sets"]
                .as_array()
                .map(|sets| {
                    sets.iter()
                        .map(|set| {
                            set.as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                        .collect()
                                })
                                .unwrap_or_default()
                        })
                        .collect()
                })
                .unwrap_or_default();
            let concurrency = args["concurrency"].as_u64().unwrap_or(10) as usize;
            let outcome = tools::run_intruder(
                state,
                &scheme,
                &host,
                port,
                &raw,
                mode,
                payload_sets,
                concurrency,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "set_scope" => {
            let patterns: Vec<String> = args["scope"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            state.set_scope(Scope::new(patterns))?;
            Ok(format!("scope set to {:?}", state.scope().patterns))
        }
        "decoder" => Ok(fumbo_core::decoder(
            args["op"].as_str().unwrap_or(""),
            args["input"].as_str().unwrap_or(""),
        )?),

        "crawl" => {
            let seeds: Vec<String> = args["seeds"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let options = scanner::CrawlOptions {
                seeds,
                max_depth: args["depth"].as_u64().unwrap_or(3) as usize,
                max_pages: args["max_pages"].as_u64().unwrap_or(200) as usize,
                concurrency: args["concurrency"].as_u64().unwrap_or(5) as usize,
                ignore_robots: args["ignore_robots"].as_bool().unwrap_or(false),
                delay_ms: args["delay_ms"].as_u64().unwrap_or(0),
            };
            let outcome = scanner::crawl(state, &options).await?;
            let passive = scanner::run_passive(state, 5000).ok();
            Ok(serde_json::to_string_pretty(
                &serde_json::json!({"crawl": outcome, "passive": passive}),
            )?)
        }
        "scan_passive" => {
            let outcome = scanner::run_passive(state, args["limit"].as_i64().unwrap_or(5000))?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "scan_active" => {
            let budget = args["budget"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("budget is required for active scanning"))?;
            let urls: Vec<String> = args["urls"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let checks: Vec<String> = args["checks"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let outcome = scanner::run_active(
                state,
                &scanner::ActiveOptions {
                    urls,
                    checks,
                    budget: budget as usize,
                    delay_ms: args["delay_ms"].as_u64().unwrap_or(0),
                    param: args["param"].as_str().map(|s| s.to_string()),
                    oast_base: args["oast_base"].as_str().map(|s| s.to_string()),
                },
            )
            .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "discover" => {
            let words: Vec<String> = match args["words"].as_array() {
                Some(a) if !a.is_empty() => a
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect(),
                _ => scanner::BUILTIN_WORDLIST
                    .iter()
                    .map(|w| w.to_string())
                    .collect(),
            };
            let outcome = scanner::discover(
                state,
                args["base_url"].as_str().unwrap_or(""),
                &words,
                args["concurrency"].as_u64().unwrap_or(10) as usize,
                args["delay_ms"].as_u64().unwrap_or(0),
            )
            .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "list_issues" => {
            let findings = state.store.lock().unwrap().findings(
                args["severity"].as_str(),
                args["host"].as_str(),
                args["limit"].as_i64().unwrap_or(200),
            )?;
            Ok(serde_json::to_string_pretty(&findings)?)
        }
        "sitemap" => {
            let _ = state
                .store
                .lock()
                .unwrap()
                .sync_endpoints_from_history(&state.scope());
            let tree = state.store.lock().unwrap().sitemap_tree()?;
            Ok(serde_json::to_string_pretty(&tree)?)
        }
        "organizer_add" => {
            let id = state.store.lock().unwrap().organizer_add(
                args["collection"].as_str().unwrap_or("default"),
                args["history_id"].as_i64().unwrap_or(0),
                args["note"].as_str().unwrap_or(""),
                args["color"].as_str().unwrap_or(""),
                args["tags"].as_str().unwrap_or(""),
            )?;
            Ok(format!("organizer item #{id} saved"))
        }
        "organizer_list" => {
            let store = state.store.lock().unwrap();
            let value = serde_json::json!({
                "collections": store.organizer_collections()?,
                "items": store.organizer_items(args["collection"].as_str())?,
            });
            Ok(serde_json::to_string_pretty(&value)?)
        }
        "ai_triage" => {
            let id = args["issue_id"].as_i64().unwrap_or(0);
            let finding = state
                .store
                .lock()
                .unwrap()
                .finding_one(id)?
                .ok_or_else(|| anyhow::anyhow!("issue {id} not found"))?;
            ai::chat(
                &ai::load_config(),
                ai::SYSTEM_PROMPT,
                &ai::triage_prompt(&finding),
            )
            .await
        }
        "ai_suggest_sitemap" => {
            let _ = state
                .store
                .lock()
                .unwrap()
                .sync_endpoints_from_history(&state.scope());
            let tree = state.store.lock().unwrap().sitemap_tree()?;
            ai::chat(
                &ai::load_config(),
                ai::SYSTEM_PROMPT,
                &ai::sitemap_prompt(&tree.to_string()),
            )
            .await
        }
        "oast_token" => {
            let token = crate::oast::new_token(state, args["note"].as_str().unwrap_or("mcp"))?;
            Ok(token)
        }
        "oast_interactions" => {
            let items = state.store.lock().unwrap().oast_interactions(
                args["token"].as_str(),
                args["limit"].as_i64().unwrap_or(100),
            )?;
            Ok(serde_json::to_string_pretty(&items)?)
        }
        "report" => {
            let store = state.store.lock().unwrap();
            let findings = store.findings(None, None, 10000)?;
            let data = fumbo_core::phase3::report_data(store.scope()?.patterns, findings);
            Ok(match args["format"].as_str().unwrap_or("markdown") {
                "json" => fumbo_core::phase3::report_json(&data),
                "html" => fumbo_core::phase3::report_html(&data),
                _ => fumbo_core::phase3::report_markdown(&data),
            })
        }
        "import_api" => {
            let requests = fumbo_core::apispec::parse_api_spec(
                args["text"].as_str().unwrap_or(""),
                args["kind"].as_str().unwrap_or("auto"),
                args["base"].as_str(),
            )?;
            let outcome = crate::scanner3::import_api(
                state,
                requests,
                args["send"].as_bool().unwrap_or(false),
                args["budget"].as_u64().unwrap_or(100) as usize,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "graphql_check" => {
            let budget = args["budget"].as_u64().unwrap_or(0) as usize;
            if budget == 0 {
                return Err(anyhow::anyhow!("budget is required"));
            }
            let outcome =
                crate::scanner3::graphql_check(state, args["url"].as_str().unwrap_or(""), budget)
                    .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "param_mine" => {
            let budget = args["budget"].as_u64().unwrap_or(0) as usize;
            if budget == 0 {
                return Err(anyhow::anyhow!("budget is required"));
            }
            let outcome = crate::scanner3::param_mine(
                state,
                args["url"].as_str().unwrap_or(""),
                budget,
                args["delay_ms"].as_u64().unwrap_or(0),
            )
            .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "ws_frames" => {
            let frames = state.store.lock().unwrap().ws_frames(
                args["history_id"].as_i64(),
                args["limit"].as_i64().unwrap_or(100),
            )?;
            Ok(serde_json::to_string_pretty(&frames)?)
        }
        "ai_hunt_suggest" => {
            let _ = state
                .store
                .lock()
                .unwrap()
                .sync_endpoints_from_history(&state.scope());
            let issues = state.store.lock().unwrap().findings(None, None, 200)?;
            let tree = state.store.lock().unwrap().sitemap_tree()?;
            ai::chat(
                &ai::load_config(),
                ai::SYSTEM_PROMPT,
                &ai::hunt_prompt(&serde_json::to_string(&issues)?, &tree.to_string()),
            )
            .await
        }
        "ai_explain" => {
            let id = args["id"].as_i64().unwrap_or(0);
            let entry = state
                .store
                .lock()
                .unwrap()
                .history_one(id)?
                .ok_or_else(|| anyhow::anyhow!("history id {id} not found"))?;
            ai::chat(
                &ai::load_config(),
                ai::SYSTEM_PROMPT,
                &ai::explain_prompt(&entry),
            )
            .await
        }
        "hunt_start" => {
            let id = state.store.lock().unwrap().hunt_create(
                args["goal"].as_str().unwrap_or(""),
                args["budget"].as_i64().unwrap_or(0),
            )?;
            Ok(format!("hunt {id} started; proposals need human approval"))
        }
        "hunt_propose" => {
            let checks: Vec<String> = args["checks"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let id = state.store.lock().unwrap().hunt_propose(
                args["hunt_id"].as_i64().unwrap_or(0),
                args["title"].as_str().unwrap_or(""),
                args["url"].as_str().unwrap_or(""),
                &checks,
                args["budget"].as_i64().unwrap_or(30),
                args["rationale"].as_str().unwrap_or(""),
                "agent",
            )?;
            Ok(format!(
                "proposal {id} pending human approval; nothing sent"
            ))
        }
        "hunt_status" => {
            let status = hunt::hunt_status(state, args["hunt_id"].as_i64().unwrap_or(0))?;
            Ok(serde_json::to_string_pretty(&status)?)
        }
        "hunt_approve" => {
            let result =
                hunt::hunt_approve(state, args["proposal_id"].as_i64().unwrap_or(0), "agent")
                    .await?;
            Ok(serde_json::to_string_pretty(&result)?)
        }
        "hunt_kill" => {
            hunt::hunt_kill(state, args["hunt_id"].as_i64().unwrap_or(0), "agent")?;
            Ok("hunt killed".to_string())
        }
        "search" => {
            let store = state.store.lock().unwrap();
            let hits = fumbo_core::phase4::locator_search(
                args["query"].as_str().unwrap_or(""),
                &store.history(&HistoryFilter {
                    limit: Some(5000),
                    ..Default::default()
                })?,
                &store.findings(None, None, 10000)?,
                &store.endpoints(None)?,
                args["limit"].as_u64().unwrap_or(20) as usize,
            );
            Ok(serde_json::to_string_pretty(&hits)?)
        }
        "inspect" => {
            let id = args["id"].as_i64().unwrap_or(0);
            let entry = state
                .store
                .lock()
                .unwrap()
                .history_one(id)?
                .ok_or_else(|| anyhow::anyhow!("history id {id} not found"))?;
            Ok(serde_json::to_string_pretty(
                &fumbo_core::phase4::inspect_entry(&entry),
            )?)
        }
        "logger" => {
            let entries = state.store.lock().unwrap().history(&HistoryFilter {
                limit: Some(args["limit"].as_i64().unwrap_or(100)),
                ..Default::default()
            })?;
            let source = args["source"].as_str();
            let rows: Vec<_> = entries
                .iter()
                .filter(|e| source.map(|s| e.source == s).unwrap_or(true))
                .map(|e| {
                    serde_json::json!({
                        "id": e.id, "ts": e.ts, "source": e.source, "method": e.method,
                        "host": e.host, "path": e.path, "status": e.status,
                        "duration_ms": e.duration_ms,
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&rows)?)
        }
        "browser_crawl" => {
            let seeds: Vec<String> = args["seeds"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let outcome = cdp::browser_crawl(
                state,
                &cdp::BrowserCrawlOptions {
                    seeds,
                    max_pages: args["max_pages"].as_u64().unwrap_or(50) as usize,
                    wait_ms: args["wait_ms"].as_u64().unwrap_or(800),
                },
            )
            .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "authz_matrix" => {
            let budget = args["budget"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("budget is required"))?;
            let outcome =
                scanner4::authz_matrix(state, args["url"].as_str().unwrap_or(""), budget as usize)
                    .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }

        "hunt_plan" => {
            let outcome = hunt::hunt_plan(
                state,
                args["hunt_id"].as_i64().unwrap_or(0),
                args["seed"].as_str(),
                args["max_proposals"].as_u64().unwrap_or(10) as usize,
                "agent",
            )
            .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "hunt_run" => {
            let outcome = hunt::hunt_run(
                state,
                args["hunt_id"].as_i64().unwrap_or(0),
                args["seed"].as_str(),
                args["max_proposals"].as_u64().unwrap_or(10) as usize,
                args["approve_top"].as_u64().unwrap_or(0) as usize,
                "agent",
            )
            .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "attack_graph" => {
            let store = state.store.lock().unwrap();
            let _ = store.sync_endpoints_from_history(&state.scope());
            let graph = fumbo_core::v05::build_graph(
                &store.endpoints(None)?,
                &store.findings(None, None, 5000)?,
                &store.history(&HistoryFilter {
                    limit: Some(1000),
                    ..Default::default()
                })?,
            );
            Ok(serde_json::to_string_pretty(&graph)?)
        }
        "lab_list" => Ok(serde_json::to_string_pretty(&fumbo_core::v05::lab_defs())?),
        "lab_score" => {
            let findings = state.store.lock().unwrap().findings(None, None, 5000)?;
            let score = fumbo_core::v05::lab_score(
                args["lab"].as_str().unwrap_or("shop"),
                &findings,
                Some(args["host"].as_str().unwrap_or("127.0.0.1")),
            )?;
            Ok(serde_json::to_string_pretty(&score)?)
        }
        "bounty_report" => {
            let issue_id = args["issue_id"].as_i64().unwrap_or(0);
            let store = state.store.lock().unwrap();
            let finding = store
                .finding_one(issue_id)?
                .ok_or_else(|| anyhow::anyhow!("issue {issue_id} not found"))?;
            let history = if finding.history_id > 0 {
                store.history_one(finding.history_id)?
            } else {
                None
            };
            fumbo_core::v05::bounty_report(
                &finding,
                history.as_ref(),
                args["platform"].as_str().unwrap_or("hackerone"),
            )
        }
        "brain_stats" => {
            let stats = state.store.lock().unwrap().brain_stats()?;
            Ok(serde_json::to_string_pretty(&stats)?)
        }
        "brain_mark_fp" => {
            let issue_id = args["issue_id"].as_i64().unwrap_or(0);
            state.store.lock().unwrap().brain_mark_finding(
                issue_id,
                true,
                args["note"].as_str().unwrap_or(""),
            )?;
            Ok(format!(
                "finding {issue_id} marked false positive; still visible, ranking demoted"
            ))
        }
        "phone_setup" => {
            let setup = crate::phone::phone_setup(
                args["api_port"].as_u64().unwrap_or(8090) as u16,
                args["proxy_port"].as_u64().unwrap_or(8080) as u16,
                args["host"].as_str(),
            )?;
            Ok(serde_json::to_string_pretty(&setup)?)
        }
        "target_analysis" => {
            let analysis = crate::gaps::analysis(state)?;
            Ok(fumbo_core::v06::target_analysis_markdown(&analysis))
        }
        "academy" => Ok(serde_json::to_string_pretty(
            &crate::gaps::academy_progress(state)?,
        )?),
        "scan_profiles" => {
            let profiles = state.store.lock().unwrap().profiles()?;
            Ok(serde_json::to_string_pretty(&profiles)?)
        }
        "run_profile" => {
            let outcome = crate::gaps::run_profile(
                state,
                args["name"].as_str().unwrap_or("quick"),
                args["seed"].as_str().unwrap_or(""),
            )
            .await?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        "issue_comment" => {
            let id = state.store.lock().unwrap().comment_add(
                args["issue_id"].as_i64().unwrap_or(0),
                args["author"].as_str().unwrap_or("agent"),
                args["body"].as_str().unwrap_or(""),
                args["assignee"].as_str().unwrap_or(""),
            )?;
            Ok(format!("comment {id} added"))
        }
        "clickjack_recorder" => Ok(fumbo_core::v06::clickjack_recorder_poc(
            args["url"].as_str().unwrap_or(""),
        )),

        "proxy_status" => {
            let store = state.store.lock().unwrap();
            Ok(serde_json::to_string_pretty(&serde_json::json!({
                "scope": state.scope().patterns,
                "intercept": *state.intercept_on.read().unwrap(),
                "history": store.history_count()?,
                "issues": store.findings_count()?,
                "scan": v07::scan_status(),
                "version": env!("CARGO_PKG_VERSION"),
            }))?)
        }
        "intercept_toggle" => {
            let on = args["on"].as_bool().unwrap_or(false);
            *state.intercept_on.write().unwrap() = on;
            Ok(format!("intercept {}", if on { "on" } else { "off" }))
        }
        "comparer" => Ok(fumbo_core::compare(
            args["left"].as_str().unwrap_or(""),
            args["right"].as_str().unwrap_or(""),
        )),
        "sequencer" => {
            let tokens: Vec<String> = args["tokens"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            Ok(serde_json::to_string_pretty(&fumbo_core::sequencer(
                &tokens,
            ))?)
        }
        "scan_control" => {
            let action = args["action"].as_str().unwrap_or("status");
            if action == "recovery" {
                Ok(serde_json::to_string_pretty(&v07::scan_recovery(state))?)
            } else {
                Ok(format!("scan {}", v07::scan_control(action)?))
            }
        }
        "deep_checks" => {
            let out = v07::run_deep_checks(
                state,
                args["url"].as_str().unwrap_or(""),
                args["budget"].as_u64().unwrap_or(0) as usize,
                args["oast_base"].as_str(),
            )
            .await?;
            Ok(serde_json::to_string_pretty(&out)?)
        }
        "lab_start" => {
            let id = args["lab"].as_str().unwrap_or("shop").to_string();
            let lab_state = labs::LabState::default();
            let running = labs::start_lab_ephemeral(&id, lab_state.clone()).await?;
            state
                .labs
                .lock()
                .unwrap()
                .insert(id, (running.url.clone(), lab_state));
            Ok(serde_json::to_string_pretty(&running)?)
        }
        "lab_external" => Ok(serde_json::to_string_pretty(&v07::external_labs())?),
        "lab_run_external" => {
            let score = v07::run_external_lab(
                state,
                args["lab"].as_str().unwrap_or(""),
                args["url"].as_str().unwrap_or(""),
                args["budget"].as_u64().unwrap_or(0) as usize,
            )
            .await?;
            Ok(serde_json::to_string_pretty(&score)?)
        }
        "oast_doctor" => Ok(serde_json::to_string_pretty(
            &v07::oast_doctor(state, args["domain"].as_str(), args["dns"].as_str()).await,
        )?),
        "plugins_list" => {
            let dir = args["dir"].as_str().unwrap_or("plugins");
            let found = crate::plugins::discover_plugins(std::path::Path::new(dir))?;
            let list: Vec<_> = found
                .iter()
                .map(|(m, p)| {
                    serde_json::json!({
                "name": m.name, "version": m.version, "hooks": m.hooks,
                "path": p.display().to_string()})
                })
                .collect();
            Ok(serde_json::to_string_pretty(&list)?)
        }
        "plugin_install" => {
            let registry = gaps::load_registry(std::path::Path::new(
                args["registry"].as_str().unwrap_or("plugins/registry.json"),
            ))?;
            let name = args["name"].as_str().unwrap_or("");
            let entry = registry
                .plugins
                .iter()
                .find(|e| e.name == name)
                .ok_or_else(|| anyhow::anyhow!("plugin {name} not in registry"))?;
            let install = gaps::plugin_install(
                entry,
                std::path::Path::new(args["dir"].as_str().unwrap_or("plugins-installed")),
            )?;
            Ok(serde_json::to_string_pretty(&install)?)
        }
        "plugin_remove" => {
            gaps::plugin_remove(
                args["name"].as_str().unwrap_or(""),
                std::path::Path::new(args["dir"].as_str().unwrap_or("plugins-installed")),
            )?;
            Ok("removed".into())
        }
        "plugin_updates" => {
            let registry = gaps::load_registry(std::path::Path::new(
                args["registry"].as_str().unwrap_or("plugins/registry.json"),
            ))?;
            Ok(serde_json::to_string_pretty(&gaps::plugin_updates(
                &registry,
                std::path::Path::new(args["dir"].as_str().unwrap_or("plugins-installed")),
            ))?)
        }
        "session_status" => {
            let store = state.store.lock().unwrap();
            let config = store.session_config()?;
            let rules = store.token_rules().unwrap_or_default();
            Ok(serde_json::to_string_pretty(&serde_json::json!({
                "login_history_ids": config.login_history_ids,
                "check_url": config.check_url,
                "token_rules": rules.iter().map(|r| r.name.clone()).collect::<Vec<_>>(),
                "note": "cookie and token values are never returned over MCP"
            }))?)
        }
        "session_login" => {
            let n = scanner::session_login(state).await?;
            Ok(format!(
                "login macro replayed {n} request(s), session refreshed"
            ))
        }
        "browser_launch" => {
            let launch = gaps::launch_browser(
                args["url"].as_str().unwrap_or("about:blank"),
                args["proxy_addr"].as_str().unwrap_or("127.0.0.1:8080"),
                args["insecure_lab"].as_bool().unwrap_or(false),
            )?;
            Ok(serde_json::to_string_pretty(&launch)?)
        }
        "project_export" => {
            let store = state.store.lock().unwrap();
            Ok(serde_json::to_string_pretty(&gaps::project_export(
                &store,
                args["include_history"].as_bool().unwrap_or(false),
            )?)?)
        }
        "audit_log" => {
            let entries = state
                .store
                .lock()
                .unwrap()
                .audit_log(None, args["limit"].as_i64().unwrap_or(100))?;
            Ok(serde_json::to_string_pretty(&entries)?)
        }
        "h2_inject" => {
            let out = v07::h2_inject(
                state,
                args["host"].as_str().unwrap_or(""),
                args["port"].as_u64().unwrap_or(80) as u16,
                args["path"].as_str().unwrap_or("/"),
            )
            .await?;
            Ok(serde_json::to_string_pretty(&out)?)
        }
        "benchmark" => Ok(serde_json::to_string_pretty(&v07::history_benchmark(
            args["rows"].as_u64().unwrap_or(100_000) as usize,
        )?)?),
        "scoreboard" => Ok(serde_json::to_string_pretty(&v08::scoreboard_json())?),
        "perf_benchmark" => {
            let out = v08::perf_benchmark(
                state,
                (args["intruder_requests"].as_u64().unwrap_or(300) as usize).min(2000),
                (args["history_rows"].as_u64().unwrap_or(20_000) as usize).min(100_000),
            )
            .await?;
            Ok(serde_json::to_string_pretty(&out)?)
        }
        "scope_audit" => Ok(serde_json::to_string_pretty(&v08::scope_audit())?),
        "ai_detect_local" => Ok(serde_json::to_string_pretty(&v08::detect_local_ai().await)?),

        other => Err(anyhow::anyhow!("unknown tool {other}")),
    }
}
