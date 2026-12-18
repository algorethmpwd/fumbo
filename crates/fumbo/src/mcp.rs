use crate::ai;
use crate::state::AppState;
use crate::{cdp, hunt, scanner, scanner4, tools};
use anyhow::Result;
use fumbo_core::{HistoryFilter, IntruderMode, Scope};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// MCP server over stdio (JSON-RPC 2.0, newline delimited). This is how
/// agents drive Fumbo: ASTA, Claude Code, Codex, or any MCP client.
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
                match call_tool(&state, name, &args).await {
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

        other => Err(anyhow::anyhow!("unknown tool {other}")),
    }
}
