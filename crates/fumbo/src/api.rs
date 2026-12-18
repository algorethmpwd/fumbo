use crate::ai;
use crate::client::Conn;
use crate::state::{AppState, InterceptDecision};
use crate::{cdp, hunt, oast, scanner, scanner3, scanner4, tools};
use anyhow::Result;
use fumbo_core::{HistoryFilter, IntruderMode, Scope};
use std::sync::Arc;
use tokio::net::TcpListener;

/// Localhost-only HTTP API plus the embedded web UI. The listener is bound
/// by the caller to 127.0.0.1; never expose this port to a network.
pub async fn serve_api(listener: TcpListener, state: Arc<AppState>) -> Result<()> {
    loop {
        let (stream, _addr) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let mut conn = Conn::new(Box::new(stream));
            if let Ok(Some(req)) = conn.read_message(false, "").await {
                let (status, content_type, body) = handle(&state, &req).await;
                // The DOM extension reports from page origin; allow CORS
                // for that one endpoint only, never the whole localhost API.
                let cors = if req.target().starts_with("/api/dom-report") {
                    "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\n"
                } else {
                    ""
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{cors}Connection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = conn.write_all(resp.as_bytes()).await;
            }
        });
    }
}

fn json(value: serde_json::Value) -> (String, String, String) {
    (
        "200 OK".to_string(),
        "application/json".to_string(),
        value.to_string(),
    )
}
fn err_json(message: String) -> (String, String, String) {
    (
        "400 Bad Request".to_string(),
        "application/json".to_string(),
        serde_json::json!({"error": message}).to_string(),
    )
}

fn query_param(path: &str, name: &str) -> Option<String> {
    let query = path.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(
                    fumbo_core::decoder("url-decode", v).unwrap_or_else(|_| v.to_string()),
                );
            }
        }
    }
    None
}

async fn handle(state: &Arc<AppState>, req: &fumbo_core::HttpMessage) -> (String, String, String) {
    let method = req.method().to_uppercase();
    let full_path = req.target().to_string();
    let path = full_path.split('?').next().unwrap_or("/").to_string();
    let body_json: serde_json::Value =
        serde_json::from_slice(&req.body).unwrap_or(serde_json::json!({}));

    match (method.as_str(), path.as_str()) {
        ("GET", "/") => (
            "200 OK".to_string(),
            "text/html; charset=utf-8".to_string(),
            crate::ui::INDEX_HTML.to_string(),
        ),
        ("GET", "/ca.pem") => (
            "200 OK".to_string(),
            "application/x-pem-file".to_string(),
            state.ca.cert_pem.clone(),
        ),
        ("GET", "/api/status") => json(serde_json::json!({
            "name": "Fumbo",
            "version": env!("CARGO_PKG_VERSION"),
            "scope": state.scope().patterns,
            "intercept": *state.intercept_on.read().unwrap(),
            "ai": {
                "provider": ai::load_config().provider,
                "model": ai::load_config().model,
                "key_status": ai::key_status(&ai::load_config()),
            }
        })),
        ("GET", "/api/history") => {
            let filter = HistoryFilter {
                host: query_param(&full_path, "host"),
                method: query_param(&full_path, "method"),
                status: query_param(&full_path, "status").and_then(|s| s.parse().ok()),
                text: query_param(&full_path, "text"),
                limit: query_param(&full_path, "limit").and_then(|s| s.parse().ok()),
            };
            match state.store.lock().unwrap().history(&filter) {
                Ok(entries) => json(serde_json::to_value(entries).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/scope") => json(serde_json::json!({"scope": state.scope().patterns})),
        ("POST", "/api/scope") => {
            let patterns: Vec<String> = body_json["scope"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            match state.set_scope(Scope::new(patterns)) {
                Ok(()) => json(serde_json::json!({"scope": state.scope().patterns})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/repeater") => {
            let scheme = body_json["scheme"].as_str().unwrap_or("https");
            let host = body_json["host"].as_str().unwrap_or("");
            let port =
                body_json["port"]
                    .as_u64()
                    .unwrap_or(if scheme == "https" { 443 } else { 80 }) as u16;
            let raw = body_json["raw"].as_str().unwrap_or("");
            match tools::send_repeater(state, scheme, host, port, raw, "repeater").await {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/intruder") => {
            let scheme = body_json["scheme"].as_str().unwrap_or("https").to_string();
            let host = body_json["host"].as_str().unwrap_or("").to_string();
            let port = body_json["port"].as_u64().unwrap_or(443) as u16;
            let raw = body_json["raw"].as_str().unwrap_or("").to_string();
            let mode = IntruderMode::parse(body_json["mode"].as_str().unwrap_or("sniper"));
            let payload_sets: Vec<Vec<String>> = body_json["payload_sets"]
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
            let concurrency = body_json["concurrency"].as_u64().unwrap_or(10) as usize;
            match mode {
                Ok(mode) => {
                    match tools::run_intruder(
                        state,
                        &scheme,
                        &host,
                        port,
                        &raw,
                        mode,
                        payload_sets,
                        concurrency,
                    )
                    .await
                    {
                        Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                        Err(e) => err_json(format!("{e:#}")),
                    }
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/decoder") => {
            let op = body_json["op"].as_str().unwrap_or("");
            let input = body_json["input"].as_str().unwrap_or("");
            match fumbo_core::decoder(op, input) {
                Ok(result) => json(serde_json::json!({"result": result})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/rules") => match state.store.lock().unwrap().rules() {
            Ok(rules) => json(serde_json::to_value(rules).unwrap()),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/rules") => {
            let target = body_json["target"].as_str().unwrap_or("request");
            let part = body_json["part"].as_str().unwrap_or("all");
            let pattern = body_json["pattern"].as_str().unwrap_or("");
            let replacement = body_json["replacement"].as_str().unwrap_or("");
            let added = state
                .store
                .lock()
                .unwrap()
                .add_rule(target, part, pattern, replacement);
            match added {
                Ok(id) => {
                    let _ = state.refresh_rules();
                    json(serde_json::json!({"id": id}))
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/intercept") => {
            let on = body_json["on"].as_bool().unwrap_or(false);
            *state.intercept_on.write().unwrap() = on;
            json(serde_json::json!({"intercept": on}))
        }
        ("GET", "/api/intercept/pending") => {
            let pending: Vec<_> = state
                .pending
                .lock()
                .unwrap()
                .values()
                .map(|(p, _)| p.clone())
                .collect();
            json(serde_json::to_value(pending).unwrap())
        }

        ("POST", "/api/crawl") => {
            let seeds: Vec<String> = body_json["seeds"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let options = scanner::CrawlOptions {
                seeds,
                max_depth: body_json["depth"].as_u64().unwrap_or(3) as usize,
                max_pages: body_json["max_pages"].as_u64().unwrap_or(200) as usize,
                concurrency: body_json["concurrency"].as_u64().unwrap_or(5) as usize,
                ignore_robots: body_json["ignore_robots"].as_bool().unwrap_or(false),
                delay_ms: body_json["delay_ms"].as_u64().unwrap_or(0),
            };
            match scanner::crawl(state, &options).await {
                Ok(outcome) => {
                    let passive = scanner::run_passive(state, 5000).ok();
                    json(serde_json::json!({"crawl": outcome, "passive": passive}))
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/scan-passive") => {
            let limit = body_json["limit"].as_i64().unwrap_or(5000);
            match scanner::run_passive(state, limit) {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/scan-active") => {
            let Some(budget) = body_json["budget"].as_u64() else {
                return err_json("budget is required for active scanning".to_string());
            };
            let urls: Vec<String> = body_json["urls"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let checks: Vec<String> = body_json["checks"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let options = scanner::ActiveOptions {
                urls,
                checks,
                budget: budget as usize,
                delay_ms: body_json["delay_ms"].as_u64().unwrap_or(0),
                param: body_json["param"].as_str().map(|s| s.to_string()),
                oast_base: body_json["oast_base"].as_str().map(|s| s.to_string()),
            };
            match scanner::run_active(state, &options).await {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/discover") => {
            let base = body_json["base_url"].as_str().unwrap_or("");
            let words: Vec<String> = match body_json["words"].as_array() {
                Some(a) => a
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect(),
                None => scanner::BUILTIN_WORDLIST
                    .iter()
                    .map(|w| w.to_string())
                    .collect(),
            };
            let concurrency = body_json["concurrency"].as_u64().unwrap_or(10) as usize;
            let delay_ms = body_json["delay_ms"].as_u64().unwrap_or(0);
            match scanner::discover(state, base, &words, concurrency, delay_ms).await {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/issues") => {
            let severity = query_param(&full_path, "severity");
            let host = query_param(&full_path, "host");
            let limit = query_param(&full_path, "limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(200);
            match state
                .store
                .lock()
                .unwrap()
                .findings(severity.as_deref(), host.as_deref(), limit)
            {
                Ok(findings) => json(serde_json::to_value(findings).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/sitemap") => {
            let _ = state
                .store
                .lock()
                .unwrap()
                .sync_endpoints_from_history(&state.scope());
            match state.store.lock().unwrap().sitemap_tree() {
                Ok(tree) => json(tree),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/organizer") => {
            let collection = query_param(&full_path, "collection");
            let store = state.store.lock().unwrap();
            match (
                store.organizer_collections(),
                store.organizer_items(collection.as_deref()),
            ) {
                (Ok(collections), Ok(items)) => {
                    json(serde_json::json!({"collections": collections, "items": items}))
                }
                (Err(e), _) | (_, Err(e)) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/organizer") => {
            let collection = body_json["collection"].as_str().unwrap_or("default");
            let history_id = body_json["history_id"].as_i64().unwrap_or(0);
            let note = body_json["note"].as_str().unwrap_or("");
            let color = body_json["color"].as_str().unwrap_or("");
            let tags = body_json["tags"].as_str().unwrap_or("");
            match state
                .store
                .lock()
                .unwrap()
                .organizer_add(collection, history_id, note, color, tags)
            {
                Ok(id) => json(serde_json::json!({"id": id})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/session") => {
            let store = state.store.lock().unwrap();
            match (store.session_config(), store.cookies()) {
                (Ok(config), Ok(cookies)) => {
                    json(serde_json::json!({"config": config, "cookies": cookies}))
                }
                (Err(e), _) | (_, Err(e)) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/session") => {
            let ids: Vec<i64> = body_json["login_history_ids"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_i64()).collect())
                .unwrap_or_default();
            let config = fumbo_core::store2::SessionConfig {
                login_history_ids: ids,
                check_url: body_json["check_url"].as_str().unwrap_or("").to_string(),
                expected_text: body_json["expected_text"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
            };
            match state.store.lock().unwrap().set_session_config(&config) {
                Ok(()) => json(serde_json::json!({"ok": true})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/session/login") => match scanner::session_login(state).await {
            Ok(sent) => json(serde_json::json!({"ok": true, "sent": sent})),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/session/check") => match scanner::session_check(state).await {
            Ok(valid) => json(serde_json::json!({"valid": valid})),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("GET", "/api/har") => {
            let limit = query_param(&full_path, "limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(5000);
            match state.store.lock().unwrap().history(&HistoryFilter {
                limit: Some(limit),
                ..Default::default()
            }) {
                Ok(mut entries) => {
                    entries.reverse();
                    json(fumbo_core::findings::har_export(&entries))
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/har") => match fumbo_core::findings::har_import(&body_json) {
            Ok(exchanges) => {
                let store = state.store.lock().unwrap();
                let mut count = 0;
                for ex in &exchanges {
                    if store
                        .add_history(
                            "har-import",
                            &ex.scheme,
                            &ex.host,
                            ex.port,
                            &ex.req,
                            ex.resp.as_ref(),
                            ex.duration_ms,
                            "",
                        )
                        .is_ok()
                    {
                        count += 1;
                    }
                }
                json(serde_json::json!({"imported": count}))
            }
            Err(e) => err_json(format!("{e:#}")),
        },

        ("GET", "/api/oast") => {
            let token = query_param(&full_path, "token");
            match state
                .store
                .lock()
                .unwrap()
                .oast_interactions(token.as_deref(), 200)
            {
                Ok(items) => json(serde_json::json!({"interactions": items})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/oast/token") => {
            let note = body_json["note"].as_str().unwrap_or("ui");
            match oast::new_token(state, note) {
                Ok(token) => json(serde_json::json!({"token": token})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/report") => {
            let format = query_param(&full_path, "format").unwrap_or_else(|| "html".to_string());
            let store = state.store.lock().unwrap();
            match store.findings(None, None, 10000) {
                Ok(findings) => {
                    let scope = store.scope().map(|s| s.patterns).unwrap_or_default();
                    let data = fumbo_core::phase3::report_data(scope, findings);
                    match format.as_str() {
                        "json" => json(
                            serde_json::from_str::<serde_json::Value>(
                                &fumbo_core::phase3::report_json(&data),
                            )
                            .unwrap_or_default(),
                        ),
                        "markdown" | "md" => (
                            "200 OK".to_string(),
                            "text/markdown".to_string(),
                            fumbo_core::phase3::report_markdown(&data),
                        ),
                        _ => (
                            "200 OK".to_string(),
                            "text/html; charset=utf-8".to_string(),
                            fumbo_core::phase3::report_html(&data),
                        ),
                    }
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/import-api") => {
            let text = body_json["text"].as_str().unwrap_or("");
            let kind = body_json["kind"].as_str().unwrap_or("auto");
            let base = body_json["base"].as_str();
            let send = body_json["send"].as_bool().unwrap_or(false);
            let budget = body_json["budget"].as_u64().unwrap_or(100) as usize;
            match fumbo_core::apispec::parse_api_spec(text, kind, base) {
                Ok(requests) => match scanner3::import_api(state, requests, send, budget).await {
                    Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                    Err(e) => err_json(format!("{e:#}")),
                },
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/graphql") => {
            let url = body_json["url"].as_str().unwrap_or("");
            let budget = body_json["budget"].as_u64().unwrap_or(0) as usize;
            if budget == 0 {
                return err_json("budget is required".to_string());
            }
            match scanner3::graphql_check(state, url, budget).await {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/param-mine") => {
            let url = body_json["url"].as_str().unwrap_or("");
            let budget = body_json["budget"].as_u64().unwrap_or(0) as usize;
            if budget == 0 {
                return err_json("budget is required".to_string());
            }
            match scanner3::param_mine(
                state,
                url,
                budget,
                body_json["delay_ms"].as_u64().unwrap_or(0),
            )
            .await
            {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/ws") => {
            let history_id = query_param(&full_path, "history_id").and_then(|v| v.parse().ok());
            match state.store.lock().unwrap().ws_frames(history_id, 200) {
                Ok(frames) => json(serde_json::json!({"frames": frames})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/dom") => match state.store.lock().unwrap().dom_reports(200) {
            Ok(reports) => json(serde_json::json!({"reports": reports})),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("OPTIONS", "/api/dom-report") => json(serde_json::json!({"ok": true})),
        ("POST", "/api/dom-report") => {
            let page_url = body_json["page_url"].as_str().unwrap_or("");
            let sink = body_json["sink"].as_str().unwrap_or("");
            let source = body_json["source"].as_str().unwrap_or("");
            let detail = body_json["detail"].as_str().unwrap_or("");
            // Only accept reports for in-scope hosts (or empty scope learning mode).
            let host = fumbo_core::web::Url::parse(page_url)
                .map(|u| u.host)
                .unwrap_or_default();
            if !state.proxy_in_scope(&host) {
                return err_json(format!("page host {host} is out of scope"));
            }
            let store = state.store.lock().unwrap();
            match store.dom_add_report(page_url, sink, source, detail) {
                Ok(id) => {
                    if !source.is_empty() && source != "unknown" {
                        let _ = store.upsert_finding(&fumbo_core::findings::NewFinding {
                            check_id: "dom-xss-runtime".into(),
                            title: "DOM XSS flow reported by browser extension".into(),
                            severity: "high".into(), confidence: "firm".into(),
                            host: host.clone(), path: page_url.to_string(), param: String::new(),
                            evidence: format!("sink {sink} received data from {source}: {}",
                                detail.chars().take(200).collect::<String>()),
                            cwe: "CWE-79".into(),
                            remediation: "Use textContent or sanitize before HTML sinks; deploy Trusted Types.".into(),
                            history_id: 0, source: "dom-extension".into(),
                        });
                    }
                    json(serde_json::json!({"ok": true, "id": id}))
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/poc/csrf") => {
            let id = body_json["history_id"].as_i64().unwrap_or(0);
            match state.store.lock().unwrap().history_one(id) {
                Ok(Some(entry)) => (
                    "200 OK".to_string(),
                    "text/html; charset=utf-8".to_string(),
                    fumbo_core::phase3::csrf_poc(&entry),
                ),
                Ok(None) => err_json(format!("history id {id} not found")),
                Err(e) => err_json(format!("{e:#}")),
            }
        }

        ("GET", "/api/search") => {
            let query = query_param(&full_path, "q").unwrap_or_default();
            let store = state.store.lock().unwrap();
            match (
                store.history(&HistoryFilter {
                    limit: Some(5000),
                    ..Default::default()
                }),
                store.findings(None, None, 10000),
                store.endpoints(None),
            ) {
                (Ok(history), Ok(findings), Ok(endpoints)) => json(
                    fumbo_core::phase4::locator_search(&query, &history, &findings, &endpoints, 50),
                ),
                _ => err_json("search failed".to_string()),
            }
        }
        ("GET", "/api/searches") => match state.store.lock().unwrap().saved_searches() {
            Ok(searches) => json(serde_json::to_value(searches).unwrap()),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/searches") => {
            let name = body_json["name"].as_str().unwrap_or("");
            let query = body_json["query"].as_str().unwrap_or("");
            match state.store.lock().unwrap().saved_search_add(name, query) {
                Ok(id) => json(serde_json::json!({"ok": true, "id": id})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/logger") => {
            let source = query_param(&full_path, "source");
            let limit: i64 = query_param(&full_path, "limit")
                .and_then(|v| v.parse().ok())
                .unwrap_or(200);
            match state.store.lock().unwrap().history(&HistoryFilter {
                limit: Some(limit),
                ..Default::default()
            }) {
                Ok(entries) => {
                    let rows: Vec<serde_json::Value> = entries
                        .iter()
                        .filter(|e| source.as_deref().map(|s| e.source == s).unwrap_or(true))
                        .map(|e| {
                            serde_json::json!({
                                "id": e.id, "ts": e.ts, "source": e.source, "method": e.method,
                                "scheme": e.scheme, "host": e.host, "port": e.port, "path": e.path,
                                "status": e.status, "duration_ms": e.duration_ms,
                            })
                        })
                        .collect();
                    json(serde_json::to_value(rows).unwrap())
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/hunt") => match state.store.lock().unwrap().hunts(50) {
            Ok(hunts) => json(serde_json::to_value(hunts).unwrap()),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/hunt") => {
            let goal = body_json["goal"].as_str().unwrap_or("");
            let budget = body_json["budget"].as_i64().unwrap_or(0);
            match state.store.lock().unwrap().hunt_create(goal, budget) {
                Ok(id) => json(serde_json::json!({"ok": true, "hunt_id": id})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/hunt/propose") => {
            let hunt_id = body_json["hunt_id"].as_i64().unwrap_or(0);
            let checks: Vec<String> = body_json["checks"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            match state.store.lock().unwrap().hunt_propose(
                hunt_id,
                body_json["title"].as_str().unwrap_or(""),
                body_json["url"].as_str().unwrap_or(""),
                &checks,
                body_json["budget"].as_i64().unwrap_or(30),
                body_json["rationale"].as_str().unwrap_or(""),
                body_json["actor"].as_str().unwrap_or("agent"),
            ) {
                Ok(id) => {
                    json(serde_json::json!({"ok": true, "proposal_id": id, "status": "pending"}))
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/hunt/propose-ai") => {
            let hunt_id = body_json["hunt_id"].as_i64().unwrap_or(0);
            match hunt::hunt_propose_ai(state, hunt_id).await {
                Ok(ids) => json(serde_json::json!({"ok": true, "proposal_ids": ids})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/hunt/approve") => {
            let proposal_id = body_json["proposal_id"].as_i64().unwrap_or(0);
            match hunt::hunt_approve(state, proposal_id, "human").await {
                Ok(result) => json(result),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/hunt/reject") => {
            let proposal_id = body_json["proposal_id"].as_i64().unwrap_or(0);
            match hunt::hunt_reject(state, proposal_id, "human") {
                Ok(()) => json(serde_json::json!({"ok": true})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/hunt/kill") => {
            let hunt_id = body_json["hunt_id"].as_i64().unwrap_or(0);
            match hunt::hunt_kill(state, hunt_id, "human") {
                Ok(()) => json(serde_json::json!({"ok": true})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/audit") => {
            let hunt_id = query_param(&full_path, "hunt_id").and_then(|v| v.parse().ok());
            match state.store.lock().unwrap().audit_log(hunt_id, 200) {
                Ok(entries) => json(serde_json::to_value(entries).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/import") => {
            let kind = body_json["kind"].as_str().unwrap_or("");
            let text = body_json["text"].as_str().unwrap_or("");
            let exchanges = match kind {
                "burp-xml" | "burp" => fumbo_core::phase4::burp_xml_import(text),
                "zap" => fumbo_core::phase4::zap_json_import(text),
                "caido" => fumbo_core::phase4::caido_import(text),
                "har" => serde_json::from_str(text)
                    .map_err(|e| anyhow::anyhow!("not JSON: {e}"))
                    .and_then(|v| fumbo_core::findings::har_import(&v)),
                other => Err(anyhow::anyhow!("unknown import kind {other}")),
            };
            match exchanges {
                Ok(exchanges) => {
                    let store = state.store.lock().unwrap();
                    let mut count = 0;
                    for ex in &exchanges {
                        if store
                            .add_history(
                                &format!("{kind}-import"),
                                &ex.scheme,
                                &ex.host,
                                ex.port,
                                &ex.req,
                                ex.resp.as_ref(),
                                ex.duration_ms,
                                "",
                            )
                            .is_ok()
                        {
                            count += 1;
                        }
                    }
                    json(serde_json::json!({"ok": true, "imported": count}))
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/export/burp-xml") => {
            match state.store.lock().unwrap().history(&HistoryFilter {
                limit: Some(5000),
                ..Default::default()
            }) {
                Ok(mut entries) => {
                    entries.reverse();
                    (
                        "200 OK".to_string(),
                        "application/xml".to_string(),
                        fumbo_core::phase4::burp_xml_export(&entries),
                    )
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/browser-crawl") => {
            let seeds: Vec<String> = body_json["seeds"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let options = cdp::BrowserCrawlOptions {
                seeds,
                max_pages: body_json["max_pages"].as_u64().unwrap_or(50) as usize,
                wait_ms: body_json["wait_ms"].as_u64().unwrap_or(800),
            };
            match cdp::browser_crawl(state, &options).await {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/authz-matrix") => {
            let url = body_json["url"].as_str().unwrap_or("");
            let budget = body_json["budget"].as_u64().unwrap_or(0) as usize;
            match scanner4::authz_matrix(state, url, budget).await {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/session/users") => match state.store.lock().unwrap().session_users() {
            Ok(users) => json(serde_json::to_value(users).unwrap()),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/session/users") => {
            match state.store.lock().unwrap().session_user_add(
                body_json["name"].as_str().unwrap_or(""),
                body_json["cookie"].as_str().unwrap_or(""),
                body_json["note"].as_str().unwrap_or(""),
            ) {
                Ok(id) => json(serde_json::json!({"ok": true, "id": id})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/session/token-rules") => match state.store.lock().unwrap().token_rules() {
            Ok(rules) => json(serde_json::to_value(rules).unwrap()),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/session/token-rules") => {
            let rule = fumbo_core::phase4::TokenRule {
                name: body_json["name"].as_str().unwrap_or("token").to_string(),
                kind: body_json["kind"].as_str().unwrap_or("jsonpath").to_string(),
                pattern: body_json["pattern"]
                    .as_str()
                    .unwrap_or("access_token")
                    .to_string(),
                header_name: body_json["header_name"]
                    .as_str()
                    .unwrap_or("Authorization")
                    .to_string(),
                header_template: body_json["header_template"]
                    .as_str()
                    .unwrap_or("Bearer {token}")
                    .to_string(),
            };
            match state.store.lock().unwrap().token_rule_add(&rule) {
                Ok(id) => json(serde_json::json!({"ok": true, "id": id})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/poc/cors") => {
            let url = body_json["url"].as_str().unwrap_or("");
            (
                "200 OK".to_string(),
                "text/html; charset=utf-8".to_string(),
                fumbo_core::phase4::cors_poc(url),
            )
        }
        ("POST", "/api/ai/hunt-suggest") => {
            let _ = state
                .store
                .lock()
                .unwrap()
                .sync_endpoints_from_history(&state.scope());
            let issues = state.store.lock().unwrap().findings(None, None, 200);
            let tree = state.store.lock().unwrap().sitemap_tree();
            match (issues, tree) {
                (Ok(issues), Ok(tree)) => {
                    let prompt = ai::hunt_prompt(
                        &serde_json::to_string(&issues).unwrap_or_default(),
                        &tree.to_string(),
                    );
                    match ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await {
                        Ok(result) => json(
                            serde_json::json!({"result": result, "note": "suggestions only, nothing sent to targets"}),
                        ),
                        Err(e) => err_json(format!("{e:#}")),
                    }
                }
                _ => err_json("could not load issues or sitemap".to_string()),
            }
        }
        ("POST", "/api/ai/triage") => {
            let id = body_json["issue_id"].as_i64().unwrap_or(0);
            let found = state.store.lock().unwrap().finding_one(id);
            match found {
                Ok(Some(finding)) => {
                    let prompt = ai::triage_prompt(&finding);
                    match ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await {
                        Ok(result) => json(serde_json::json!({"result": result})),
                        Err(e) => err_json(format!("{e:#}")),
                    }
                }
                Ok(None) => err_json(format!("issue {id} not found")),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/ai/suggest-sitemap") => {
            let _ = state
                .store
                .lock()
                .unwrap()
                .sync_endpoints_from_history(&state.scope());
            let tree_result = state.store.lock().unwrap().sitemap_tree();
            match tree_result {
                Ok(tree) => {
                    let prompt = ai::sitemap_prompt(&tree.to_string());
                    match ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await {
                        Ok(result) => json(serde_json::json!({"result": result})),
                        Err(e) => err_json(format!("{e:#}")),
                    }
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/ai/explain") | ("POST", "/api/ai/suggest") => {
            let id = body_json["history_id"].as_i64().unwrap_or(0);
            let entry = state.store.lock().unwrap().history_one(id);
            match entry {
                Ok(Some(entry)) => {
                    let prompt = if path.ends_with("explain") {
                        ai::explain_prompt(&entry)
                    } else {
                        ai::suggest_prompt(&entry)
                    };
                    match ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await {
                        Ok(result) => json(serde_json::json!({"result": result})),
                        Err(e) => err_json(format!("{e:#}")),
                    }
                }
                Ok(None) => err_json(format!("history id {id} not found")),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        _ => {
            if method == "GET" && path.starts_with("/api/inspect/") {
                if let Ok(id) = path.trim_start_matches("/api/inspect/").parse::<i64>() {
                    return match state.store.lock().unwrap().history_one(id) {
                        Ok(Some(entry)) => json(fumbo_core::phase4::inspect_entry(&entry)),
                        Ok(None) => err_json(format!("history id {id} not found")),
                        Err(e) => err_json(format!("{e:#}")),
                    };
                }
            }
            if method == "GET" && path.starts_with("/api/hunt/") {
                if let Ok(id) = path.trim_start_matches("/api/hunt/").parse::<i64>() {
                    return match hunt::hunt_status(state, id) {
                        Ok(status) => json(serde_json::to_value(status).unwrap()),
                        Err(e) => err_json(format!("{e:#}")),
                    };
                }
            }
            if method == "GET" && path.starts_with("/api/history/") {
                if let Ok(id) = path.trim_start_matches("/api/history/").parse::<i64>() {
                    return match state.store.lock().unwrap().history_one(id) {
                        Ok(Some(entry)) => json(serde_json::to_value(entry).unwrap()),
                        Ok(None) => err_json(format!("history id {id} not found")),
                        Err(e) => err_json(format!("{e:#}")),
                    };
                }
            }
            if method == "POST" && path.starts_with("/api/intercept/") {
                // /api/intercept/{id}/forward|drop, optional {"raw": "..."} edit
                let parts: Vec<&str> = path.split('/').collect();
                if parts.len() == 5 {
                    if let Ok(id) = parts[3].parse::<u64>() {
                        let decision = match parts[4] {
                            "forward" => InterceptDecision::Forward(
                                body_json["raw"].as_str().map(|s| s.to_string()),
                            ),
                            "drop" => InterceptDecision::Drop,
                            _ => return err_json("unknown intercept action".to_string()),
                        };
                        let entry = state.pending.lock().unwrap().remove(&id);
                        return match entry {
                            Some((_, tx)) => {
                                let _ = tx.send(decision);
                                json(serde_json::json!({"ok": true, "id": id}))
                            }
                            None => err_json(format!("no held request with id {id}")),
                        };
                    }
                }
            }
            if method == "GET" && path.starts_with("/api/issues/") {
                if let Ok(id) = path.trim_start_matches("/api/issues/").parse::<i64>() {
                    return match state.store.lock().unwrap().finding_one(id) {
                        Ok(Some(finding)) => json(serde_json::to_value(finding).unwrap()),
                        Ok(None) => err_json(format!("issue {id} not found")),
                        Err(e) => err_json(format!("{e:#}")),
                    };
                }
            }
            if method == "DELETE" && path.starts_with("/api/organizer/") {
                if let Ok(id) = path.trim_start_matches("/api/organizer/").parse::<i64>() {
                    let _ = state.store.lock().unwrap().organizer_remove(id);
                    return json(serde_json::json!({"ok": true}));
                }
            }
            if method == "DELETE" && path.starts_with("/api/rules/") {
                if let Ok(id) = path.trim_start_matches("/api/rules/").parse::<i64>() {
                    let _ = state.store.lock().unwrap().delete_rule(id);
                    let _ = state.refresh_rules();
                    return json(serde_json::json!({"ok": true}));
                }
            }
            (
                "404 Not Found".to_string(),
                "application/json".to_string(),
                serde_json::json!({"error": "not found"}).to_string(),
            )
        }
    }
}
