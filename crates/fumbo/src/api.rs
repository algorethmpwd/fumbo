use crate::ai;
use crate::client::Conn;
use crate::state::{AppState, InterceptDecision};
use crate::{cdp, gaps, hunt, oast, scanner, scanner3, scanner4, tools};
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
                let (status, content_type, body) = Box::pin(handle(&state, &req)).await;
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

    // Shared hunt queue / team auth (v0.6): when FUMBO_API_REQUIRE_TOKEN=1,
    // hunt and comment routes need a valid API token (Bearer). Default
    // off because the API binds localhost; turn it on before any LAN bind.
    if std::env::var("FUMBO_API_REQUIRE_TOKEN")
        .map(|v| v == "1")
        .unwrap_or(false)
        && (path.starts_with("/api/hunt") || path.starts_with("/api/comments"))
    {
        let presented = req
            .header("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        if !state.store.lock().unwrap().api_token_valid(presented) {
            return (
                "401 Unauthorized".to_string(),
                "application/json".to_string(),
                serde_json::json!({"error": "valid API token required for shared hunt queue"})
                    .to_string(),
            );
        }
    }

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
            "intercept": state.intercept_on(),
            "intercept_pending": state.pending_sorted().len(),
            "intercept_diag": state.diag(),
            "ws_hold": *state.ws_hold_on.read().unwrap(),
            "ws_pending": state.ws_pending.lock().unwrap().len(),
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
        ("GET", "/api/qr") => {
            let text = query_param(&full_path, "text").unwrap_or_default();
            match crate::phone::qr_svg(&text) {
                Ok(svg) => ("200 OK".to_string(), "image/svg+xml".to_string(), svg),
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
        ("POST", "/api/comparer") => {
            let left = body_json["left"].as_str().unwrap_or("");
            let right = body_json["right"].as_str().unwrap_or("");
            json(serde_json::json!({"diff": fumbo_core::compare(left, right)}))
        }
        ("POST", "/api/sequencer") => {
            let tokens: Vec<String> = body_json["tokens"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_else(|| {
                    body_json["text"]
                        .as_str()
                        .unwrap_or("")
                        .lines()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty())
                        .collect()
                });
            json(serde_json::to_value(fumbo_core::sequencer(&tokens)).unwrap())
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
            let released = state.set_intercept(on);
            json(serde_json::json!({"intercept": on, "released": released}))
        }
        ("GET", "/api/intercept/pending") => {
            json(serde_json::to_value(state.pending_sorted()).unwrap())
        }
        ("GET", "/api/intercept/status") => json(serde_json::json!({
            "intercept": state.intercept_on(),
            "pending": state.pending_sorted(),
            "diag": state.diag(),
            "scope": state.scope().patterns,
            "ws_hold": *state.ws_hold_on.read().unwrap(),
            "ws_pending": state.ws_pending.lock().unwrap().len(),
        })),
        ("POST", "/api/intercept/forward-all") => {
            let released = state.decide_all(InterceptDecision::Forward(None));
            json(serde_json::json!({"ok": true, "released": released}))
        }
        ("POST", "/api/intercept/drop-all") => {
            let released = state.decide_all(InterceptDecision::Drop);
            json(serde_json::json!({"ok": true, "released": released}))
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
                Ok(items) => json(serde_json::json!({
                    "interactions": items,
                    "listeners": state.oast_listeners.read().unwrap().iter()
                        .map(|(proto, addr)| serde_json::json!({"protocol": proto, "addr": addr, "running": true}))
                        .collect::<Vec<_>>(),
                })),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/oast/token") => {
            let note = body_json["note"].as_str().unwrap_or("ui");
            match oast::new_token(state, note) {
                Ok(token) => {
                    let listeners = state.oast_listeners.read().unwrap().clone();
                    let http_addr = listeners
                        .iter()
                        .find(|(p, _)| p == "http")
                        .map(|(_, a)| a.clone());
                    let payload_url = match &http_addr {
                        Some(addr) => format!("http://{addr}/{token}/"),
                        None => format!("http://YOUR-OAST-HOST/{token}/"),
                    };
                    json(serde_json::json!({
                        "token": token,
                        "payload_url": payload_url,
                        "payload_host": format!("{token}.YOUR-OAST-DOMAIN"),
                        "listeners": listeners.iter()
                            .map(|(proto, addr)| serde_json::json!({"protocol": proto, "addr": addr, "running": true}))
                            .collect::<Vec<_>>(),
                    }))
                }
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
        ("GET", "/api/graph") => {
            let store = state.store.lock().unwrap();
            let _ = store.sync_endpoints_from_history(&state.scope());
            match (
                store.endpoints(None),
                store.findings(None, None, 5000),
                store.history(&HistoryFilter {
                    limit: Some(1000),
                    ..Default::default()
                }),
            ) {
                (Ok(endpoints), Ok(findings), Ok(history)) => json(
                    serde_json::to_value(fumbo_core::v05::build_graph(
                        &endpoints, &findings, &history,
                    ))
                    .unwrap(),
                ),
                _ => err_json("graph build failed".to_string()),
            }
        }
        ("GET", "/api/labs") => {
            let running = state.labs.lock().unwrap();
            let labs: Vec<serde_json::Value> = fumbo_core::v05::lab_defs()
                .iter()
                .map(|def| {
                    serde_json::json!({
                        "id": def.id, "name": def.name, "description": def.description,
                        "default_port": def.default_port, "expected": def.expected,
                        "seed_paths": def.seed_paths,
                        "running_url": running.get(def.id).map(|(url, _)| url.clone()),
                    })
                })
                .collect();
            json(serde_json::json!({"labs": labs}))
        }
        ("POST", "/api/labs/start") => {
            let id = body_json["id"].as_str().unwrap_or("").to_string();
            let already = state
                .labs
                .lock()
                .unwrap()
                .get(&id)
                .map(|(url, _)| url.clone());
            if let Some(url) = already {
                json(serde_json::json!({"ok": true, "id": id, "url": url, "already_running": true}))
            } else {
                let lab_state = crate::labs::LabState::default();
                match crate::labs::start_lab(&id, 0, lab_state.clone()).await {
                    Ok(running) => {
                        // Labs are localhost targets the user asked for;
                        // add loopback to scope so crawl/scan can run.
                        let scope = {
                            let store = state.store.lock().unwrap();
                            let _ = store.add_scope("127.0.0.1");
                            store.scope().ok()
                        };
                        if let Some(scope) = scope {
                            let _ = state.set_scope(scope);
                        }
                        state
                            .labs
                            .lock()
                            .unwrap()
                            .insert(id.clone(), (running.url.clone(), lab_state));
                        json(serde_json::json!({"ok": true, "id": id, "url": running.url}))
                    }
                    Err(e) => err_json(format!("{e:#}")),
                }
            }
        }
        ("POST", "/api/labs/reset") => {
            let id = body_json["id"].as_str().unwrap_or("");
            match state.labs.lock().unwrap().get(id) {
                Some((_, lab_state)) => {
                    lab_state.reset();
                    json(serde_json::json!({"ok": true, "id": id}))
                }
                None => err_json(format!("lab {id} is not running")),
            }
        }
        ("GET", "/api/labs/score") => {
            let id = query_param(&full_path, "id").unwrap_or_else(|| "shop".to_string());
            match state.store.lock().unwrap().findings(None, None, 5000) {
                Ok(findings) => match fumbo_core::v05::lab_score(&id, &findings, Some("127.0.0.1"))
                {
                    Ok(score) => json(serde_json::to_value(score).unwrap()),
                    Err(e) => err_json(format!("{e:#}")),
                },
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/phone") => {
            let host_header = req.header("host").unwrap_or("127.0.0.1:8090").to_string();
            let api_port: u16 = host_header
                .rsplit(':')
                .next()
                .and_then(|p| p.parse().ok())
                .unwrap_or(8090);
            let proxy_port: u16 = query_param(&full_path, "proxy_port")
                .and_then(|p| p.parse().ok())
                .unwrap_or(8080);
            let host_override = query_param(&full_path, "host");
            match crate::phone::phone_setup(api_port, proxy_port, host_override.as_deref()) {
                Ok(setup) => json(serde_json::to_value(setup).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/phone") => {
            let host_header = req.header("host").unwrap_or("127.0.0.1:8090").to_string();
            let proxy_host = host_header
                .rsplit_once(':')
                .map(|(h, _)| h.to_string())
                .unwrap_or_else(|| crate::phone::lan_ip().unwrap_or_else(|| "127.0.0.1".into()));
            let proxy_port: u16 = query_param(&full_path, "proxy_port")
                .and_then(|p| p.parse().ok())
                .unwrap_or(8080);
            (
                "200 OK".to_string(),
                "text/html; charset=utf-8".to_string(),
                crate::phone::setup_page(&proxy_host, proxy_port),
            )
        }
        ("GET", "/api/brain") => match state.store.lock().unwrap().brain_stats() {
            Ok(stats) => json(serde_json::json!({"stats": stats})),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/brain/mark") => {
            let issue_id = body_json["issue_id"].as_i64().unwrap_or(0);
            let fp = body_json["false_positive"].as_bool().unwrap_or(true);
            let note = body_json["note"].as_str().unwrap_or("");
            match state
                .store
                .lock()
                .unwrap()
                .brain_mark_finding(issue_id, fp, note)
            {
                Ok(()) => json(
                    serde_json::json!({"ok": true, "issue_id": issue_id, "false_positive": fp}),
                ),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/hunt/plan") => {
            let hunt_id = body_json["hunt_id"].as_i64().unwrap_or(0);
            let seed = body_json["seed"].as_str();
            let max = body_json["max_proposals"].as_u64().unwrap_or(10) as usize;
            match hunt::hunt_plan(state, hunt_id, seed, max, "planner").await {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/hunt/run") => {
            let hunt_id = body_json["hunt_id"].as_i64().unwrap_or(0);
            let seed = body_json["seed"].as_str();
            let max = body_json["max_proposals"].as_u64().unwrap_or(10) as usize;
            let approve_top = body_json["approve_top"].as_u64().unwrap_or(0) as usize;
            match hunt::hunt_run(state, hunt_id, seed, max, approve_top, "human").await {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/report/bounty") => {
            let issue_id: i64 = query_param(&full_path, "issue")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let platform =
                query_param(&full_path, "platform").unwrap_or_else(|| "hackerone".into());
            let store = state.store.lock().unwrap();
            match store.finding_one(issue_id) {
                Ok(Some(finding)) => {
                    let history = if finding.history_id > 0 {
                        store.history_one(finding.history_id).ok().flatten()
                    } else {
                        None
                    };
                    match fumbo_core::v05::bounty_report(&finding, history.as_ref(), &platform) {
                        Ok(report) => ("200 OK".to_string(), "text/markdown".to_string(), report),
                        Err(e) => err_json(format!("{e:#}")),
                    }
                }
                Ok(None) => err_json(format!("issue {issue_id} not found")),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        // ------------------------------------------------ v0.6 Burp gaps
        ("GET", "/api/plugins") => {
            let registry_path = query_param(&full_path, "registry")
                .unwrap_or_else(|| "plugins/registry.json".to_string());
            let dir = query_param(&full_path, "dir").unwrap_or_else(|| "plugins".to_string());
            let registry = gaps::load_registry(std::path::Path::new(&registry_path))
                .map(|r| serde_json::to_value(r).unwrap())
                .unwrap_or_else(|e| serde_json::json!({"error": format!("{e:#}"), "plugins": []}));
            let installed: Vec<serde_json::Value> =
                crate::plugins::discover_plugins(std::path::Path::new(&dir))
                    .map(|items| {
                        items
                            .iter()
                            .map(|(manifest, path)| {
                                serde_json::json!({
                                    "name": manifest.name,
                                    "path": path.display().to_string(),
                                    "sha256": gaps::bundle_hash_dir(path).unwrap_or_default(),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
            json(
                serde_json::json!({"registry": registry, "installed": installed,
                "warning": "Static git registry, checksum-pinned. No central store. Subprocess plugins run with your privileges."}),
            )
        }
        ("POST", "/api/plugins/install") => {
            let name = body_json["name"].as_str().unwrap_or("").to_string();
            let registry_path = body_json["registry"]
                .as_str()
                .unwrap_or("plugins/registry.json")
                .to_string();
            let dir = body_json["dir"].as_str().unwrap_or("plugins").to_string();
            match gaps::load_registry(std::path::Path::new(&registry_path)) {
                Ok(registry) => match registry.plugins.iter().find(|e| e.name == name) {
                    Some(entry) => match gaps::plugin_install(entry, std::path::Path::new(&dir)) {
                        Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                        Err(e) => err_json(format!("{e:#}")),
                    },
                    None => err_json(format!("plugin {name} not in registry")),
                },
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/plugins/remove") => {
            let name = body_json["name"].as_str().unwrap_or("");
            let dir = body_json["dir"].as_str().unwrap_or("plugins");
            match gaps::plugin_remove(name, std::path::Path::new(dir)) {
                Ok(()) => json(serde_json::json!({"ok": true, "removed": name})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/oast/deploy") => {
            let out = body_json["out"].as_str().unwrap_or("deploy/oast");
            let domain = body_json["domain"].as_str().unwrap_or("oast.example.com");
            match gaps::oast_deploy_write(std::path::Path::new(out), domain) {
                Ok(files) => json(serde_json::json!({"ok": true, "files": files,
                    "note": "You still need a VPS and a domain. Fumbo runs no public Collaborator infra."})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/poc/clickjack-recorder") => {
            let url = body_json["url"].as_str().unwrap_or("");
            (
                "200 OK".to_string(),
                "text/html; charset=utf-8".to_string(),
                fumbo_core::v06::clickjack_recorder_poc(url),
            )
        }

        ("POST", "/api/scan-control") => {
            let action = body_json["action"].as_str().unwrap_or("status");
            if action == "recovery" {
                json(crate::v07::scan_recovery(state))
            } else {
                match crate::v07::scan_control(action) {
                    Ok(v) => json(serde_json::json!({"scan": v})),
                    Err(e) => err_json(format!("{e:#}")),
                }
            }
        }
        ("GET", "/api/labs/external") => {
            json(serde_json::json!({"labs": crate::v07::external_labs()}))
        }
        ("POST", "/api/labs/run-external") => {
            match crate::v07::run_external_lab(
                state,
                body_json["lab"].as_str().unwrap_or(""),
                body_json["url"].as_str().unwrap_or(""),
                body_json["budget"].as_u64().unwrap_or(0) as usize,
            )
            .await
            {
                Ok(score) => json(serde_json::to_value(score).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/deep-checks") => {
            match crate::v07::run_deep_checks(
                state,
                body_json["url"].as_str().unwrap_or(""),
                body_json["budget"].as_u64().unwrap_or(0) as usize,
                body_json["oast_base"].as_str(),
            )
            .await
            {
                Ok(out) => json(out),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/oast/doctor") => json(
            crate::v07::oast_doctor(
                state,
                body_json["domain"].as_str(),
                body_json["dns"].as_str(),
            )
            .await,
        ),
        // ------------------------------------------------ v0.8 surpass pack
        ("GET", "/api/scoreboard") => json(crate::v08::scoreboard_json()),
        ("GET", "/api/scoreboard/export") => {
            let format = query_param(&full_path, "format").unwrap_or_else(|| "markdown".into());
            match crate::v08::scoreboard_export(&format) {
                Ok(text) => {
                    let ct = match format.as_str() {
                        "html" => "text/html; charset=utf-8",
                        "json" => "application/json",
                        "badge" | "svg" => "image/svg+xml",
                        _ => "text/markdown",
                    };
                    ("200 OK".to_string(), ct.to_string(), text)
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/scope-audit") => json(crate::v08::scope_audit()),
        ("POST", "/api/perf") => {
            let intruder_requests = body_json["intruder_requests"].as_u64().unwrap_or(300) as usize;
            let history_rows = body_json["history_rows"].as_u64().unwrap_or(20000) as usize;
            match crate::v08::perf_benchmark(
                state,
                intruder_requests.min(2000),
                history_rows.min(100_000),
            )
            .await
            {
                Ok(out) => json(out),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/ai/config") => {
            let c = ai::load_config();
            json(serde_json::json!({"provider": c.provider, "model": c.model,
                "base_url": c.base_url, "key_status": ai::key_status(&c),
                "has_key": ai::resolve_key(&c).is_some(),
                "providers": ["openai-compatible","anthropic","gemini","ollama","lmstudio"]}))
        }
        ("POST", "/api/ai/config") => {
            // Save provider/model/base URL. The API key, if given, goes
            // straight to the OS keyring and is never returned or logged.
            let mut c = ai::load_config();
            if let Some(v) = body_json["provider"].as_str() {
                c.provider = v.to_string();
            }
            if let Some(v) = body_json["model"].as_str() {
                c.model = v.trim().to_string();
            }
            if let Some(v) = body_json["base_url"].as_str() {
                if !v.trim().is_empty() {
                    c.base_url = v.trim().trim_end_matches('/').to_string();
                }
            }
            match c.provider.as_str() {
                "ollama" if body_json["base_url"].as_str().unwrap_or("").is_empty() => {
                    c.base_url = "http://127.0.0.1:11434/v1".into()
                }
                "lmstudio" if body_json["base_url"].as_str().unwrap_or("").is_empty() => {
                    c.base_url = "http://127.0.0.1:1234/v1".into()
                }
                "anthropic" if body_json["base_url"].as_str().unwrap_or("").is_empty() => {
                    c.base_url = "https://api.anthropic.com".into()
                }
                "gemini" if body_json["base_url"].as_str().unwrap_or("").is_empty() => {
                    c.base_url = "https://generativelanguage.googleapis.com".into()
                }
                _ => {}
            }
            c.key_ref = c.provider.clone();
            let key = body_json["api_key"]
                .as_str()
                .unwrap_or("")
                .trim()
                .to_string();
            let stored = if key.is_empty() {
                Ok(false)
            } else {
                ai::store_key_in_keyring(&c.key_ref, &key).map(|_| true)
            };
            match stored.and_then(|stored| ai::save_config(&c).map(|_| stored)) {
                Ok(stored) => json(serde_json::json!({"ok": true, "provider": c.provider,
                    "model": c.model, "base_url": c.base_url, "key_stored": stored,
                    "key_status": ai::key_status(&c)})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/ai/test") => {
            // Test connection with the saved config, or unsaved overrides
            // from the form. A key typed in the form is used once for
            // this call only unless Save was pressed (keyring).
            let mut c = ai::load_config();
            if let Some(v) = body_json["provider"].as_str() {
                c.provider = v.to_string();
            }
            if let Some(v) = body_json["model"].as_str() {
                if !v.trim().is_empty() {
                    c.model = v.trim().to_string();
                }
            }
            if let Some(v) = body_json["base_url"].as_str() {
                if !v.trim().is_empty() {
                    c.base_url = v.trim().trim_end_matches('/').to_string();
                }
            }
            let form_key = body_json["api_key"]
                .as_str()
                .unwrap_or("")
                .trim()
                .to_string();
            let started = std::time::Instant::now();
            let result = if form_key.is_empty() {
                ai::chat(&c, "You are a connection test.", "Reply with exactly: OK").await
            } else {
                ai::chat_with_key(
                    &c,
                    "You are a connection test.",
                    "Reply with exactly: OK",
                    Some(&form_key),
                )
                .await
            };
            match result {
                Ok(reply) => json(serde_json::json!({"ok": true, "provider": c.provider,
                    "model": c.model, "latency_ms": started.elapsed().as_millis() as u64,
                    "reply": reply.chars().take(120).collect::<String>()})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/ai/command") => {
            // AI command box: the model picks ONE allowlisted Fumbo tool
            // as JSON. Read-only tools run at once. Anything that would
            // send traffic becomes a hunt proposal that a human must
            // approve (scope + budget checked here, zero traffic sent).
            let message = body_json["message"]
                .as_str()
                .unwrap_or("")
                .trim()
                .to_string();
            if message.is_empty() {
                err_json("message is required".into())
            } else {
                let scope = state.scope();
                let system = format!("{} Reply with ONLY one JSON object, no markdown: \
                    {{\"reply\":\"short answer\",\"tool\":\"none|status|list_issues|triage|hunt_propose\",\
                    \"args\":{{\"issue_id\":0,\"goal\":\"\",\"url\":\"\",\"checks\":[\"xss\"],\"budget\":30}}}}. \
                    Use hunt_propose for any crawl or active scan request; it needs human approval. \
                    In-scope hosts: {:?}. Never propose out-of-scope URLs.",
                    ai::SYSTEM_PROMPT, scope.patterns);
                match ai::chat(
                    &ai::load_config(),
                    &system,
                    &fumbo_core::redact_for_ai(&message),
                )
                .await
                {
                    Err(e) => err_json(format!("{e:#}")),
                    Ok(raw) => {
                        let start = raw.find('{').unwrap_or(0);
                        let end = raw.rfind('}').map(|i| i + 1).unwrap_or(raw.len());
                        let parsed: serde_json::Value = serde_json::from_str(&raw[start..end])
                            .unwrap_or(
                                serde_json::json!({"reply": raw, "tool": "none", "args": {}}),
                            );
                        let reply = parsed["reply"].as_str().unwrap_or("").to_string();
                        let tool = parsed["tool"].as_str().unwrap_or("none").to_string();
                        let args = parsed["args"].clone();
                        let tool_result: serde_json::Value = match tool.as_str() {
                            "status" => {
                                let store = state.store.lock().unwrap();
                                serde_json::json!({"scope": scope.patterns,
                                    "issues": store.findings(None, None, 5000).map(|v| v.len()).unwrap_or(0),
                                    "history": store.history(&HistoryFilter{limit: Some(100000), ..Default::default()}).map(|v| v.len()).unwrap_or(0)})
                            }
                            "list_issues" => {
                                let issues = state
                                    .store
                                    .lock()
                                    .unwrap()
                                    .findings(None, None, 50)
                                    .unwrap_or_default();
                                serde_json::json!({"issues": issues.iter().map(|f| serde_json::json!(
                                    {"id": f.id, "check": f.check_id, "severity": f.severity,
                                     "host": f.host, "path": f.path})).collect::<Vec<_>>()})
                            }
                            "triage" => {
                                let id = args["issue_id"].as_i64().unwrap_or(0);
                                let found = state.store.lock().unwrap().finding_one(id);
                                match found {
                                    Ok(Some(f)) => match ai::chat(
                                        &ai::load_config(),
                                        ai::SYSTEM_PROMPT,
                                        &ai::triage_prompt(&f),
                                    )
                                    .await
                                    {
                                        Ok(t) => serde_json::json!({"issue_id": id, "triage": t}),
                                        Err(e) => serde_json::json!({"error": format!("{e:#}")}),
                                    },
                                    _ => {
                                        serde_json::json!({"error": format!("issue {id} not found")})
                                    }
                                }
                            }
                            "hunt_propose" => {
                                let url = args["url"].as_str().unwrap_or("").to_string();
                                let budget = args["budget"].as_i64().unwrap_or(30).clamp(1, 500);
                                let host = fumbo_core::parse_absolute_target(&url)
                                    .map(|t| t.1)
                                    .unwrap_or_default();
                                if host.is_empty() || !scope.allows(&host) {
                                    serde_json::json!({"error": format!("refused: {url} is not in scope"), "sent": 0})
                                } else {
                                    let checks: Vec<String> = args["checks"]
                                        .as_array()
                                        .map(|a| {
                                            a.iter()
                                                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                                .collect()
                                        })
                                        .unwrap_or_else(|| vec!["xss".to_string()]);
                                    let store = state.store.lock().unwrap();
                                    match store
                                        .hunt_create(
                                            args["goal"].as_str().unwrap_or("AI hunt"),
                                            budget,
                                        )
                                        .and_then(|hid| {
                                            store
                                                .hunt_propose(
                                                    hid,
                                                    "AI proposal",
                                                    &url,
                                                    &checks,
                                                    budget,
                                                    &reply,
                                                    "ai",
                                                )
                                                .map(|pid| (hid, pid))
                                        }) {
                                        Ok((hid, pid)) => {
                                            serde_json::json!({"hunt_id": hid, "proposal_id": pid,
                                            "status": "pending_approval", "budget": budget, "sent": 0,
                                            "note": "nothing sent; approve in Hunt tab"})
                                        }
                                        Err(e) => serde_json::json!({"error": format!("{e:#}")}),
                                    }
                                }
                            }
                            _ => serde_json::json!({}),
                        };
                        json(
                            serde_json::json!({"reply": reply, "tool": tool, "tool_result": tool_result}),
                        )
                    }
                }
            }
        }
        ("GET", "/api/ai/detect") => {
            let endpoints = crate::v08::detect_local_ai().await;
            json(serde_json::json!({"local": endpoints, "config": {
                "provider": ai::load_config().provider,
                "model": ai::load_config().model,
                "base_url": ai::load_config().base_url,
                "key_status": ai::key_status(&ai::load_config()),
            }}))
        }
        ("POST", "/api/ai/use-local") => {
            let provider = body_json["provider"].as_str().unwrap_or("ollama");
            let model = body_json["model"].as_str().unwrap_or("");
            if model.trim().is_empty() {
                err_json("model is required".into())
            } else {
                let mut config = ai::load_config();
                config.provider = "openai-compatible".to_string();
                config.model = model.to_string();
                config.base_url = match provider {
                    "lmstudio" | "lm-studio" => std::env::var("FUMBO_LMSTUDIO_URL")
                        .unwrap_or_else(|_| "http://127.0.0.1:1234/v1".into()),
                    _ => {
                        std::env::var("FUMBO_OLLAMA_URL")
                            .unwrap_or_else(|_| "http://127.0.0.1:11434".into())
                            + "/v1"
                    }
                };
                match ai::save_config(&config) {
                    Ok(_) => json(serde_json::json!({"ok": true, "provider": provider,
                        "model": config.model, "base_url": config.base_url,
                        "key_status": ai::key_status(&config),
                        "note": "local model, no key needed, no data leaves this machine"})),
                    Err(e) => err_json(format!("{e:#}")),
                }
            }
        }
        ("GET", "/api/graph.svg") => {
            let store = state.store.lock().unwrap();
            let scope = state.scope();
            let _ = store.sync_endpoints_from_history(&scope);
            let graph = fumbo_core::v05::build_graph(
                &store.endpoints(None).unwrap_or_default(),
                &store.findings(None, None, 5000).unwrap_or_default(),
                &store
                    .history(&HistoryFilter {
                        limit: Some(1000),
                        ..Default::default()
                    })
                    .unwrap_or_default(),
            );
            (
                "200 OK".to_string(),
                "image/svg+xml".to_string(),
                crate::v08::graph_svg(&graph),
            )
        }
        ("GET", "/api/phone/status") => {
            let store = state.store.lock().unwrap();
            let history = store
                .history(&HistoryFilter {
                    limit: Some(500),
                    ..Default::default()
                })
                .unwrap_or_default();
            let proxied = history.iter().filter(|e| e.source == "proxy").count();
            let check_seen = history
                .iter()
                .any(|e| e.host == "fumbo.local" || e.path.contains("fumbo-check"));
            json(serde_json::json!({
                "proxied_requests_seen": proxied,
                "cert_check_seen": check_seen,
                "note": if check_seen { "phone reached Fumbo through the proxy and the CA check page loaded: proxy and CA trust work" }
                        else if proxied > 0 { "proxied traffic seen; open https://fumbo.local/ on the phone to prove CA trust" }
                        else { "no proxied traffic yet: set the phone Wi-Fi proxy, then open https://fumbo.local/" },
            }))
        }
        ("GET", "/phone/check") => (
            "200 OK".to_string(),
            "text/html; charset=utf-8".to_string(),
            crate::phone::check_page(),
        ),
        ("GET", "/api/firstrun") => {
            let store = state.store.lock().unwrap();
            let done = store.setting_get("firstrun_done").ok().flatten().is_some();
            let history = store.history_count().unwrap_or(0);
            json(serde_json::json!({
                "done": done,
                "scope": state.scope().patterns,
                "history": history,
                "browser": gaps::find_browser().map(|p| p.display().to_string()),
                "steps": [
                    {"id": "scope", "label": "Set scope (hosts you may test)", "done": !state.scope().patterns.is_empty()},
                    {"id": "ca", "label": "Download and trust the Fumbo CA", "done": done},
                    {"id": "browser", "label": "Launch the isolated browser through the proxy", "done": history > 0},
                ],
            }))
        }
        ("POST", "/api/firstrun/done") => {
            match state
                .store
                .lock()
                .unwrap()
                .setting_set("firstrun_done", "1")
            {
                Ok(()) => json(serde_json::json!({"ok": true})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/project") => {
            let store = state.store.lock().unwrap();
            json(serde_json::json!({
                "history": store.history_count().unwrap_or(0),
                "issues": store.findings(None, None, 5000).map(|f| f.len()).unwrap_or(0),
                "scope": state.scope().patterns,
                "note": "project is a single SQLite .fumbo file; copy it to back up or share, open another with fumbo --project other.fumbo serve",
            }))
        }
        ("GET", "/api/benchmark") => match crate::v07::history_benchmark(100_000) {
            Ok(out) => json(out),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/browser/launch") => {
            let url = body_json["url"].as_str().unwrap_or("about:blank");
            let proxy = body_json["proxy_addr"].as_str().unwrap_or("127.0.0.1:8080");
            let insecure = body_json["insecure_lab"].as_bool().unwrap_or(false);
            match gaps::launch_browser(url, proxy, insecure) {
                Ok(launch) => json(serde_json::to_value(launch).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/browser") => json(serde_json::json!({
            "browser": gaps::find_browser().map(|p| p.display().to_string()),
        })),
        ("POST", "/api/h2/frames") => {
            let hex = body_json["hex"].as_str().unwrap_or("");
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
                .collect();
            json(serde_json::json!({"frames": fumbo_core::v06::parse_h2_frames(&bytes)}))
        }
        ("POST", "/api/h2/build") => {
            let frame_type = body_json["type"].as_str().unwrap_or("PING");
            let flags = body_json["flags"].as_u64().unwrap_or(0) as u8;
            let stream_id = body_json["stream_id"].as_u64().unwrap_or(0) as u32;
            let payload_hex = body_json["payload_hex"].as_str().unwrap_or("");
            let payload: Vec<u8> = (0..payload_hex.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(payload_hex.get(i..i + 2)?, 16).ok())
                .collect();
            match fumbo_core::v06::build_h2_frame(frame_type, flags, stream_id, &payload) {
                Ok(frame) => json(serde_json::json!({
                    "hex": frame.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    "note": "Frame editor builds raw frames. Live injection: POST /api/h2/inject or fumbo h2 inject.",
                })),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/tls") => match state.store.lock().unwrap().tls_settings() {
            Ok(settings) => {
                let mut value = serde_json::to_value(&settings).unwrap();
                // Never echo the client key back over the API.
                value["client_key_pem"] =
                    serde_json::json!(if settings.client_key_pem.is_empty() {
                        ""
                    } else {
                        "(set, hidden)"
                    });
                json(value)
            }
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/tls") => {
            let current = state
                .store
                .lock()
                .unwrap()
                .tls_settings()
                .unwrap_or_default();
            let settings = fumbo_core::v06::TlsSettings {
                versions: body_json["versions"]
                    .as_str()
                    .unwrap_or(&current.versions)
                    .to_string(),
                alpn: body_json["alpn"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or(current.alpn.clone()),
                client_cert_pem: body_json["client_cert_pem"]
                    .as_str()
                    .unwrap_or(&current.client_cert_pem)
                    .to_string(),
                client_key_pem: match body_json["client_key_pem"].as_str() {
                    Some(key) if key != "(set, hidden)" => key.to_string(),
                    _ => current.client_key_pem.clone(),
                },
                upstream_proxy: body_json["upstream_proxy"]
                    .as_str()
                    .unwrap_or(&current.upstream_proxy)
                    .to_string(),
            };
            let saved = state.store.lock().unwrap().tls_settings_save(&settings);
            match saved {
                Ok(()) => {
                    crate::client::set_tls_settings(settings);
                    json(serde_json::json!({"ok": true,
                        "note": "Client key PEM is stored in the project file. Treat it as a secret."}))
                }
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/session/rules") => match state.store.lock().unwrap().session_rules() {
            Ok(rules) => json(serde_json::json!({"rules": rules})),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/session/rules") => {
            let rule = fumbo_core::v06::SessionRule {
                name: body_json["name"].as_str().unwrap_or("").to_string(),
                tools: body_json["tools"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_else(|| vec!["*".to_string()]),
                action: body_json["action"]
                    .as_str()
                    .unwrap_or("set-header")
                    .to_string(),
                header: body_json["header"].as_str().unwrap_or("").to_string(),
                value: body_json["value"].as_str().unwrap_or("").to_string(),
                order: body_json["order"].as_i64().unwrap_or(0),
            };
            match state.store.lock().unwrap().session_rule_add(&rule) {
                Ok(id) => json(serde_json::json!({"ok": true, "id": id})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/session/rules/remove") => {
            let name = body_json["name"].as_str().unwrap_or("");
            match state.store.lock().unwrap().session_rule_remove(name) {
                Ok(()) => json(serde_json::json!({"ok": true})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/profiles") => match state.store.lock().unwrap().profiles() {
            Ok(profiles) => json(serde_json::json!({"profiles": profiles})),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/profiles") => {
            match serde_json::from_value::<fumbo_core::v06::ScanProfile>(body_json.clone()) {
                Ok(profile) => match state.store.lock().unwrap().profile_save(&profile) {
                    Ok(()) => json(serde_json::json!({"ok": true, "name": profile.name})),
                    Err(e) => err_json(format!("{e:#}")),
                },
                Err(e) => err_json(format!("bad profile: {e}")),
            }
        }
        ("POST", "/api/profiles/run") => {
            let name = body_json["name"].as_str().unwrap_or("quick");
            let seed = body_json["seed"].as_str().unwrap_or("");
            match gaps::run_profile(state, name, seed).await {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/schedules") => match state.store.lock().unwrap().schedules() {
            Ok(schedules) => json(serde_json::json!({"schedules": schedules})),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("POST", "/api/schedules") => {
            let store = state.store.lock().unwrap();
            match store.schedule_add(
                body_json["name"].as_str().unwrap_or("scan"),
                body_json["cron"].as_str().unwrap_or(""),
                body_json["profile"].as_str().unwrap_or("quick"),
                body_json["seed"].as_str().unwrap_or(""),
            ) {
                Ok(id) => json(serde_json::json!({"ok": true, "id": id})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/schedules/remove") => {
            let id = body_json["id"].as_i64().unwrap_or(0);
            match state.store.lock().unwrap().schedule_remove(id) {
                Ok(()) => json(serde_json::json!({"ok": true})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/schedules/run-due") => match gaps::run_due_schedules(state).await {
            Ok(outcomes) => json(serde_json::json!({"ran": outcomes})),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("GET", "/api/ci") => {
            let platform = query_param(&full_path, "platform").unwrap_or_else(|| "github".into());
            let profile_name =
                query_param(&full_path, "profile").unwrap_or_else(|| "standard".into());
            let profile = state.store.lock().unwrap().profile(&profile_name);
            match profile.and_then(|p| fumbo_core::v06::ci_yaml(&platform, &p)) {
                Ok(yaml) => ("200 OK".to_string(), "text/yaml".to_string(), yaml),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/comments") => {
            let finding_id = query_param(&full_path, "finding_id").and_then(|v| v.parse().ok());
            match state.store.lock().unwrap().comments(finding_id) {
                Ok(comments) => json(serde_json::json!({"comments": comments})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/comments") => {
            let store = state.store.lock().unwrap();
            match store.comment_add(
                body_json["finding_id"].as_i64().unwrap_or(0),
                body_json["author"].as_str().unwrap_or("algorethmpwd"),
                body_json["body"].as_str().unwrap_or(""),
                body_json["assignee"].as_str().unwrap_or(""),
            ) {
                Ok(id) => json(serde_json::json!({"ok": true, "id": id})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/tokens") => {
            let name = body_json["name"].as_str().unwrap_or("team");
            match state.store.lock().unwrap().api_token_create(name) {
                Ok(token) => json(serde_json::json!({"ok": true, "name": name, "token": token,
                    "note": "Shown once. Only its hash is stored."})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/tokens/revoke") => {
            let name = body_json["name"].as_str().unwrap_or("");
            match state.store.lock().unwrap().api_token_revoke(name) {
                Ok(()) => json(serde_json::json!({"ok": true})),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/project/export") => {
            let include_history = query_param(&full_path, "history")
                .map(|v| v == "1")
                .unwrap_or(false);
            match gaps::project_export(&state.store.lock().unwrap(), include_history) {
                Ok(bundle) => json(bundle),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("POST", "/api/project/import") => {
            match gaps::project_import_merge(&state.store.lock().unwrap(), &body_json) {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/ws/pending") => {
            let pending: Vec<serde_json::Value> = state
                .ws_pending
                .lock()
                .unwrap()
                .values()
                .map(|(frame, _)| serde_json::to_value(frame).unwrap())
                .collect();
            json(serde_json::json!({
                "hold": *state.ws_hold_on.read().unwrap(),
                "pending": pending,
            }))
        }
        ("POST", "/api/ws/hold") => {
            let on = body_json["on"].as_bool().unwrap_or(false);
            *state.ws_hold_on.write().unwrap() = on;
            json(serde_json::json!({"ok": true, "hold": on}))
        }
        ("POST", "/api/inspect/edit") => {
            let id = body_json["history_id"].as_i64().unwrap_or(0);
            let edits: Vec<(String, String)> = body_json["params"]
                .as_object()
                .map(|obj| {
                    obj.iter()
                        .map(|(k, v)| {
                            (
                                k.clone(),
                                v.as_str()
                                    .map(|s| s.to_string())
                                    .unwrap_or_else(|| v.to_string()),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            let header_edits: Vec<(String, String)> = body_json["headers"]
                .as_object()
                .map(|obj| {
                    obj.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let entry = state.store.lock().unwrap().history_one(id);
            match entry {
                Ok(Some(entry)) => match gaps::inspect_edit_raw(&entry, &edits, &header_edits) {
                    Ok(raw) => {
                        if body_json["send"].as_bool().unwrap_or(false) {
                            match tools::send_repeater(
                                state,
                                &entry.scheme,
                                &entry.host,
                                entry.port,
                                &raw,
                                "inspector",
                            )
                            .await
                            {
                                Ok(outcome) => json(serde_json::json!({
                                    "raw": raw, "sent": true,
                                    "history_id": outcome.history_id,
                                    "status": outcome.status,
                                    "response_head": outcome.response_head,
                                    "response_body": outcome.response_body,
                                })),
                                Err(e) => err_json(format!("{e:#}")),
                            }
                        } else {
                            json(serde_json::json!({"raw": raw, "sent": false}))
                        }
                    }
                    Err(e) => err_json(format!("{e:#}")),
                },
                Ok(None) => err_json(format!("history id {id} not found")),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        ("GET", "/api/analysis") => match gaps::analysis(state) {
            Ok(analysis) => {
                if query_param(&full_path, "format").as_deref() == Some("markdown") {
                    (
                        "200 OK".to_string(),
                        "text/markdown".to_string(),
                        fumbo_core::v06::target_analysis_markdown(&analysis),
                    )
                } else {
                    json(serde_json::to_value(analysis).unwrap())
                }
            }
            Err(e) => err_json(format!("{e:#}")),
        },
        ("GET", "/api/academy") => match gaps::academy_progress(state) {
            Ok(value) => json(value),
            Err(e) => err_json(format!("{e:#}")),
        },
        ("GET", "/api/whatsnew") => json(gaps::whats_new()),
        ("POST", "/api/update/check") => {
            let repo = body_json["repo"].as_str().unwrap_or("");
            let feed = body_json["feed"].as_str().unwrap_or("");
            match gaps::update_check_feed(repo, feed).await {
                Ok(info) => json(serde_json::to_value(info).unwrap()),
                Err(e) => err_json(format!("{e:#}")),
            }
        }
        // Explicit user click only. Downloads the portable asset,
        // verifies SHA-256, then the hidden helper replaces the
        // install in place and relaunches. No installer wizard.
        ("GET", "/api/update/progress") => {
            json(serde_json::to_value(crate::updater::progress()).unwrap())
        }
        ("POST", "/api/update/install") => {
            let repo = body_json["repo"].as_str().unwrap_or("");
            let feed = body_json["feed"].as_str().unwrap_or("");
            match gaps::update_install(repo, feed, true).await {
                Ok(outcome) => json(serde_json::to_value(outcome).unwrap()),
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
                            "forward" => {
                                let edited = body_json["raw"].as_str().map(|s| s.to_string());
                                if let Some(raw) = &edited {
                                    // Never silently forward the original
                                    // when the edit does not parse.
                                    match fumbo_core::parse_raw_message(raw.as_bytes()) {
                                        Ok(parsed)
                                            if !parsed
                                                .start_line
                                                .starts_with("HTTP/") => {}
                                        _ => {
                                            return err_json(
                                                "edited request does not parse; still held, fix the request line/headers"
                                                    .to_string(),
                                            )
                                        }
                                    }
                                }
                                InterceptDecision::Forward(edited)
                            }
                            "drop" => InterceptDecision::Drop,
                            _ => return err_json("unknown intercept action".to_string()),
                        };
                        return if state.decide(id, decision) {
                            json(serde_json::json!({"ok": true, "id": id}))
                        } else {
                            err_json(format!("no held request with id {id}"))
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
            if method == "POST" && path.starts_with("/api/ws/pending/") {
                // /api/ws/pending/{id}/forward|drop, optional {"payload": "..."}
                let parts: Vec<&str> = path.split('/').collect();
                if parts.len() == 6 {
                    if let Ok(id) = parts[4].parse::<u64>() {
                        let decision = match parts[5] {
                            "forward" => InterceptDecision::Forward(
                                body_json["payload"].as_str().map(|s| s.to_string()),
                            ),
                            "drop" => InterceptDecision::Drop,
                            _ => return err_json("unknown ws action".to_string()),
                        };
                        let entry = state.ws_pending.lock().unwrap().remove(&id);
                        return match entry {
                            Some((_, tx)) => {
                                let _ = tx.send(decision);
                                json(serde_json::json!({"ok": true, "id": id}))
                            }
                            None => err_json(format!("no held ws frame with id {id}")),
                        };
                    }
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
