use crate::client;
use crate::state::AppState;
use anyhow::Result;
use fumbo_core::{IntruderMode, IntruderResult};
use serde::Serialize;
use std::sync::Arc;
use std::time::Instant;

#[derive(Serialize)]
pub struct RepeaterOutcome {
    pub history_id: i64,
    pub status: Option<u16>,
    pub response_head: String,
    pub response_body: String,
    pub duration_ms: i64,
}

/// Apply full session handling to a raw request for one tool:
/// extracted tokens, ordered session rule chains, cookie jar.
/// Used by Repeater and Intruder so every tool shares the session.
pub fn apply_session_to_raw(state: &Arc<AppState>, raw: &str, tool: &str, host: &str) -> String {
    let Ok(mut msg) = fumbo_core::parse_raw_message(raw.as_bytes()) else {
        return raw.to_string();
    };
    {
        let store = state.store.lock().unwrap();
        if let Ok(rules) = store.token_rules() {
            for rule in rules {
                if msg
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case(&rule.header_name))
                {
                    continue;
                }
                if let Ok(Some(value)) = store.token_value(&rule.name) {
                    let (name, header_value) =
                        fumbo_core::phase4::apply_token_template(&rule, &value);
                    msg.headers.push((name, header_value));
                }
            }
        }
        if !msg
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        {
            if let Ok(Some(cookie)) = store.cookie_header("http", host, "/") {
                msg.headers.push(("Cookie".into(), cookie));
            }
        }
        if let Ok(rules) = store.session_rules() {
            msg.headers = fumbo_core::v06::apply_session_rules(&msg.headers, &rules, tool);
        }
    }
    String::from_utf8_lossy(&msg.to_bytes()).into_owned()
}

/// Learn tokens/cookies from a response (extraction half of session).
pub fn learn_session_from_response(
    state: &Arc<AppState>,
    host: &str,
    resp: &fumbo_core::HttpMessage,
) {
    let store = state.store.lock().unwrap();
    let set_cookies: Vec<String> = resp
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.clone())
        .collect();
    let _ = store.store_cookies(host, &set_cookies);
    if let Ok(rules) = store.token_rules() {
        for rule in &rules {
            if let Some(value) =
                fumbo_core::phase4::extract_token(rule, &resp.head_text(), &resp.body_text())
            {
                let _ = store.token_value_set(&rule.name, &value);
            }
        }
    }
}

/// Repeater send. Scope-checked with default deny before any socket opens.
/// Session handling applies; a 401 with a configured login macro
/// triggers one auto re-login and resend.
pub async fn send_repeater(
    state: &Arc<AppState>,
    scheme: &str,
    host: &str,
    port: u16,
    raw: &str,
    source: &str,
) -> Result<RepeaterOutcome> {
    state.scope().check_active(host)?;
    let _ = crate::scanner::ensure_session(state).await;
    let raw_owned = apply_session_to_raw(state, raw, "repeater", host);
    let raw = raw_owned.as_str();
    let started = Instant::now();
    let mut resp = client::send_raw(scheme, host, port, raw, state.insecure_upstream).await?;
    learn_session_from_response(state, host, &resp);
    if resp.status() == Some(401) {
        // Auto re-login once via the macro chain, then resend.
        if crate::scanner::session_login(state).await.is_ok() {
            let raw2 = apply_session_to_raw(state, raw, "repeater", host);
            if let Ok(r2) =
                client::send_raw(scheme, host, port, &raw2, state.insecure_upstream).await
            {
                learn_session_from_response(state, host, &r2);
                resp = r2;
            }
        }
    }
    let duration_ms = started.elapsed().as_millis() as i64;
    let req = fumbo_core::parse_raw_message(raw.as_bytes())?;
    let history_id = state.store.lock().unwrap().add_history(
        source,
        scheme,
        host,
        port,
        &req,
        Some(&resp),
        duration_ms,
        "",
    )?;
    Ok(RepeaterOutcome {
        history_id,
        status: resp.status(),
        response_head: resp.head_text(),
        response_body: resp.body_text(),
        duration_ms,
    })
}

#[derive(Serialize)]
pub struct IntruderOutcome {
    pub attack_id: String,
    pub sent: usize,
    pub results: Vec<IntruderResult>,
}

/// Intruder attack. Scope-checked once up front, concurrency limited,
/// every result saved to the project with its history entry.
#[allow(clippy::too_many_arguments)]
pub async fn run_intruder(
    state: &Arc<AppState>,
    scheme: &str,
    host: &str,
    port: u16,
    raw_template: &str,
    mode: IntruderMode,
    payload_sets: Vec<Vec<String>>,
    concurrency: usize,
) -> Result<IntruderOutcome> {
    state.scope().check_active(host)?;
    let _ = crate::scanner::ensure_session(state).await;
    let originals = fumbo_core::extract_positions(raw_template)?;
    let plan = fumbo_core::plan_attack(mode, &originals, &payload_sets, 10_000)?;
    let attack_id = format!("attack-{}", fumbo_core::now_secs());
    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency.clamp(1, 100)));
    let mut handles = Vec::new();
    for values in plan {
        let permit_sem = semaphore.clone();
        let state = state.clone();
        let raw = apply_session_to_raw(
            &state,
            &fumbo_core::fill_positions(raw_template, &values),
            "intruder",
            host,
        );
        let scheme = scheme.to_string();
        let host = host.to_string();
        let attack_id = attack_id.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.unwrap();
            let started = Instant::now();
            let outcome =
                client::send_raw(&scheme, &host, port, &raw, state.insecure_upstream).await;
            let duration_ms = started.elapsed().as_millis() as i64;
            let req = fumbo_core::parse_raw_message(raw.as_bytes()).ok();
            let store = state.store.lock().unwrap();
            match (outcome, req) {
                (Ok(resp), Some(req)) => {
                    let history_id = store
                        .add_history(
                            "intruder",
                            &scheme,
                            &host,
                            port,
                            &req,
                            Some(&resp),
                            duration_ms,
                            &attack_id,
                        )
                        .unwrap_or(0);
                    let length = resp.body.len() as i64;
                    let _ = store.add_intruder_result(
                        &attack_id,
                        &values,
                        resp.status(),
                        length,
                        duration_ms,
                        history_id,
                    );
                }
                (Err(e), Some(req)) => {
                    let history_id = store
                        .add_history(
                            "intruder",
                            &scheme,
                            &host,
                            port,
                            &req,
                            None,
                            duration_ms,
                            &format!("{attack_id} error: {e}"),
                        )
                        .unwrap_or(0);
                    let _ = store.add_intruder_result(
                        &attack_id,
                        &values,
                        None,
                        0,
                        duration_ms,
                        history_id,
                    );
                }
                _ => {}
            }
        }));
    }
    let sent = handles.len();
    for h in handles {
        let _ = h.await;
    }
    let results = state.store.lock().unwrap().intruder_results(&attack_id)?;
    Ok(IntruderOutcome {
        attack_id,
        sent,
        results,
    })
}
