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

/// Repeater send. Scope-checked with default deny before any socket opens.
pub async fn send_repeater(
    state: &Arc<AppState>,
    scheme: &str,
    host: &str,
    port: u16,
    raw: &str,
    source: &str,
) -> Result<RepeaterOutcome> {
    state.scope().check_active(host)?;
    let started = Instant::now();
    let resp = client::send_raw(scheme, host, port, raw, state.insecure_upstream).await?;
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
    let originals = fumbo_core::extract_positions(raw_template)?;
    let plan = fumbo_core::plan_attack(mode, &originals, &payload_sets, 10_000)?;
    let attack_id = format!("attack-{}", fumbo_core::now_secs());
    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency.clamp(1, 100)));
    let mut handles = Vec::new();
    for values in plan {
        let permit_sem = semaphore.clone();
        let state = state.clone();
        let raw = fumbo_core::fill_positions(raw_template, &values);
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
