//! Phase 4 active checks and helpers: deserialization hints, request
//! smuggling timing probes, race condition bursts, stored XSS
//! confirmation, auth bypass hints, prototype pollution, GraphQL
//! batching/depth, HTTP parameter pollution, second-order hints, the
//! per-user authorization matrix, opt-in default credential checks and
//! reset-token predictability sampling.
//!
//! Safety rules, same as earlier phases: scope checked before any
//! socket, caller enforces a hard request budget, baseline/control/probe
//! with canary markers only, no data extraction, no credential stuffing
//! (default creds are a tiny opt-in list against one login form).

use crate::client;
use crate::oast;
use crate::scanner::{fetch, fetch_custom, ActiveOptions, FetchResult};
use crate::state::AppState;
use anyhow::{anyhow, Result};
use fumbo_core::findings::NewFinding;
use fumbo_core::web::Url;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

pub const PHASE4_CHECKS: &[&str] = &[
    "deserialization",
    "smuggling",
    "race",
    "stored-xss",
    "auth-bypass",
    "prototype-pollution",
    "graphql-batch",
    "hpp",
    "second-order",
];

pub fn is_phase4_check(name: &str) -> bool {
    PHASE4_CHECKS.contains(&name)
}

/// Worst-case requests one run of this check sends, for budget checks.
pub fn check_cost(check: &str) -> usize {
    match check {
        "race" => 16,
        "stored-xss" => 7,
        "second-order" => 7,
        "prototype-pollution" => 5,
        "auth-bypass" => 4,
        "smuggling" => 4,
        "graphql-batch" => 4,
        "deserialization" => 4,
        _ => 3,
    }
}

fn marker() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}", t % 0xffff_ffff)
}

#[allow(clippy::too_many_arguments)]
fn finding(
    check_id: &str,
    title: &str,
    severity: &str,
    confidence: &str,
    url: &Url,
    param: &str,
    evidence: String,
    cwe: &str,
    remediation: &str,
    history_id: i64,
) -> NewFinding {
    NewFinding {
        check_id: check_id.into(),
        title: title.into(),
        severity: severity.into(),
        confidence: confidence.into(),
        host: url.host.clone(),
        path: url.path.clone(),
        param: param.into(),
        evidence,
        cwe: cwe.into(),
        remediation: remediation.into(),
        history_id,
        source: "active".into(),
    }
}

async fn get(state: &Arc<AppState>, url: &Url) -> Result<FetchResult> {
    fetch(state, "GET", url, None, None, "scanner-active", 0).await
}

async fn wait_oast(state: &Arc<AppState>, token: &str) -> bool {
    for _ in 0..20 {
        if state
            .store
            .lock()
            .unwrap()
            .oast_has_interaction(token)
            .unwrap_or(false)
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

fn similar(a: &FetchResult, b: &FetchResult) -> bool {
    if a.status != b.status {
        return false;
    }
    let (la, lb) = (a.body.len() as i64, b.body.len() as i64);
    if la == 0 && lb == 0 {
        return true;
    }
    (la - lb).abs() <= (la.max(lb) / 5).max(64)
}

fn denied(result: &FetchResult) -> bool {
    matches!(result.status, Some(401 | 403))
        || result.body.to_lowercase().contains("please log in")
        || result.body.to_lowercase().contains("login required")
        || result.body.to_lowercase().contains("unauthorized")
}

/// Run one Phase 4 check. Returns (requests sent, optional finding).
pub async fn run_phase4_check(
    state: &Arc<AppState>,
    check: &str,
    url: &Url,
    param: &str,
    _original: &str,
    options: &ActiveOptions,
) -> Result<(usize, Option<NewFinding>)> {
    Box::pin(run_phase4_check_inner(
        state, check, url, param, _original, options,
    ))
    .await
}

async fn run_phase4_check_inner(
    state: &Arc<AppState>,
    check: &str,
    url: &Url,
    param: &str,
    _original: &str,
    options: &ActiveOptions,
) -> Result<(usize, Option<NewFinding>)> {
    state.scope().check_active(&url.host)?;
    let token = marker();
    match check {
        "hpp" => {
            let baseline = get(state, url).await?;
            let control_value = format!("fumboctl{token}");
            let probe_value = format!("fumboprobe{token}");
            let control = get(state, &url.with_query_param(param, &control_value)).await?;
            // Duplicate the parameter: control first, probe second.
            let mut probe_url = url.with_query_param(param, &control_value);
            let existing = probe_url.query.clone().unwrap_or_default();
            probe_url.query = Some(format!(
                "{existing}&{}={}",
                fumbo_core::percent_encode(param),
                fumbo_core::percent_encode(&probe_value)
            ));
            let probe = get(state, &probe_url).await?;
            let both = probe.body.contains(&control_value) && probe.body.contains(&probe_value);
            let second_wins = probe.body.contains(&probe_value)
                && !probe.body.contains(&control_value)
                && control.body.contains(&control_value);
            let f = if (both || second_wins) && !baseline.body.contains(&probe_value) {
                Some(finding(
                    "http-parameter-pollution",
                    "HTTP parameter pollution behaviour",
                    "low",
                    "tentative",
                    url,
                    param,
                    format!(
                        "duplicate parameter handling: {} (baseline #{}, control #{}, probe #{}). Check whether front-end and back-end disagree on which value wins.",
                        if both { "both values reflected/used" } else { "second value wins" },
                        baseline.history_id, control.history_id, probe.history_id
                    ),
                    "CWE-235",
                    "Reject duplicate parameters or define one canonical winner everywhere.",
                    probe.history_id,
                ))
            } else {
                None
            };
            Ok((3, f))
        }
        "prototype-pollution" => {
            let baseline = get(state, url).await?;
            let control_body = format!("{{\"fumboControl\":\"{token}\"}}");
            let _control = fetch(
                state,
                "POST",
                url,
                Some(&control_body),
                Some("application/json"),
                "scanner-active",
                0,
            )
            .await?;
            let after_control = get(state, url).await?;
            let canary = format!("fumboPP{token}");
            let probe_body = format!(
                "{{\"__proto__\":{{\"fumboPolluted\":\"{canary}\"}},\"constructor\":{{\"prototype\":{{\"fumboPolluted\":\"{canary}\"}}}}}}"
            );
            let probe = fetch(
                state,
                "POST",
                url,
                Some(&probe_body),
                Some("application/json"),
                "scanner-active",
                0,
            )
            .await?;
            let after_probe = get(state, url).await?;
            let polluted = (after_probe.body.contains(&canary)
                && !after_control.body.contains(&canary)
                && !baseline.body.contains(&canary))
                || (probe.body.contains(&canary) && probe.body.contains("fumboPolluted"));
            let f = if polluted {
                Some(finding(
                    "prototype-pollution",
                    "Prototype pollution (canary persisted)",
                    "high",
                    "firm",
                    url,
                    param,
                    format!(
                        "__proto__ canary {canary} appeared in a later response (baseline #{}, after-control #{}, probe #{}, after-probe #{}).",
                        baseline.history_id, after_control.history_id, probe.history_id, after_probe.history_id
                    ),
                    "CWE-1321",
                    "Reject __proto__/constructor/prototype keys in JSON merges; use null-prototype objects or Maps.",
                    after_probe.history_id,
                ))
            } else {
                None
            };
            Ok((5, f))
        }
        "graphql-batch" => {
            let single = "{\"query\":\"{ __typename }\"}".to_string();
            let baseline = fetch(
                state,
                "POST",
                url,
                Some(&single),
                Some("application/json"),
                "scanner-active",
                0,
            )
            .await?;
            let control_body = "{\"query\":\"{ fumboNoSuchField }\"}".to_string();
            let control = fetch(
                state,
                "POST",
                url,
                Some(&control_body),
                Some("application/json"),
                "scanner-active",
                0,
            )
            .await?;
            let batch = "[{\"query\":\"{ __typename }\"},{\"query\":\"{ __typename }\"},{\"query\":\"{ __typename }\"}]".to_string();
            let probe = fetch(
                state,
                "POST",
                url,
                Some(&batch),
                Some("application/json"),
                "scanner-active",
                0,
            )
            .await?;
            let mut depth_query = String::from("{ a");
            for _ in 0..12 {
                depth_query.push_str(" { a");
            }
            for _ in 0..13 {
                depth_query.push_str(" }");
            }
            let depth_body = serde_json::json!({"query": depth_query}).to_string();
            let depth = fetch(
                state,
                "POST",
                url,
                Some(&depth_body),
                Some("application/json"),
                "scanner-active",
                0,
            )
            .await?;
            let batch_accepted = probe.body.trim_start().starts_with('[')
                && probe.body.matches("__typename").count() >= 2;
            let depth_accepted = matches!(depth.status, Some(200))
                && !depth.body.to_lowercase().contains("depth")
                && !depth.body.to_lowercase().contains("complexity");
            let f = if batch_accepted || depth_accepted {
                Some(finding(
                    "graphql-batching-depth",
                    "GraphQL batching or depth limits missing",
                    "medium",
                    "firm",
                    url,
                    param,
                    format!(
                        "batch accepted: {batch_accepted}; 12-deep query not rejected: {depth_accepted} (baseline #{}, control #{}, batch #{}, depth #{}). Batching enables credential-stuffing amplification; unbounded depth enables DoS.",
                        baseline.history_id, control.history_id, probe.history_id, depth.history_id
                    ),
                    "CWE-770",
                    "Disable query batching or cap batch size; enforce depth and complexity limits.",
                    probe.history_id,
                ))
            } else {
                None
            };
            Ok((4, f))
        }
        "deserialization" => {
            let baseline = get(state, url).await?;
            let control_value = format!("fumbo-control-{token}");
            let control = fetch(
                state,
                "POST",
                url,
                Some(&format!(
                    "{}={}",
                    param,
                    fumbo_core::percent_encode(&control_value)
                )),
                Some("application/x-www-form-urlencoded"),
                "scanner-active",
                0,
            )
            .await?;
            let (oast_token, callback) = if let Some(base) = &options.oast_base {
                let t = oast::new_token(state, "deserialization")?;
                (
                    Some(t.clone()),
                    format!("{}/{t}/deser", base.trim_end_matches('/')),
                )
            } else {
                (None, String::new())
            };
            // Harmless serialized-object markers only. No gadget chains,
            // no code execution payloads: the canary is an OAST URL
            // string inside a marker-shaped value, plus error watching.
            let java_marker = format!("rO0ABXNyABFmdW1iby1jYW5hcnk{token}{callback}");
            let probe = fetch(
                state,
                "POST",
                url,
                Some(&format!(
                    "{}={}",
                    param,
                    fumbo_core::percent_encode(&java_marker)
                )),
                Some("application/x-www-form-urlencoded"),
                "scanner-active",
                0,
            )
            .await?;
            let php_marker = format!(
                "O:8:\"stdClass\":1:{{s:5:\"fumbo\";s:{}:\"{token}\";}}",
                token.len()
            );
            let probe2 = fetch(
                state,
                "POST",
                url,
                Some(&format!(
                    "{}={}",
                    param,
                    fumbo_core::percent_encode(&php_marker)
                )),
                Some("application/x-www-form-urlencoded"),
                "scanner-active",
                0,
            )
            .await?;
            let callback_hit = match &oast_token {
                Some(t) => wait_oast(state, t).await,
                None => false,
            };
            let error_hit = fumbo_core::phase4::deserialization_error(&probe.body)
                .or_else(|| fumbo_core::phase4::deserialization_error(&probe2.body));
            let control_error = fumbo_core::phase4::deserialization_error(&control.body);
            let f = if callback_hit || (error_hit.is_some() && control_error.is_none()) {
                Some(finding(
                    "deserialization-hint",
                    "Possible insecure deserialization of user input",
                    "high",
                    if callback_hit { "firm" } else { "tentative" },
                    url,
                    param,
                    format!(
                        "{} (baseline #{}, control #{}, java-marker #{}, php-marker #{}). Confirm manually with a safe gadget-free test in a lab clone.",
                        if callback_hit {
                            "OAST callback received for the serialized-marker canary".to_string()
                        } else {
                            format!("deserialization error pattern in probe only: {}", error_hit.unwrap_or_default())
                        },
                        baseline.history_id, control.history_id, probe.history_id, probe2.history_id
                    ),
                    "CWE-502",
                    "Never deserialize untrusted data; use signed JSON with a strict schema instead.",
                    probe.history_id,
                ))
            } else {
                None
            };
            Ok((4, f))
        }
        "auth-bypass" => {
            let baseline = get(state, url).await?;
            let anon = vec![("Cookie".to_string(), "fumbo-anon=1".to_string())];
            let control =
                fetch_custom(state, "GET", url, None, None, "scanner-active", 0, &anon).await?;
            let mut bypass_headers = anon.clone();
            bypass_headers.push(("X-Original-URL".into(), url.path.clone()));
            bypass_headers.push(("X-Rewrite-URL".into(), url.path.clone()));
            bypass_headers.push(("X-Forwarded-For".into(), "127.0.0.1".into()));
            bypass_headers.push(("X-Custom-IP-Authorization".into(), "127.0.0.1".into()));
            let probe = fetch_custom(
                state,
                "GET",
                url,
                None,
                None,
                "scanner-active",
                0,
                &bypass_headers,
            )
            .await?;
            // Path variant: trailing slash / semicolon tricks.
            let mut variant = url.clone();
            variant.path = format!("{}/", url.path.trim_end_matches('/'));
            let probe2 = fetch_custom(
                state,
                "GET",
                &variant,
                None,
                None,
                "scanner-active",
                0,
                &anon,
            )
            .await?;
            let control_denied = denied(&control) || !similar(&baseline, &control);
            let bypassed = control_denied
                && !denied(&probe)
                && (similar(&baseline, &probe) || similar(&baseline, &probe2));
            let f = if bypassed {
                Some(finding(
                    "auth-bypass-hint",
                    "Possible authentication bypass (forced browsing / header trust)",
                    "high",
                    "tentative",
                    url,
                    param,
                    format!(
                        "anonymous control was denied (status {:?}) but a bypass probe matched the authenticated baseline (status {:?}; baseline #{}, control #{}, header-probe #{}, path-probe #{}). Confirm manually.",
                        control.status, probe.status,
                        baseline.history_id, control.history_id, probe.history_id, probe2.history_id
                    ),
                    "CWE-862",
                    "Enforce authentication server-side on every route; never trust X-Original-URL or forwarded-IP headers from clients.",
                    probe.history_id,
                ))
            } else {
                None
            };
            Ok((4, f))
        }
        "stored-xss" => {
            let mut stripped = url.clone();
            stripped.query = None;
            let baseline = get(state, &stripped).await?;
            let control_marker = format!("fumboctl{token}");
            let _plant_control = get(state, &url.with_query_param(param, &control_marker)).await?;
            let after_control = get(state, &stripped).await?;
            let probe_marker = format!("fumboprobe{token}");
            let payload = format!("{probe_marker}\"><svg onload=alert({token})>");
            let _plant_probe = get(state, &url.with_query_param(param, &payload)).await?;
            let mut after_probe = get(state, &stripped).await?;
            let mut sent = 5;
            let mut confirmed =
                after_probe.body.contains(&payload) && !baseline.body.contains(&payload);
            if !confirmed {
                // Many stored-XSS sinks take a POST form field instead.
                let body = format!(
                    "{}={}",
                    fumbo_core::percent_encode(param),
                    fumbo_core::percent_encode(&payload)
                );
                let _ = fetch(
                    state,
                    "POST",
                    url,
                    Some(&body),
                    Some("application/x-www-form-urlencoded"),
                    "scanner-active",
                    0,
                )
                .await?;
                sent += 1;
                after_probe = get(state, &stripped).await?;
                sent += 1;
                confirmed =
                    after_probe.body.contains(&payload) && !baseline.body.contains(&payload);
            }
            let control_stored_plain = after_control.body.contains(&control_marker)
                && !after_control.body.contains("<svg onload=");
            let f = if confirmed {
                Some(finding(
                    "stored-xss",
                    "Stored cross-site scripting (confirmed on revisit)",
                    "high",
                    "certain",
                    url,
                    param,
                    format!(
                        "planted payload persisted and rendered unencoded on revisit (baseline #{}, after-control #{} control stored plain: {control_stored_plain}, after-probe #{}). Clean up the planted canary entry.",
                        baseline.history_id, after_control.history_id, after_probe.history_id
                    ),
                    "CWE-79",
                    "Contextually encode output everywhere stored data renders; validate on input; deploy a CSP.",
                    after_probe.history_id,
                ))
            } else {
                None
            };
            Ok((sent, f))
        }
        "second-order" => {
            // Other in-scope pages from history, same host, distinct paths.
            let entries = state
                .store
                .lock()
                .unwrap()
                .history(&fumbo_core::HistoryFilter {
                    host: Some(url.host.clone()),
                    limit: Some(200),
                    ..Default::default()
                })?;
            let mut others: Vec<Url> = Vec::new();
            // Prefer crawled pages: they are the app's real navigation
            // surface, where second-order rendering shows up.
            let mut entries = entries;
            entries.sort_by_key(|e| {
                if e.source == "crawler" || e.source == "browser-crawl" {
                    0
                } else {
                    1
                }
            });
            for entry in entries {
                if entry.path.split('?').next() == Some(url.path.as_str()) {
                    continue;
                }
                let authority = if (entry.scheme == "https" && entry.port == 443)
                    || (entry.scheme == "http" && entry.port == 80)
                {
                    entry.host.clone()
                } else {
                    format!("{}:{}", entry.host, entry.port)
                };
                if let Ok(other) =
                    Url::parse(&format!("{}://{}{}", entry.scheme, authority, entry.path))
                {
                    if !others.iter().any(|o: &Url| o.path == other.path) {
                        others.push(other);
                    }
                }
                if others.len() >= 3 {
                    break;
                }
            }
            if others.is_empty() {
                return Ok((0, None));
            }
            let mut sent = 0;
            let mut baseline_ids = Vec::new();
            for other in &others {
                let result = get(state, other).await?;
                sent += 1;
                baseline_ids.push(result.history_id);
                if result.body.contains(&token) {
                    return Ok((sent, None));
                }
            }
            let plant_marker = format!("fumbo2nd{token}");
            let plant = get(state, &url.with_query_param(param, &plant_marker)).await?;
            sent += 1;
            let mut hit: Option<FetchResult> = None;
            let mut hit_url: Option<Url> = None;
            for other in &others {
                let result = get(state, other).await?;
                sent += 1;
                if result.body.contains(&plant_marker) {
                    hit = Some(result);
                    hit_url = Some(other.clone());
                    break;
                }
            }
            let f = hit.map(|result| {
                finding(
                    "second-order-hint",
                    "Second-order data flow (planted value renders elsewhere)",
                    "medium",
                    "tentative",
                    url,
                    param,
                    format!(
                        "canary {plant_marker} planted via {} appeared on {} (plant #{}, revisit #{}). Test that sink for stored XSS/SQLi with the same canary method.",
                        url.path,
                        hit_url.map(|u| u.path).unwrap_or_default(),
                        plant.history_id,
                        result.history_id
                    ),
                    "CWE-79",
                    "Treat stored data as untrusted at every sink, not only at input.",
                    result.history_id,
                )
            });
            Ok((sent, f))
        }
        "race" => {
            let baseline = get(state, url).await?;
            let success = |r: &FetchResult| {
                matches!(r.status, Some(200..=299)) && {
                    let lower = r.body.to_lowercase();
                    [
                        "success",
                        "redeemed",
                        "applied",
                        "accepted",
                        "claimed",
                        "\"ok\":true",
                        "ok:true",
                    ]
                    .iter()
                    .any(|w| lower.contains(w))
                        && !lower.contains("fail")
                        && !lower.contains("already")
                }
            };
            // Control: sequential repeats of one code. A correct app
            // lets exactly one succeed.
            let control_code = format!("fumboctl{token}");
            let control_url = url.with_query_param(param, &control_code);
            let mut control_successes = 0;
            let mut control_ids = Vec::new();
            for _ in 0..5 {
                let result = get(state, &control_url).await?;
                control_ids.push(result.history_id);
                if success(&result) {
                    control_successes += 1;
                }
            }
            // Probe: parallel burst of one fresh code, released together.
            let probe_code = format!("fumboprobe{token}");
            let probe_url = url.with_query_param(param, &probe_code);
            let barrier = Arc::new(tokio::sync::Barrier::new(10));
            let mut handles = Vec::new();
            for _ in 0..10 {
                let state = state.clone();
                let probe_url = probe_url.clone();
                let barrier = barrier.clone();
                handles.push(tokio::spawn(async move {
                    barrier.wait().await;
                    fetch(&state, "GET", &probe_url, None, None, "scanner-active", 0).await
                }));
            }
            let mut probe_successes = 0;
            let mut probe_ids = Vec::new();
            for handle in handles {
                if let Ok(Ok(result)) = handle.await {
                    probe_ids.push(result.history_id);
                    if success(&result) {
                        probe_successes += 1;
                    }
                }
            }
            let f = if probe_successes > 1 && control_successes <= 1 {
                Some(finding(
                    "race-condition",
                    "Race condition (parallel burst beat the one-time check)",
                    "high",
                    "firm",
                    url,
                    param,
                    format!(
                        "sequential control successes {control_successes}/5, parallel probe successes {probe_successes}/10 for a single code (baseline #{}, control ids {:?}, probe ids {:?}).",
                        baseline.history_id, control_ids, probe_ids
                    ),
                    "CWE-362",
                    "Make the check-and-use atomic: unique constraints, transactions with row locks, or idempotency keys.",
                    *probe_ids.first().unwrap_or(&baseline.history_id),
                ))
            } else {
                None
            };
            Ok((16, f))
        }
        "smuggling" => {
            let baseline = fetch(
                state,
                "POST",
                url,
                Some("fumbo=1"),
                Some("application/x-www-form-urlencoded"),
                "scanner-active",
                0,
            )
            .await?;
            let control = raw_probe(state, url, "control", &token).await?;
            let cl_te = raw_probe(state, url, "cl-te", &token).await?;
            let te_cl = raw_probe(state, url, "te-cl", &token).await?;
            let mut hints = Vec::new();
            if cl_te.timed_out && !control.timed_out {
                hints.push("CL.TE: server waited for the final chunk while Content-Length said the body was complete");
            }
            if te_cl.timed_out && !control.timed_out {
                hints.push("TE.CL: server waited for more body while chunked encoding said it was complete");
            }
            let f = if hints.is_empty() {
                None
            } else {
                Some(finding(
                    "request-smuggling-hint",
                    "Possible HTTP request smuggling (CL/TE disagreement)",
                    "high",
                    "tentative",
                    url,
                    param,
                    format!(
                        "{} (baseline #{}, control #{} {}ms, cl-te #{} {}ms timeout={}, te-cl #{} {}ms timeout={}). Timing hints only: confirm in a lab with a front/back pair before reporting.",
                        hints.join("; "),
                        baseline.history_id,
                        control.history_id, control.duration_ms,
                        cl_te.history_id, cl_te.duration_ms, cl_te.timed_out,
                        te_cl.history_id, te_cl.duration_ms, te_cl.timed_out
                    ),
                    "CWE-444",
                    "Normalize requests at the front end: reject requests with both Content-Length and Transfer-Encoding, use HTTP/2 end to end where possible.",
                    cl_te.history_id,
                ))
            };
            Ok((4, f))
        }
        other => Err(anyhow!("unknown phase 4 check {other}")),
    }
}

struct RawProbe {
    history_id: i64,
    duration_ms: i64,
    timed_out: bool,
}

/// One raw smuggling probe over a fresh connection. The request is
/// crafted so a server honouring the wrong length header waits for
/// bytes that never come; a 1.8s read timeout is the signal. Nothing
/// is left queued for other users: the connection is closed after.
async fn raw_probe(state: &Arc<AppState>, url: &Url, kind: &str, token: &str) -> Result<RawProbe> {
    state.scope().check_active(&url.host)?;
    let path = url.path_and_query();
    let host = url.authority();
    let raw = match kind {
        "control" => format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfumbo=1"
        ),
        // CL says 13 bytes total; TE body has no terminating zero chunk.
        "cl-te" => format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n"
        ),
        // TE body is complete; CL says 30 bytes, so a CL-honouring
        // server waits for 25 more bytes.
        _ => format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 30\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
        ),
    };
    let started = Instant::now();
    let mut conn =
        client::connect(&url.scheme, &url.host, url.port, state.insecure_upstream).await?;
    conn.write_all(raw.as_bytes()).await?;
    let mut buf = vec![0u8; 4096];
    let read = tokio::time::timeout(Duration::from_millis(1800), conn.stream.read(&mut buf)).await;
    let duration_ms = started.elapsed().as_millis() as i64;
    let (timed_out, resp_text) = match read {
        Err(_) => (true, String::new()),
        Ok(Ok(n)) => (false, String::from_utf8_lossy(&buf[..n]).into_owned()),
        Ok(Err(_)) => (false, String::new()),
    };
    let req = fumbo_core::parse_raw_message(raw.as_bytes())?;
    let resp = if resp_text.is_empty() {
        None
    } else {
        fumbo_core::parse_raw_message(resp_text.as_bytes()).ok()
    };
    let history_id = state.store.lock().unwrap().add_history(
        "scanner-active",
        &url.scheme,
        &url.host,
        url.port,
        &req,
        resp.as_ref(),
        duration_ms,
        &format!("smuggling {kind} probe {token} timeout={timed_out}"),
    )?;
    Ok(RawProbe {
        history_id,
        duration_ms,
        timed_out,
    })
}

// ------------------------------------------------------------ authz matrix

#[derive(Clone, Debug, Serialize)]
pub struct MatrixRow {
    pub user: String,
    pub status: Option<u16>,
    pub length: usize,
    pub history_id: i64,
    pub similar_to_first: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct MatrixOutcome {
    pub requests_sent: usize,
    pub rows: Vec<MatrixRow>,
    pub finding: Option<NewFinding>,
}

/// Per-user session matrix: fetch one URL as each stored session user
/// plus anonymous, and flag when a lower-privilege or anonymous session
/// receives the first user's content. Budget-capped, scope-gated.
pub async fn authz_matrix(
    state: &Arc<AppState>,
    url_text: &str,
    budget: usize,
) -> Result<MatrixOutcome> {
    let url = Url::parse(url_text)?;
    state.scope().check_active(&url.host)?;
    let users = state.store.lock().unwrap().session_users()?;
    if users.is_empty() {
        return Err(anyhow!(
            "no session users stored. Add some with: fumbo session user-add <name> --cookie \"session=...\""
        ));
    }
    if budget < users.len() + 1 {
        return Err(anyhow!(
            "budget {budget} too small for {} users plus anonymous",
            users.len()
        ));
    }
    let mut rows = Vec::new();
    let mut first: Option<FetchResult> = None;
    let mut sent = 0;
    for user in &users {
        let headers = vec![("Cookie".to_string(), user.cookie.clone())];
        let result =
            fetch_custom(state, "GET", &url, None, None, "authz-matrix", 0, &headers).await?;
        sent += 1;
        let similar_to_first = match &first {
            None => true,
            Some(f) => similar(f, &result) && !denied(&result),
        };
        if first.is_none() {
            first = Some(result.clone());
        }
        rows.push(MatrixRow {
            user: user.name.clone(),
            status: result.status,
            length: result.body.len(),
            history_id: result.history_id,
            similar_to_first,
        });
    }
    let anon_headers = vec![("Cookie".to_string(), "fumbo-anon=1".to_string())];
    let anon = fetch_custom(
        state,
        "GET",
        &url,
        None,
        None,
        "authz-matrix",
        0,
        &anon_headers,
    )
    .await?;
    sent += 1;
    let anon_similar = first
        .as_ref()
        .map(|f| similar(f, &anon) && !denied(&anon))
        .unwrap_or(false);
    rows.push(MatrixRow {
        user: "anonymous".into(),
        status: anon.status,
        length: anon.body.len(),
        history_id: anon.history_id,
        similar_to_first: anon_similar,
    });
    let first_name = users[0].name.clone();
    let others_similar: Vec<String> = rows
        .iter()
        .skip(1)
        .filter(|r| r.similar_to_first)
        .map(|r| r.user.clone())
        .collect();
    let finding = if !others_similar.is_empty()
        && first.as_ref().map(|f| !denied(f)).unwrap_or(false)
    {
        Some(finding(
            "authz-matrix",
            "Authorization matrix: other sessions receive the same content",
            "high",
            "firm",
            &url,
            "",
            format!(
                "sessions {} received content similar to {} for {} (rows: {}). Verify each session should really see this resource.",
                others_similar.join(", "),
                first_name,
                url.path,
                rows.iter()
                    .map(|r| format!("{} status {:?} {} bytes #{}", r.user, r.status, r.length, r.history_id))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            "CWE-862",
            "Enforce per-object authorization on the server for every session, including anonymous.",
            rows[1].history_id,
        ))
    } else {
        None
    };
    if let Some(f) = &finding {
        state.store.lock().unwrap().upsert_finding(f)?;
    }
    Ok(MatrixOutcome {
        requests_sent: sent,
        rows,
        finding,
    })
}

// ------------------------------------------------------------ default creds

/// Tiny well-known default credential list. Opt-in only, one login
/// form, hard budget. This is not credential stuffing: no user lists,
/// no password lists, no rotation.
pub const DEFAULT_CREDS: &[(&str, &str)] = &[
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "admin123"),
    ("administrator", "administrator"),
    ("root", "root"),
    ("test", "test"),
    ("demo", "demo"),
    ("user", "user"),
];

#[derive(Clone, Debug, Serialize)]
pub struct DefaultCredsOutcome {
    pub requests_sent: usize,
    pub tried: Vec<String>,
    pub finding: Option<NewFinding>,
}

pub async fn default_creds_check(
    state: &Arc<AppState>,
    url_text: &str,
    user_field: &str,
    pass_field: &str,
    budget: usize,
    confirmed_opt_in: bool,
) -> Result<DefaultCredsOutcome> {
    if !confirmed_opt_in {
        return Err(anyhow!(
            "default credential checks are opt-in only: pass --i-have-permission to confirm you may test this login"
        ));
    }
    let url = Url::parse(url_text)?;
    state.scope().check_active(&url.host)?;
    if budget < 2 {
        return Err(anyhow!(
            "budget must cover at least control plus one attempt"
        ));
    }
    let post_login = |user: &str, pass: &str| {
        let state = state.clone();
        let url = url.clone();
        let body = format!(
            "{}={}&{}={}",
            fumbo_core::percent_encode(user_field),
            fumbo_core::percent_encode(user),
            fumbo_core::percent_encode(pass_field),
            fumbo_core::percent_encode(pass)
        );
        async move {
            fetch(
                &state,
                "POST",
                &url,
                Some(&body),
                Some("application/x-www-form-urlencoded"),
                "scanner-active",
                0,
            )
            .await
        }
    };
    // Control: a password that must fail.
    let control = post_login("admin", &format!("fumbo-wrong-{}", marker())).await?;
    let mut sent = 1;
    let mut tried = Vec::new();
    let mut found: Option<(String, FetchResult)> = None;
    for (user, pass) in DEFAULT_CREDS {
        if sent >= budget {
            break;
        }
        let result = post_login(user, pass).await?;
        sent += 1;
        tried.push(format!("{user}/***"));
        let lower = result.body.to_lowercase();
        let success_hint = matches!(result.status, Some(301..=303))
            || lower.contains("logout")
            || lower.contains("dashboard")
            || lower.contains("welcome");
        let control_hint = {
            let lower = control.body.to_lowercase();
            matches!(control.status, Some(301..=303))
                || lower.contains("logout")
                || lower.contains("dashboard")
        };
        if success_hint && !control_hint {
            found = Some((format!("{user}/{pass}"), result));
            break;
        }
    }
    let finding = found.map(|(cred, result)| {
        finding(
            "default-credentials",
            "Default credentials accepted",
            "critical",
            "firm",
            &url,
            user_field,
            format!(
                "login succeeded with well-known default credentials {cred} (control history #{}, success history #{}). Change it now and audit access logs.",
                control.history_id, result.history_id
            ),
            "CWE-1392",
            "Force a password change on first login; disable default accounts.",
            result.history_id,
        )
    });
    if let Some(f) = &finding {
        state.store.lock().unwrap().upsert_finding(f)?;
    }
    Ok(DefaultCredsOutcome {
        requests_sent: sent,
        tried,
        finding,
    })
}

// ------------------------------------------------------------ reset tokens

/// Sample password-reset style tokens from a URL and judge
/// predictability with the sequencer FIPS tests. The URL should return
/// a fresh token per request in the lab; in production only sample
/// tokens issued to your own test account.
pub async fn reset_token_sample(
    state: &Arc<AppState>,
    url_text: &str,
    samples: usize,
    budget: usize,
    token_regex: &str,
) -> Result<serde_json::Value> {
    let url = Url::parse(url_text)?;
    state.scope().check_active(&url.host)?;
    if samples == 0 || samples > budget {
        return Err(anyhow!(
            "samples must be between 1 and the budget ({budget})"
        ));
    }
    let re = regex::Regex::new(token_regex).map_err(|e| anyhow!("invalid token regex: {e}"))?;
    let mut tokens = Vec::new();
    for _ in 0..samples {
        let result = get(state, &url).await?;
        if let Some(caps) = re.captures(&result.body) {
            if let Some(m) = caps.get(1).or_else(|| caps.get(0)) {
                tokens.push(m.as_str().to_string());
            }
        }
    }
    if tokens.is_empty() {
        return Err(anyhow!(
            "no tokens matched regex {token_regex} in {samples} responses"
        ));
    }
    let mut verdict = fumbo_core::phase4::token_predictability(&tokens);
    verdict["samples_collected"] = serde_json::json!(tokens.len());
    verdict["token_preview"] = serde_json::json!(tokens
        .iter()
        .take(3)
        .map(|t| format!("{}...", t.chars().take(8).collect::<String>()))
        .collect::<Vec<_>>());
    Ok(verdict)
}
