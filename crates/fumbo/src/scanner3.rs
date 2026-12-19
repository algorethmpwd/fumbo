//! Phase 3 active checks and helpers. Every check sends baseline,
//! control and probe, scope-gated before any socket, budget counted by
//! the caller, canary markers only, no data extraction.

use crate::oast;
use crate::scanner::{fetch, fetch_custom, ActiveOptions, FetchResult};
use crate::state::AppState;
use anyhow::{anyhow, Result};
use fumbo_core::findings::NewFinding;
use fumbo_core::web::Url;
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;

pub const PHASE3_CHECKS: &[&str] = &[
    "sqli-bool",
    "sqli-time",
    "ssti",
    "cmdi",
    "cmdi-time",
    "ssrf",
    "xxe",
    "ldap",
    "xpath",
    "crlf",
    "cors",
    "host-header",
    "cache",
    "upload",
];

pub fn is_phase3_check(name: &str) -> bool {
    PHASE3_CHECKS.contains(&name)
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

fn evidence_ids(b: &FetchResult, c: &FetchResult, p: &FetchResult) -> String {
    format!(
        "baseline history #{}, control #{}, probe #{}",
        b.history_id, c.history_id, p.history_id
    )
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

/// Run one Phase 3 check. Returns (requests sent, optional finding).
pub async fn run_phase3_check(
    state: &Arc<AppState>,
    check: &str,
    url: &Url,
    param: &str,
    original: &str,
    options: &ActiveOptions,
) -> Result<(usize, Option<NewFinding>)> {
    Box::pin(run_phase3_check_inner(
        state, check, url, param, original, options,
    ))
    .await
}

async fn run_phase3_check_inner(
    state: &Arc<AppState>,
    check: &str,
    url: &Url,
    param: &str,
    original: &str,
    options: &ActiveOptions,
) -> Result<(usize, Option<NewFinding>)> {
    state.scope().check_active(&url.host)?;
    let token = marker();
    let delay = || async {
        if options.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(options.delay_ms)).await;
        }
    };

    // Header-based checks share the target URL, varying headers only.
    match check {
        "cors" | "host-header" | "cache" => {
            let baseline = get(state, url).await?;
            delay().await;
            type Headers = Vec<(String, String)>;
            let (control_headers, probe_headers): (Headers, Headers) = match check {
                "cors" => (
                    vec![("Origin".into(), "https://fumbo-control.invalid".into())],
                    vec![("Origin".into(), format!("https://fumbo-{token}.invalid"))],
                ),
                "host-header" => (
                    vec![],
                    vec![("Host".into(), format!("fumbo-{token}.invalid"))],
                ),
                _ => (
                    vec![(
                        "X-Forwarded-Host".into(),
                        format!("fumbo-control-{token}.invalid"),
                    )],
                    vec![("X-Forwarded-Host".into(), format!("fumbo-{token}.invalid"))],
                ),
            };
            let control = fetch_custom(
                state,
                "GET",
                url,
                None,
                None,
                "scanner-active",
                0,
                &control_headers,
            )
            .await?;
            delay().await;
            let probe = fetch_custom(
                state,
                "GET",
                url,
                None,
                None,
                "scanner-active",
                0,
                &probe_headers,
            )
            .await?;
            let probe_marker = format!("fumbo-{token}.invalid");
            let f = match check {
                "cors" => {
                    let acao = probe
                        .header("access-control-allow-origin")
                        .unwrap_or("")
                        .to_string();
                    let acac = probe
                        .header("access-control-allow-credentials")
                        .unwrap_or("")
                        .to_string();
                    let control_acao = control
                        .header("access-control-allow-origin")
                        .unwrap_or("")
                        .to_string();
                    if acao.contains(&probe_marker) && !control_acao.contains(&probe_marker) {
                        Some(finding(
                            "cors-reflected-origin", "CORS reflects arbitrary Origin", 
                            if acac.eq_ignore_ascii_case("true") { "high" } else { "medium" },
                            "firm", url, param,
                            format!("probe Origin reflected in Access-Control-Allow-Origin: {acao}; credentials: {acac}. {}", evidence_ids(&baseline, &control, &probe)),
                            "CWE-942", "Allowlist trusted origins; never reflect Origin with credentials.", probe.history_id,
                        ))
                    } else {
                        None
                    }
                }
                "host-header" => {
                    let reflected = probe.body.contains(&probe_marker)
                        || probe
                            .header("location")
                            .map(|l| l.contains(&probe_marker))
                            .unwrap_or(false);
                    if reflected && !baseline.body.contains(&probe_marker) {
                        Some(finding(
                            "host-header-injection",
                            "Host header injection",
                            "medium",
                            "firm",
                            url,
                            param,
                            format!(
                                "injected Host {probe_marker} reflected in response. {}",
                                evidence_ids(&baseline, &control, &probe)
                            ),
                            "CWE-644",
                            "Validate Host against an allowlist; build absolute URLs from config.",
                            probe.history_id,
                        ))
                    } else {
                        None
                    }
                }
                _ => {
                    let reflected = probe.body.contains(&probe_marker);
                    let cacheable = probe
                        .header("cache-control")
                        .map(|v| {
                            let v = v.to_lowercase();
                            v.contains("public") || v.contains("max-age")
                        })
                        .unwrap_or(false)
                        || probe.header("x-cache").is_some()
                        || probe.header("age").is_some();
                    if reflected && cacheable && !control.body.contains(&probe_marker) {
                        Some(finding(
                            "cache-poisoning-hint", "Possible web cache poisoning (unkeyed header reflected, cacheable response)",
                            "medium", "tentative", url, param,
                            format!("X-Forwarded-Host {probe_marker} reflected and response looks cacheable. Confirm a second clean request serves the poisoned copy. {}", evidence_ids(&baseline, &control, &probe)),
                            "CWE-444", "Include reflected headers in the cache key or stop reflecting them.", probe.history_id,
                        ))
                    } else {
                        None
                    }
                }
            };
            return Ok((3, f));
        }
        "xxe" => {
            // POST XML to the target path; parameter value is not used.
            let benign =
                "<?xml version=\"1.0\"?><root><name>fumbo-control</name></root>".to_string();
            let (probe_body, oast_token) = if let Some(base) = &options.oast_base {
                let t = oast::new_token(state, "xxe")?;
                let callback = format!("{}/{t}/xxe", base.trim_end_matches('/'));
                (format!(
                    "<?xml version=\"1.0\"?><!DOCTYPE root [<!ENTITY xxe SYSTEM \"{callback}\">]><root><name>&xxe;</name></root>"
                ), Some(t))
            } else {
                ("<?xml version=\"1.0\"?><!DOCTYPE root [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><root><name>&xxe;</name></root>".to_string(), None)
            };
            let baseline = get(state, url).await?;
            delay().await;
            let control = fetch(
                state,
                "POST",
                url,
                Some(&benign),
                Some("application/xml"),
                "scanner-active",
                0,
            )
            .await?;
            delay().await;
            let probe = fetch(
                state,
                "POST",
                url,
                Some(&probe_body),
                Some("application/xml"),
                "scanner-active",
                0,
            )
            .await?;
            let callback = match &oast_token {
                Some(t) => wait_oast(state, t).await,
                None => false,
            };
            let file_hit =
                probe.body.contains("root:x:0:0:") && !control.body.contains("root:x:0:0:");
            let f = if callback || file_hit {
                Some(finding(
                    "xxe",
                    "XML external entity (XXE)",
                    "high",
                    "certain",
                    url,
                    param,
                    format!(
                        "{}; {}",
                        if callback {
                            "OAST callback received for the external entity"
                        } else {
                            "file:///etc/passwd content returned"
                        },
                        evidence_ids(&baseline, &control, &probe)
                    ),
                    "CWE-611",
                    "Disable DTDs/external entities in the XML parser.",
                    probe.history_id,
                ))
            } else {
                None
            };
            return Ok((3, f));
        }
        "upload" => {
            let boundary = format!("----fumbo{token}");
            let make_body = |filename: &str, content: &str| {
                format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{param}\"; filename=\"{filename}\"\r\nContent-Type: text/plain\r\n\r\n{content}\r\n--{boundary}--\r\n"
            )
            };
            let ct = format!("multipart/form-data; boundary={boundary}");
            let baseline = get(state, url).await?;
            delay().await;
            let control = fetch(
                state,
                "POST",
                url,
                Some(&make_body("fumbo-control.txt", "fumbo control")),
                Some(&ct),
                "scanner-active",
                0,
            )
            .await?;
            delay().await;
            let probe_name = format!("fumbo-{token}.txt");
            let probe = fetch(
                state,
                "POST",
                url,
                Some(&make_body(&probe_name, &format!("fumbo canary {token}"))),
                Some(&ct),
                "scanner-active",
                0,
            )
            .await?;
            let accepted = matches!(probe.status, Some(200..=299))
                && (probe.body.contains(&probe_name)
                    || probe.body.to_lowercase().contains("upload"));
            let f = if accepted {
                Some(finding(
                    "file-upload-hint", "File upload accepted (verify type checks and storage)", "medium", "tentative",
                    url, param,
                    format!("harmless text canary {probe_name} accepted with status {:?}. Manually verify extension/content checks and whether the file is web-accessible. {}", probe.status, evidence_ids(&baseline, &control, &probe)),
                    "CWE-434", "Allowlist extensions and content types; store uploads outside the web root; randomize names.", probe.history_id,
                ))
            } else {
                None
            };
            return Ok((3, f));
        }
        _ => {}
    }

    // Parameter-value checks.
    let numeric = original.chars().all(|c| c.is_ascii_digit()) && !original.is_empty();
    let (control_value, probe_value): (String, String) = match check {
        "sqli-bool" => {
            if numeric {
                (format!("{original} AND 1=2"), format!("{original} AND 1=1"))
            } else {
                (
                    format!("{original}' AND '1'='2"),
                    format!("{original}' AND '1'='1"),
                )
            }
        }
        "sqli-time" => {
            if numeric {
                (
                    format!("{original} AND SLEEP(0)"),
                    format!("{original} AND SLEEP(2)"),
                )
            } else {
                (
                    format!("{original}' AND SLEEP(0)-- "),
                    format!("{original}' AND SLEEP(2)-- "),
                )
            }
        }
        "ssti" => ("{731*719}".to_string(), "{{731*719}}".to_string()),
        "cmdi" => (
            format!("{original}; echo fumbo-control-{token}"),
            // Arithmetic canary: the expected output never appears in
            // the request, so plain reflection cannot false-positive.
            format!("{original}; echo FUMBO$((731*719))"),
        ),
        "cmdi-time" => (
            format!("{original}; sleep 0"),
            format!("{original}; sleep 2"),
        ),
        "ldap" => (original.to_string(), "*)(uid=*))(|(uid=*".to_string()),
        "xpath" => (original.to_string(), "' or '1'='1".to_string()),
        "crlf" => (
            format!("fumbo-control-{token}"),
            format!("fumbo{token}\r\nSet-Cookie: fumbo{token}=1"),
        ),
        "ssrf" => {
            let Some(base) = &options.oast_base else {
                return Err(anyhow!(
                    "ssrf check needs --oast-base (run fumbo oast serve first)"
                ));
            };
            let t = oast::new_token(state, "ssrf")?;
            // Stash token in the probe URL; recovered below via store note lookup by value.
            (
                "https://fumbo.invalid/control".to_string(),
                format!("{}/{t}/ssrf", base.trim_end_matches('/')),
            )
        }
        other => return Err(anyhow!("unknown phase 3 check {other}")),
    };

    let baseline = get(state, url).await?;
    delay().await;
    let control = get(state, &url.with_query_param(param, &control_value)).await?;
    delay().await;
    let probe = get(state, &url.with_query_param(param, &probe_value)).await?;
    let ids = evidence_ids(&baseline, &control, &probe);

    let f = match check {
        "sqli-bool" => {
            // True condition behaves like baseline, false differs.
            let probe_like_baseline = probe.status == baseline.status
                && (probe.body.len() as i64 - baseline.body.len() as i64).abs() <= 64;
            let control_differs = control.status != baseline.status
                || (control.body.len() as i64 - baseline.body.len() as i64).abs() > 64;
            if probe_like_baseline && control_differs {
                Some(finding(
                    "sqli-boolean", "SQL injection (boolean-based blind)", "high", "firm", url, param,
                    format!("true condition matched baseline ({} bytes), false condition differed ({} bytes vs {}). {ids}",
                        probe.body.len(), control.body.len(), baseline.body.len()),
                    "CWE-89", "Use parameterized queries everywhere.", probe.history_id,
                ))
            } else {
                None
            }
        }
        "sqli-time" | "cmdi-time" => {
            let slow = probe.duration_ms >= 1800
                && probe.duration_ms > control.duration_ms + 1200
                && probe.duration_ms > baseline.duration_ms + 1200;
            if slow {
                let (id, title, cwe, fix) = if check == "sqli-time" {
                    (
                        "sqli-time",
                        "SQL injection (time-based blind)",
                        "CWE-89",
                        "Use parameterized queries everywhere.",
                    )
                } else {
                    (
                        "cmdi-time",
                        "OS command injection (time-based)",
                        "CWE-78",
                        "Avoid shell calls; use argument arrays and allowlists.",
                    )
                };
                Some(finding(
                    id,
                    title,
                    "high",
                    "firm",
                    url,
                    param,
                    format!(
                        "probe took {}ms, control {}ms, baseline {}ms. {ids}",
                        probe.duration_ms, control.duration_ms, baseline.duration_ms
                    ),
                    cwe,
                    fix,
                    probe.history_id,
                ))
            } else {
                None
            }
        }
        "ssti" => {
            let product = (731 * 719).to_string();
            if probe.body.contains(&product)
                && !control.body.contains(&product)
                && !baseline.body.contains(&product)
            {
                Some(finding(
                    "ssti",
                    "Server-side template injection",
                    "high",
                    "firm",
                    url,
                    param,
                    format!("{{{{731*719}}}} evaluated to {product} in probe response only. {ids}"),
                    "CWE-1336",
                    "Never render user input as a template; use sandboxed templates.",
                    probe.history_id,
                ))
            } else {
                None
            }
        }
        "cmdi" => {
            let canary = format!("FUMBO{}", 731 * 719);
            if probe.body.contains(&canary)
                && !control.body.contains(&canary)
                && !baseline.body.contains(&canary)
            {
                Some(finding(
                    "cmdi",
                    "OS command injection",
                    "critical",
                    "certain",
                    url,
                    param,
                    format!("echo canary {canary} returned by probe only. {ids}"),
                    "CWE-78",
                    "Avoid shell calls; use argument arrays and allowlists.",
                    probe.history_id,
                ))
            } else {
                None
            }
        }
        "ldap" | "xpath" => {
            let patterns: &[&str] = if check == "ldap" {
                &[
                    "ldap",
                    "invalid dn",
                    "bad search filter",
                    "operations error",
                ]
            } else {
                &["xpath", "invalid expression", "xmlxpath", "unterminated"]
            };
            let hit = |body: &str| {
                let lower = body.to_lowercase();
                patterns.iter().any(|p| lower.contains(p))
            };
            if hit(&probe.body) && !hit(&control.body) && !hit(&baseline.body) {
                let (id, title, cwe) = if check == "ldap" {
                    (
                        "ldap-injection-hint",
                        "Possible LDAP injection (error-based hint)",
                        "CWE-90",
                    )
                } else {
                    (
                        "xpath-injection-hint",
                        "Possible XPath injection (error-based hint)",
                        "CWE-643",
                    )
                };
                Some(finding(
                    id, title, "medium", "tentative", url, param,
                    format!("probe produced an injection-style error, control and baseline did not. {ids}"),
                    cwe, "Escape/parameterize directory and XPath queries.", probe.history_id,
                ))
            } else {
                None
            }
        }
        "crlf" => {
            let injected = probe.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("set-cookie") && v.contains(&format!("fumbo{token}=1"))
            });
            let control_injected = control.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("set-cookie") && v.contains(&format!("fumbo{token}"))
            });
            if injected && !control_injected {
                Some(finding(
                    "crlf-header-injection",
                    "CRLF / response header injection",
                    "medium",
                    "certain",
                    url,
                    param,
                    format!(
                        "probe injected Set-Cookie fumbo{token}=1 into response headers. {ids}"
                    ),
                    "CWE-113",
                    "Strip CR/LF from values placed in headers; use framework header APIs.",
                    probe.history_id,
                ))
            } else {
                None
            }
        }
        "ssrf" => {
            // Token is the path segment before /ssrf in the probe value.
            let oast_token = probe_value.rsplit('/').nth(1).unwrap_or("").to_string();
            if wait_oast(state, &oast_token).await {
                Some(finding(
                    "ssrf-oast", "Server-side request forgery (OAST callback)", "high", "certain",
                    url, param,
                    format!("target fetched the OAST URL; interaction recorded for token {oast_token}. {ids}"),
                    "CWE-918", "Allowlist outbound hosts; block private ranges; disable redirects to internal hosts.", probe.history_id,
                ))
            } else {
                None
            }
        }
        _ => None,
    };
    // Payload variants for template/command contexts the first payload
    // misses (other template syntaxes, shell separators, WAF encodings).
    // options.budget here is the remaining budget from the caller.
    let mut sent = 3usize;
    let mut f = f;
    if f.is_none() && (check == "ssti" || check == "cmdi") {
        for variant in fumbo_core::v06::payload_variants(check).into_iter().skip(1) {
            if sent + 2 > options.budget {
                break;
            }
            let vcontrol = fumbo_core::v06::fill_variant(&variant.control, &token, original);
            let vprobe = fumbo_core::v06::fill_variant(&variant.probe, &token, original);
            let control = get(state, &url.with_query_param(param, &vcontrol)).await?;
            delay().await;
            let probe = get(state, &url.with_query_param(param, &vprobe)).await?;
            sent += 2;
            let marker = &variant.marker;
            if !marker.is_empty()
                && probe.body.contains(marker)
                && !control.body.contains(marker)
                && !baseline.body.contains(marker)
            {
                let (id, title, cwe, fix) = if check == "ssti" {
                    ("ssti", "Server-side template injection", "CWE-1336", "Never render user input as a template; use sandboxed logic-less templates.")
                } else {
                    (
                        "cmdi",
                        "OS command injection",
                        "CWE-78",
                        "Avoid shell calls; use argument arrays and allowlists.",
                    )
                };
                f = Some(finding(
                    id,
                    title,
                    "high",
                    "firm",
                    url,
                    param,
                    format!(
                        "variant {} ({}) arithmetic canary {} appeared; baseline/control did not. {}",
                        variant.name,
                        variant.context,
                        marker,
                        evidence_ids(&baseline, &control, &probe)
                    ),
                    cwe,
                    fix,
                    probe.history_id,
                ));
                break;
            }
        }
    }
    Ok((sent, f))
}

// ------------------------------------------------------------ param miner

pub const PARAM_WORDLIST: &[&str] = &[
    "debug",
    "admin",
    "test",
    "dev",
    "preview",
    "internal",
    "private",
    "hidden",
    "beta",
    "feature",
    "flag",
    "mode",
    "view",
    "format",
    "output",
    "callback",
    "redirect",
    "next",
    "return",
    "url",
    "file",
    "path",
    "template",
    "lang",
    "locale",
    "theme",
    "user",
    "uid",
    "id",
    "account",
    "role",
    "is_admin",
    "isAdmin",
    "auth",
    "token",
    "api_key",
    "key",
    "sort",
    "order",
    "limit",
    "offset",
    "page",
    "search",
    "q",
    "filter",
    "export",
    "download",
    "raw",
    "json",
    "xml",
    "callback_url",
    "webhook",
    "ref",
    "source",
    "campaign",
];
pub const HEADER_WORDLIST: &[&str] = &[
    "X-Debug",
    "X-Admin",
    "X-Internal",
    "X-Preview",
    "X-Feature-Flag",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Forwarded-Host",
    "X-Forwarded-For",
    "X-Custom-IP-Authorization",
    "X-Api-Key",
    "X-Auth-Token",
    "X-User-Role",
    "X-Override",
    "X-HTTP-Method-Override",
];
pub const COOKIE_WORDLIST: &[&str] = &[
    "debug",
    "admin",
    "is_admin",
    "role",
    "preview",
    "internal",
    "beta",
    "feature_flag",
];

#[derive(Clone, Debug, Serialize)]
pub struct MinedParam {
    pub kind: String, // query, header, cookie
    pub name: String,
    pub status: Option<u16>,
    pub length: usize,
    pub history_id: i64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ParamMineOutcome {
    pub requests_sent: usize,
    pub found: Vec<MinedParam>,
}

/// Param Miner style: baseline + random-name control define normal;
/// a candidate that changes status or body length materially is mined.
pub async fn param_mine(
    state: &Arc<AppState>,
    url_text: &str,
    budget: usize,
    delay_ms: u64,
) -> Result<ParamMineOutcome> {
    if budget < 3 {
        return Err(anyhow!("param mining needs a budget of at least 3"));
    }
    let url = Url::parse(url_text)?;
    state.scope().check_active(&url.host)?;
    let token = marker();
    let mut outcome = ParamMineOutcome::default();
    let baseline = get(state, &url).await?;
    outcome.requests_sent += 1;
    let control = get(state, &url.with_query_param(&format!("fumbo{token}"), "1")).await?;
    outcome.requests_sent += 1;
    let normal_lengths = [baseline.body.len() as i64, control.body.len() as i64];
    let differs = |result: &FetchResult| {
        result.status != baseline.status
            || normal_lengths
                .iter()
                .all(|len| (result.body.len() as i64 - len).abs() > 32)
    };
    let pause = |delay_ms: u64| async move {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    };
    for name in PARAM_WORDLIST {
        if outcome.requests_sent >= budget {
            return Ok(outcome);
        }
        pause(delay_ms).await;
        let result = get(state, &url.with_query_param(name, "fumbo1")).await?;
        outcome.requests_sent += 1;
        if differs(&result) {
            outcome.found.push(MinedParam {
                kind: "query".into(),
                name: name.to_string(),
                status: result.status,
                length: result.body.len(),
                history_id: result.history_id,
            });
        }
    }
    for name in HEADER_WORDLIST {
        if outcome.requests_sent >= budget {
            return Ok(outcome);
        }
        pause(delay_ms).await;
        let headers = vec![(name.to_string(), "fumbo1".to_string())];
        let result =
            fetch_custom(state, "GET", &url, None, None, "param-miner", 0, &headers).await?;
        outcome.requests_sent += 1;
        if differs(&result) {
            outcome.found.push(MinedParam {
                kind: "header".into(),
                name: name.to_string(),
                status: result.status,
                length: result.body.len(),
                history_id: result.history_id,
            });
        }
    }
    for name in COOKIE_WORDLIST {
        if outcome.requests_sent >= budget {
            return Ok(outcome);
        }
        pause(delay_ms).await;
        let headers = vec![("Cookie".to_string(), format!("{name}=fumbo1"))];
        let result =
            fetch_custom(state, "GET", &url, None, None, "param-miner", 0, &headers).await?;
        outcome.requests_sent += 1;
        if differs(&result) {
            outcome.found.push(MinedParam {
                kind: "cookie".into(),
                name: name.to_string(),
                status: result.status,
                length: result.body.len(),
                history_id: result.history_id,
            });
        }
    }
    Ok(outcome)
}

// ------------------------------------------------------------ GraphQL

#[derive(Clone, Debug, Default, Serialize)]
pub struct GraphqlOutcome {
    pub requests_sent: usize,
    pub introspection: bool,
    pub types: Vec<String>,
    pub suggestions: bool,
    pub findings: Vec<NewFinding>,
}

pub async fn graphql_check(
    state: &Arc<AppState>,
    url_text: &str,
    budget: usize,
) -> Result<GraphqlOutcome> {
    if budget < 2 {
        return Err(anyhow!("graphql check needs a budget of at least 2"));
    }
    let url = Url::parse(url_text)?;
    state.scope().check_active(&url.host)?;
    let mut outcome = GraphqlOutcome::default();
    let introspection = serde_json::json!({
        "query": "{ __schema { queryType { name } types { name kind } } }"
    })
    .to_string();
    let probe = fetch(
        state,
        "POST",
        &url,
        Some(&introspection),
        Some("application/json"),
        "graphql",
        0,
    )
    .await?;
    outcome.requests_sent += 1;
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&probe.body) {
        if let Some(types) = value
            .pointer("/data/__schema/types")
            .and_then(|t| t.as_array())
        {
            outcome.introspection = true;
            outcome.types = types
                .iter()
                .filter_map(|t| t["name"].as_str().map(|s| s.to_string()))
                .filter(|n| !n.starts_with("__"))
                .collect();
        }
    }
    // Field suggestion: deliberately misspell a likely field.
    let typo = serde_json::json!({"query": "{ usr { id } }"}).to_string();
    let control = fetch(
        state,
        "POST",
        &url,
        Some(&typo),
        Some("application/json"),
        "graphql",
        0,
    )
    .await?;
    outcome.requests_sent += 1;
    outcome.suggestions = control.body.contains("Did you mean");
    if outcome.introspection {
        outcome.findings.push(finding(
            "graphql-introspection",
            "GraphQL introspection enabled",
            "medium",
            "certain",
            &url,
            "",
            format!(
                "__schema returned {} types: {}. history #{}",
                outcome.types.len(),
                outcome
                    .types
                    .iter()
                    .take(12)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
                probe.history_id
            ),
            "CWE-200",
            "Disable introspection in production or require auth for it.",
            probe.history_id,
        ));
    }
    if outcome.suggestions {
        outcome.findings.push(finding(
            "graphql-field-suggestions",
            "GraphQL field suggestions enabled",
            "low",
            "firm",
            &url,
            "",
            format!(
                "misspelled field returned a Did-you-mean suggestion. history #{}",
                control.history_id
            ),
            "CWE-200",
            "Disable field suggestions in production.",
            control.history_id,
        ));
    }
    for f in &outcome.findings {
        let _ = state.store.lock().unwrap().upsert_finding(f);
    }
    Ok(outcome)
}

// ------------------------------------------------------------ IDOR helper

#[derive(Clone, Debug, Serialize)]
pub struct IdorOutcome {
    pub requests_sent: usize,
    pub status_a: Option<u16>,
    pub status_b: Option<u16>,
    pub status_none: Option<u16>,
    pub similar: bool,
    pub finding: Option<NewFinding>,
}

/// Two-session compare: same URL as user A, user B, and anonymous.
/// Similar successful A/B bodies with identity-looking content is a
/// tentative IDOR hint for manual confirmation. Cookie values are sent
/// as given and recorded in history like any captured request, so use
/// test accounts.
pub async fn idor_compare(
    state: &Arc<AppState>,
    url_text: &str,
    cookie_a: &str,
    cookie_b: &str,
    budget: usize,
) -> Result<IdorOutcome> {
    if budget < 3 {
        return Err(anyhow!("idor compare needs a budget of at least 3"));
    }
    let url = Url::parse(url_text)?;
    state.scope().check_active(&url.host)?;
    let as_user = |cookie: &str| {
        let state = state.clone();
        let url = url.clone();
        let headers = vec![("Cookie".to_string(), cookie.to_string())];
        async move { fetch_custom(&state, "GET", &url, None, None, "idor", 0, &headers).await }
    };
    let a = as_user(cookie_a).await?;
    let b = as_user(cookie_b).await?;
    let none = as_user("").await?;
    let similar = a.status == b.status
        && matches!(a.status, Some(200..=299))
        && (a.body.len() as i64 - b.body.len() as i64).abs() <= 128;
    let identity = |body: &str| {
        let lower = body.to_lowercase();
        lower.contains('@')
            || lower.contains("account")
            || lower.contains("profile")
            || lower.contains("email")
            || lower.contains("user")
    };
    let finding = if similar && identity(&a.body) && identity(&b.body) {
        let f = finding(
            "idor-hint", "Possible IDOR: two sessions see similar object data", "high", "tentative",
            &url, "", format!(
                "session A status {:?} {} bytes, session B status {:?} {} bytes, anonymous {:?}. Confirm B should not see this object. history A #{}, B #{}, none #{}",
                a.status, a.body.len(), b.status, b.body.len(), none.status,
                a.history_id, b.history_id, none.history_id),
            "CWE-639", "Check object ownership on every request, not just authentication.", b.history_id,
        );
        let _ = state.store.lock().unwrap().upsert_finding(&f);
        Some(f)
    } else {
        None
    };
    Ok(IdorOutcome {
        requests_sent: 3,
        status_a: a.status,
        status_b: b.status,
        status_none: none.status,
        similar,
        finding,
    })
}

// ------------------------------------------------------------ API import send

#[derive(Clone, Debug, Default, Serialize)]
pub struct ApiImportOutcome {
    pub imported: usize,
    pub sent: usize,
    pub skipped_out_of_scope: usize,
    pub requests: Vec<fumbo_core::apispec::ApiRequest>,
}

/// Import API templates into the site map; optionally send them
/// (scope-gated, budget-capped) so passive checks and inventory fill.
pub async fn import_api(
    state: &Arc<AppState>,
    requests: Vec<fumbo_core::apispec::ApiRequest>,
    send: bool,
    budget: usize,
) -> Result<ApiImportOutcome> {
    let mut outcome = ApiImportOutcome {
        imported: requests.len(),
        ..Default::default()
    };
    for req in &requests {
        let Ok(url) = Url::parse(&req.url) else {
            outcome.skipped_out_of_scope += 1;
            continue;
        };
        let in_scope = state.scope().allows(&url.host);
        let _ = state.store.lock().unwrap().upsert_endpoint(
            &url.scheme,
            &url.host,
            url.port,
            &url.path,
            &req.method,
            &req.params,
            None,
            in_scope,
            "api-import",
        );
        if send {
            if !in_scope {
                outcome.skipped_out_of_scope += 1;
                continue;
            }
            if outcome.sent >= budget {
                break;
            }
            let body = if req.body.is_empty() {
                None
            } else {
                Some(req.body.as_str())
            };
            let ct = if req.content_type.is_empty() {
                None
            } else {
                Some(req.content_type.as_str())
            };
            match fetch(state, &req.method, &url, body, ct, "api-import", 0).await {
                Ok(_) => outcome.sent += 1,
                Err(_) => outcome.skipped_out_of_scope += 1,
            }
        }
    }
    outcome.requests = requests;
    Ok(outcome)
}

// ------------------------------------------------------------ custom active

/// Run custom checks: passive over history plus active payload probes
/// on explicit URLs (budget-capped, baseline/control/probe).
pub async fn run_custom_checks(
    state: &Arc<AppState>,
    checks: &[fumbo_core::phase3::CustomCheck],
    urls: &[String],
    budget: usize,
) -> Result<serde_json::Value> {
    let mut passive_new = 0;
    let entries = state
        .store
        .lock()
        .unwrap()
        .history(&fumbo_core::HistoryFilter {
            limit: Some(5000),
            ..Default::default()
        })?;
    for check in checks {
        for entry in &entries {
            if let Some(f) = fumbo_core::phase3::custom_passive(check, entry) {
                let (_, created) = state.store.lock().unwrap().upsert_finding(&f)?;
                if created {
                    passive_new += 1;
                }
            }
        }
    }
    let mut sent = 0;
    let mut active_findings = Vec::new();
    for check in checks.iter().filter(|c| !c.payload.is_empty()) {
        for raw in urls {
            if sent + 3 > budget {
                return Ok(serde_json::json!({
                    "passive_new": passive_new, "requests_sent": sent,
                    "active_findings": active_findings, "budget_reached": true,
                }));
            }
            let url = Url::parse(raw)?;
            state.scope().check_active(&url.host)?;
            let params = url.query_params();
            let Some((param, _)) = params.first() else {
                continue;
            };
            let baseline = get(state, &url).await?;
            let control = get(state, &url.with_query_param(param, "fumbo-control")).await?;
            let probe = get(state, &url.with_query_param(param, &check.payload)).await?;
            sent += 3;
            let re = regex::Regex::new(&check.match_regex)?;
            if re.is_match(&probe.body)
                && !re.is_match(&control.body)
                && !re.is_match(&baseline.body)
            {
                let f = finding(
                    &format!("custom-{}", check.name.to_lowercase().replace(' ', "-")),
                    &format!("Custom check: {}", check.name),
                    &check.severity,
                    "firm",
                    &url,
                    param,
                    format!(
                        "probe payload matched /{}/, control and baseline did not. {}",
                        check.match_regex,
                        evidence_ids(&baseline, &control, &probe)
                    ),
                    &check.cwe,
                    &check.remediation,
                    probe.history_id,
                );
                let _ = state.store.lock().unwrap().upsert_finding(&f);
                active_findings.push(f);
            }
        }
    }
    Ok(serde_json::json!({
        "passive_new": passive_new, "requests_sent": sent,
        "active_findings": active_findings, "budget_reached": false,
    }))
}

// ------------------------------------------------------------ POST forms
/// Active checks against POST forms from the crawl inventory. Burp
/// tests form fields; GET-only scanning missed DVWA command injection
/// entirely (exec form is POST, ip field). Baseline/control/probe per
/// field, canary arithmetic for cmdi, quote differential for sqli,
/// reflected marker for xss. Submit/button/token/password fields are
/// filled inertly, never probed. Returns (requests_sent, findings).
pub async fn run_form_checks(
    state: &Arc<AppState>,
    budget: usize,
) -> Result<(usize, Vec<NewFinding>)> {
    let endpoints = state.store.lock().unwrap().endpoints(None)?;
    let mut sent = 0usize;
    let mut findings = Vec::new();
    let skip_field = |f: &str| {
        let l = f.to_lowercase();
        l.contains("submit")
            || l.contains("button")
            || l.contains("token")
            || l.contains("csrf")
            || l.contains("password")
            || l.starts_with("btn")
    };
    // High-value forms first, config forms never: probing DVWA
    // security.php/setup.php changed the lab state mid-scan.
    let mut form_eps: Vec<_> = endpoints
        .iter()
        .filter(|e| e.method == "POST" && e.in_scope)
        .collect();
    form_eps.sort_by_key(|e| {
        let p = e.path.to_lowercase();
        if ["exec", "cmd", "ping", "command"]
            .iter()
            .any(|w| p.contains(w))
        {
            0
        } else if ["xss", "sqli", "upload", "fi"]
            .iter()
            .any(|w| p.contains(w))
        {
            1
        } else {
            2
        }
    });
    for ep in form_eps {
        let lpath = ep.path.to_lowercase();
        if crate::scanner::is_destructive_path(&ep.path)
            || ["setup", "security", "login", "logout", "captcha", "admin"]
                .iter()
                .any(|w| lpath.contains(w))
        {
            continue;
        }
        let url = Url {
            scheme: ep.scheme.clone(),
            host: ep.host.clone(),
            port: ep.port,
            path: ep.path.clone(),
            query: None,
        };
        if state.scope().check_active(&url.host).is_err() {
            continue;
        }
        for field in ep.params.iter().filter(|f| !skip_field(f)) {
            for check in ["cmdi", "sqli", "xss"] {
                if sent + 3 > budget {
                    return Ok((sent, findings));
                }
                crate::v07::scan_gate(state).await?;
                let token = marker();
                let (base_v, control_v, probe_v) = match check {
                    "cmdi" => (
                        "127.0.0.1".to_string(),
                        format!("127.0.0.1; echo fumbo-control-{token}"),
                        "127.0.0.1; echo FUMBO$((731*719))".to_string(),
                    ),
                    "sqli" => ("1".to_string(), "1''".to_string(), "1'".to_string()),
                    _ => (
                        "test".to_string(),
                        format!("fumbo{token}control"),
                        format!("fumbo{token}\"><svg onload=alert({token})>"),
                    ),
                };
                let body_for = |value: &str| {
                    ep.params
                        .iter()
                        .map(|f| {
                            let v = if f == field {
                                value.to_string()
                            } else if skip_field(f) {
                                "Submit".to_string()
                            } else {
                                "test".to_string()
                            };
                            format!(
                                "{}={}",
                                fumbo_core::percent_encode(f),
                                fumbo_core::percent_encode(&v)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("&")
                };
                let post = |body: String| {
                    let state = state.clone();
                    let url = url.clone();
                    async move {
                        fetch_custom(
                            &state,
                            "POST",
                            &url,
                            Some(&body),
                            Some("application/x-www-form-urlencoded"),
                            "scanner-active",
                            0,
                            &[],
                        )
                        .await
                    }
                };
                let baseline = post(body_for(&base_v)).await;
                sent += 1;
                let control = post(body_for(&control_v)).await;
                sent += 1;
                let probe = post(body_for(&probe_v)).await;
                sent += 1;
                let (Ok(baseline), Ok(control), Ok(probe)) = (baseline, control, probe) else {
                    continue;
                };
                let ids = evidence_ids(&baseline, &control, &probe);
                let hit = match check {
                    "cmdi" => {
                        probe.body.contains("FUMBO525589")
                            && !control.body.contains("FUMBO525589")
                            && !baseline.body.contains("FUMBO525589")
                    }
                    "sqli" => {
                        (probe.status.is_some_and(|s| s >= 500)
                            && baseline.status.is_some_and(|s| s < 400)
                            && control.status.is_some_and(|s| s < 400))
                            || (probe.body.to_lowercase().contains("sql syntax")
                                && !control.body.to_lowercase().contains("sql syntax"))
                    }
                    _ => {
                        probe.body.contains("<svg onload=")
                            && !control.body.contains("<svg onload=")
                            && !baseline.body.contains("<svg onload=")
                    }
                };
                if hit {
                    let (id, title, cwe, fix) = match check {
                        "cmdi" => (
                            "cmdi",
                            "OS command injection (POST form)",
                            "CWE-78",
                            "Avoid shell calls; use argument arrays and allowlists.",
                        ),
                        "sqli" => (
                            "sqli-error",
                            "SQL injection (POST form, error differential)",
                            "CWE-89",
                            "Use parameterized queries everywhere.",
                        ),
                        _ => (
                            "reflected-xss",
                            "Reflected cross-site scripting (POST form)",
                            "CWE-79",
                            "Contextually encode output; deploy a CSP.",
                        ),
                    };
                    let f = finding(
                        id,
                        title,
                        "high",
                        "firm",
                        &url,
                        field,
                        format!("POST form probe succeeded; baseline and control did not. {ids}"),
                        cwe,
                        fix,
                        probe.history_id,
                    );
                    let _ = state.store.lock().unwrap().upsert_finding(&f);
                    findings.push(f);
                }
            }
        }
    }
    Ok((sent, findings))
}
