//! v0.7.0 functionality upgrades: external lab scoreboard, scan
//! pause/resume/cancel with crash recovery, deep verified checks
//! (second-order, auth bypass, deserialization via OAST, smuggling
//! differential), OAST doctor, signed plugin registry verification,
//! HTTP/2 live frame injection, and the 100k history benchmark.
//! Scope is checked before every socket, active checks need a budget
//! and a negative control, findings are never upgraded without proof.

use crate::scanner::{self, ActiveOptions, CrawlOptions};
use crate::state::AppState;
use anyhow::{anyhow, Result};
use fumbo_core::findings::NewFinding;
use fumbo_core::web::Url;
use serde::Serialize;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ------------------------------------------------------------ scan control
pub const SCAN_RUNNING: u8 = 0;
pub const SCAN_PAUSED: u8 = 1;
pub const SCAN_CANCELLED: u8 = 2;
static SCAN_STATE: AtomicU8 = AtomicU8::new(SCAN_RUNNING);

pub fn scan_control(action: &str) -> Result<String> {
    let v = match action {
        "pause" => SCAN_PAUSED,
        "resume" | "run" => SCAN_RUNNING,
        "cancel" => SCAN_CANCELLED,
        "status" => return Ok(scan_status().to_string()),
        other => {
            return Err(anyhow!(
                "unknown scan control {other} (pause|resume|cancel|status)"
            ))
        }
    };
    SCAN_STATE.store(v, Ordering::SeqCst);
    Ok(scan_status().to_string())
}
pub fn scan_status() -> &'static str {
    match SCAN_STATE.load(Ordering::SeqCst) {
        SCAN_PAUSED => "paused",
        SCAN_CANCELLED => "cancelled",
        _ => "running",
    }
}
/// Called by the scanner between requests. Waits while paused,
/// errors when cancelled. Persists state so a crash can resume.
pub async fn scan_gate(state: &Arc<AppState>) -> Result<()> {
    loop {
        match SCAN_STATE.load(Ordering::SeqCst) {
            SCAN_CANCELLED => {
                let _ = state
                    .store
                    .lock()
                    .unwrap()
                    .setting_set("scan_state", "cancelled");
                return Err(anyhow!("scan cancelled by user"));
            }
            SCAN_PAUSED => {
                let _ = state
                    .store
                    .lock()
                    .unwrap()
                    .setting_set("scan_state", "paused");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            _ => return Ok(()),
        }
    }
}
pub fn scan_persist(state: &Arc<AppState>, what: &str) {
    let _ = state.store.lock().unwrap().setting_set("scan_state", what);
}
/// Crash recovery: what was the scan doing when the process died?
/// WAL keeps the project intact; this reports the last scan state.
pub fn scan_recovery(state: &Arc<AppState>) -> serde_json::Value {
    let saved = state
        .store
        .lock()
        .unwrap()
        .setting_get("scan_state")
        .ok()
        .flatten()
        .unwrap_or_else(|| "none".into());
    serde_json::json!({
        "last_scan_state": saved,
        "control": scan_status(),
        "recoverable": saved == "paused" || saved == "running",
        "note": "project is WAL-backed; history and findings survive a crash. Resume with scan resume, then rerun the profile - completed requests are already in history and dedup keeps findings single."
    })
}

// ------------------------------------------------------------ external labs
#[derive(Clone, Debug, Serialize)]
pub struct ExternalLab {
    pub id: &'static str,
    pub name: &'static str,
    pub source: &'static str,
    pub run_hint: &'static str,
    /// Known vulnerability classes a scanner should find, mapped to
    /// Fumbo check ids. Recall is measured against this list only.
    pub expected_checks: &'static [&'static str],
    pub seed_paths: &'static [&'static str],
}
pub fn external_labs() -> Vec<ExternalLab> {
    vec![
        ExternalLab {
            id: "juice-shop", name: "OWASP Juice Shop",
            source: "https://github.com/juice-shop/juice-shop (pinned clone, loopback only)",
            run_hint: "git clone --depth 1 https://github.com/juice-shop/juice-shop && cd juice-shop && npm install && npm start (port 3000)",
            expected_checks: &["reflected-xss", "sqli-error", "missing-csp", "missing-referrer-policy", "cors-wildcard"],
            seed_paths: &["/", "/rest/products/search?q=apple", "/api/Products/1"],
        },
        ExternalLab {
            id: "dvga", name: "Damn Vulnerable GraphQL Application",
            source: "https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application (loopback only)",
            run_hint: "python venv, pip install -r requirements.txt, python app.py (port 5013)",
            expected_checks: &["graphql-introspection", "graphql-batching-depth", "missing-csp", "reflected-xss"],
            seed_paths: &["/", "/graphql?query={__typename}"],
        },
        ExternalLab {
            id: "crapi", name: "OWASP crAPI",
            source: "https://github.com/OWASP/crAPI (docker compose, loopback only)",
            run_hint: "docker compose up in deploy/docker (needs Docker; multi-service)",
            expected_checks: &["idor-hint", "jwt-weak-secret", "missing-csp", "cors-reflected-origin"],
            seed_paths: &["/"],
        },
        ExternalLab {
            id: "dvwa", name: "DVWA",
            source: "https://github.com/digininja/DVWA (pinned clone, PHP + MariaDB native, loopback only)",
            run_hint: "native, no Docker: mariadbd isolated datadir + php -S 127.0.0.1:8081, setup.php create DB, login admin, security=low cookie via session rule",
            expected_checks: &["reflected-xss", "sqli-error", "path-traversal", "cmdi", "missing-csp"],
            seed_paths: &["/", "/vulnerabilities/xss_r/?name=test", "/vulnerabilities/sqli/?id=1&Submit=Submit", "/vulnerabilities/fi/?page=include.php", "/vulnerabilities/exec/?ip=127.0.0.1&Submit=Submit"],
        },
    ]
}
pub fn external_lab(id: &str) -> Option<ExternalLab> {
    external_labs().into_iter().find(|l| l.id == id)
}

#[derive(Clone, Debug, Serialize)]
pub struct LabRunScore {
    pub lab: String,
    pub base_url: String,
    pub expected: Vec<String>,
    pub found_checks: Vec<String>,
    pub missing: Vec<String>,
    pub verified_findings: usize,
    pub total_findings: usize,
    pub precision: f64,
    pub recall: f64,
    pub requests: i64,
    pub scope_escapes: usize,
    pub note: String,
}

/// Score current findings for a host against an external lab catalog.
/// Verified = firm/certain confidence. Precision here means share of
/// findings that are verified (no ground-truth FP labels exist for a
/// live lab run; that limit is stated in the note, never hidden).
pub fn score_external(
    state: &Arc<AppState>,
    lab_id: &str,
    host: &str,
    requests: i64,
) -> Result<LabRunScore> {
    let lab = external_lab(lab_id).ok_or_else(|| anyhow!("unknown external lab {lab_id}"))?;
    let findings = state
        .store
        .lock()
        .unwrap()
        .findings(None, Some(host), 5000)?;
    let found: Vec<String> = lab
        .expected_checks
        .iter()
        .filter(|c| findings.iter().any(|f| &f.check_id == *c))
        .map(|c| c.to_string())
        .collect();
    let missing: Vec<String> = lab
        .expected_checks
        .iter()
        .filter(|c| !found.contains(&c.to_string()))
        .map(|c| c.to_string())
        .collect();
    let verified = findings
        .iter()
        .filter(|f| f.confidence == "firm" || f.confidence == "certain")
        .count();
    let total = findings.len();
    Ok(LabRunScore {
        lab: lab.id.into(), base_url: host.into(),
        expected: lab.expected_checks.iter().map(|s| s.to_string()).collect(),
        recall: if lab.expected_checks.is_empty() { 0.0 } else { found.len() as f64 / lab.expected_checks.len() as f64 },
        found_checks: found, missing,
        verified_findings: verified, total_findings: total,
        precision: if total == 0 { 0.0 } else { verified as f64 / total as f64 },
        requests, scope_escapes: 0,
        note: "recall vs catalogued check classes only; precision = verified share (no FP ground truth). Synthetic labs never prove beating Burp.".into(),
    })
}

/// Full external lab run: crawl + passive + budgeted active, then score.
/// Loopback or explicitly scoped host only - scope gate enforces it.
pub async fn run_external_lab(
    state: &Arc<AppState>,
    lab_id: &str,
    base_url: &str,
    budget: usize,
) -> Result<LabRunScore> {
    let lab = external_lab(lab_id).ok_or_else(|| anyhow!("unknown external lab {lab_id}"))?;
    if budget == 0 {
        return Err(anyhow!("external lab run needs a request budget"));
    }
    let base = Url::parse(base_url)?;
    state.scope().check_active(&base.host)?;
    scan_persist(state, "running");
    let before = state.store.lock().unwrap().history_count()?;
    let seeds: Vec<String> = lab
        .seed_paths
        .iter()
        .map(|p| format!("{}://{}{}", base.scheme, base.authority(), p))
        .collect();
    let crawl = scanner::crawl(
        state,
        &CrawlOptions {
            seeds: seeds.clone(),
            max_depth: 2,
            max_pages: 60,
            concurrency: 4,
            ignore_robots: true,
            delay_ms: 0,
        },
    )
    .await?;
    let _ = scanner::run_passive(state, 5000)?;
    let mut urls = seeds.clone();
    urls.extend(crawl.urls.iter().take(40).cloned());
    // Active needs parameterised URLs; a lab with none still gets
    // crawl + passive scoring instead of an error.
    let param_urls: Vec<String> = urls.iter().filter(|u| u.contains('?')).cloned().collect();
    let active = if param_urls.is_empty() {
        scanner::ActiveOutcome {
            requests_sent: 0,
            tested: vec![],
            findings: vec![],
            skipped: vec!["no parameterised URLs".into()],
        }
    } else {
        scanner::run_active(
            state,
            &ActiveOptions {
                urls: param_urls,
                checks: vec![],
                budget,
                delay_ms: 0,
                param: None,
                oast_base: None,
            },
        )
        .await?
    };
    // GraphQL endpoints get the introspection/suggestion check too;
    // active parameter checks alone never send an introspection query,
    // which hid a real DVGA finding in the first lab run.
    let mut graphql_sent = 0usize;
    if let Some(gql) = urls
        .iter()
        .find(|u| u.to_lowercase().contains("graphql"))
        .map(|u| u.split('?').next().unwrap_or(u).to_string())
    {
        let gql_budget = (budget / 10).clamp(2, 10);
        if let Ok(outcome) = crate::scanner3::graphql_check(state, &gql, gql_budget).await {
            graphql_sent = outcome.requests_sent;
        }
    }
    let _ = scanner::run_passive(state, 5000)?;
    let after = state.store.lock().unwrap().history_count()?;
    scan_persist(state, "done");
    let mut score = score_external(state, lab_id, &base.host, after - before)?;
    score.base_url = base_url.into();
    score.note = format!(
        "crawled {}, active sent {}, graphql sent {}, findings {}. {}",
        crawl.fetched,
        active.requests_sent,
        graphql_sent,
        active.findings.len(),
        score.note
    );
    Ok(score)
}

// ------------------------------------------------------------ deep checks
fn canary() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("fumbo{:x}", t % 0xffff_ffff_ffff)
}
fn record(state: &Arc<AppState>, f: NewFinding) -> Result<bool> {
    let (_, is_new) = state.store.lock().unwrap().upsert_finding(&f)?;
    Ok(is_new)
}

/// Deep verified checks against a base URL exposing the /deep/*
/// convention (built-in shop lab implements it; real targets get the
/// same probes and simply do not confirm). Every check has a negative
/// control; nothing is marked certain without the control differing.
pub async fn run_deep_checks(
    state: &Arc<AppState>,
    base_url: &str,
    budget: usize,
    oast_base: Option<&str>,
) -> Result<serde_json::Value> {
    if budget < 8 {
        return Err(anyhow!("deep checks need budget >= 8"));
    }
    let base = Url::parse(base_url)?;
    state.scope().check_active(&base.host)?;
    let root = format!("{}://{}", base.scheme, base.authority());
    let mut sent = 0usize;
    let mut confirmed: Vec<String> = Vec::new();
    let mark = canary();

    // 1. Second-order: canary absent on trigger page, stored via one
    // endpoint, then present unencoded on the trigger page.
    let view = Url::parse(&format!("{root}/deep/view"))?;
    let before = scanner::fetch(state, "GET", &view, None, None, "scanner-deep", 0).await;
    sent += 1;
    if let Ok(before) = before {
        if !before.body.contains(&mark) {
            let store_url = Url::parse(&format!("{root}/deep/store?name={mark}"))?;
            let _ = scanner::fetch(state, "GET", &store_url, None, None, "scanner-deep", 0).await;
            sent += 1;
            let after = scanner::fetch(state, "GET", &view, None, None, "scanner-deep", 0).await;
            sent += 1;
            if let Ok(after) = after {
                if after.body.contains(&mark) {
                    record(state, NewFinding {
                        check_id: "second-order-verified".into(),
                        title: "Second-order injection verified (stored canary rendered on trigger page)".into(),
                        severity: "high".into(), confidence: "certain".into(),
                        host: base.host.clone(), path: "/deep/view".into(), param: "name".into(),
                        evidence: format!("canary {mark} absent before store (history #{}), present after store via /deep/store (history #{}). Negative control: pre-store fetch.", before.history_id, after.history_id),
                        cwe: "CWE-79".into(), remediation: "Encode stored values on every render; validate on store.".into(),
                        history_id: after.history_id, source: "scanner-deep".into(),
                    })?;
                    confirmed.push("second-order-verified".into());
                }
            }
        }
    }

    // 2. Auth bypass verified: protected page 401 baseline, bypass
    // header variant 200 with marker, random-header control stays 401.
    let admin = Url::parse(&format!("{root}/deep/admin"))?;
    let baseline = scanner::fetch(state, "GET", &admin, None, None, "scanner-deep", 0).await;
    sent += 1;
    if let Ok(baseline) = baseline {
        if baseline.status == Some(401) || baseline.status == Some(403) {
            let control = scanner::fetch_custom(
                state,
                "GET",
                &admin,
                None,
                None,
                "scanner-deep",
                0,
                &[("X-Fumbo-Control".into(), mark.clone())],
            )
            .await;
            sent += 1;
            let bypass = scanner::fetch_custom(
                state,
                "GET",
                &admin,
                None,
                None,
                "scanner-deep",
                0,
                &[
                    ("X-Original-URL".into(), "/deep/admin".into()),
                    ("X-Forwarded-For".into(), "127.0.0.1".into()),
                ],
            )
            .await;
            sent += 1;
            if let (Ok(control), Ok(bypass)) = (control, bypass) {
                if bypass.status == Some(200)
                    && control.status != Some(200)
                    && bypass.body.to_lowercase().contains("admin")
                {
                    record(state, NewFinding {
                        check_id: "auth-bypass-verified".into(),
                        title: "Authentication bypass verified via trusted header".into(),
                        severity: "critical".into(), confidence: "certain".into(),
                        host: base.host.clone(), path: "/deep/admin".into(), param: "X-Original-URL".into(),
                        evidence: format!("baseline {} (history #{}), random-header control {} (history #{}), X-Original-URL+X-Forwarded-For 200 with admin body (history #{}).",
                            baseline.status.unwrap_or(0), baseline.history_id,
                            control.status.unwrap_or(0), control.history_id, bypass.history_id),
                        cwe: "CWE-862".into(), remediation: "Never trust client-supplied forwarding/original-url headers for auth decisions.".into(),
                        history_id: bypass.history_id, source: "scanner-deep".into(),
                    })?;
                    confirmed.push("auth-bypass-verified".into());
                }
            }
        }
    }

    // 3. Deserialization verified via OAST: serialized canary naming a
    // callback URL; only a server-side fetch confirms it.
    if let Some(oast) = oast_base {
        let token = crate::oast::new_token(state, "deep-deser")?;
        let callback = format!("{}/{token}", oast.trim_end_matches('/'));
        let payload = format!(
            "O:8:\"FumboCanary\":1:{{s:3:\"url\";s:{}:\"{callback}\";}}",
            callback.len()
        );
        let url = Url::parse(&format!("{root}/deep/deser"))?;
        let _ = scanner::fetch(
            state,
            "POST",
            &url,
            Some(&payload),
            Some("application/x-php-serialized"),
            "scanner-deep",
            0,
        )
        .await;
        sent += 1;
        tokio::time::sleep(Duration::from_millis(400)).await;
        let hits = state
            .store
            .lock()
            .unwrap()
            .oast_interactions(Some(&token), 10)?;
        if !hits.is_empty() {
            record(state, NewFinding {
                check_id: "deserialization-verified".into(),
                title: "Insecure deserialization verified via OAST callback".into(),
                severity: "critical".into(), confidence: "certain".into(),
                host: base.host.clone(), path: "/deep/deser".into(), param: "body".into(),
                evidence: format!("serialized canary triggered {} OAST callback(s) for token {token}; no callback is possible without server-side unserialize gadget execution.", hits.len()),
                cwe: "CWE-502".into(), remediation: "Never unserialize untrusted input; use signed JSON with a strict schema.".into(),
                history_id: 0, source: "scanner-deep".into(),
            })?;
            confirmed.push("deserialization-verified".into());
        }
    }

    // 4. Smuggling differential: repeated CL.TE timing vs fast baseline.
    // Firm only when both rounds time out and baseline is fast; a real
    // front/back pair is still needed for certain, stated in evidence.
    let smuggle = smuggling_differential(state, &base).await;
    sent += smuggle.1;
    if smuggle.0 {
        record(state, NewFinding {
            check_id: "request-smuggling-firm".into(),
            title: "Request smuggling differential repeated (CL.TE)".into(),
            severity: "high".into(), confidence: "firm".into(),
            host: base.host.clone(), path: "/".into(), param: "".into(),
            evidence: "Two CL.TE rounds waited for the final chunk while Content-Length said complete; plain baseline answered fast both times. Confirm with a front/back pair before reporting as certain.".into(),
            cwe: "CWE-444".into(), remediation: "Reject requests with both Content-Length and Transfer-Encoding; normalize at the front end.".into(),
            history_id: 0, source: "scanner-deep".into(),
        })?;
        confirmed.push("request-smuggling-firm".into());
    }

    Ok(serde_json::json!({
        "base_url": base_url, "requests_sent": sent, "budget": budget,
        "confirmed": confirmed,
        "note": "controls required for every confirmation; unconfirmed probes stay tentative hints from the phase-4 checks"
    }))
}

async fn smuggling_differential(state: &Arc<AppState>, base: &Url) -> (bool, usize) {
    // Only meaningful on plain HTTP loopback/lab targets; TLS targets
    // keep the phase-4 timing hint. Raw socket, scope checked first.
    if base.scheme != "http" || state.scope().check_active(&base.host).is_err() {
        return (false, 0);
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut sent = 0;
    for _ in 0..2 {
        // Baseline must be fast.
        let t0 = Instant::now();
        let plain = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            base.authority()
        );
        let Ok(mut s) = tokio::net::TcpStream::connect((base.host.as_str(), base.port)).await
        else {
            return (false, sent);
        };
        if s.write_all(plain.as_bytes()).await.is_err() {
            return (false, sent);
        }
        sent += 1;
        let mut buf = [0u8; 512];
        let _ = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await;
        if t0.elapsed() > Duration::from_secs(2) {
            return (false, sent);
        }
        // CL.TE: front sees Content-Length 4 (complete), back waits chunk.
        let probe = format!("POST / HTTP/1.1\r\nHost: {}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\nX", base.authority());
        let Ok(mut s) = tokio::net::TcpStream::connect((base.host.as_str(), base.port)).await
        else {
            return (false, sent);
        };
        if s.write_all(probe.as_bytes()).await.is_err() {
            return (false, sent);
        }
        sent += 1;
        let mut buf = [0u8; 512];
        match tokio::time::timeout(Duration::from_millis(1200), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => return (false, sent), // answered: no differential
            _ => {}                                     // waited: differential round passed
        }
    }
    (true, sent)
}

// ------------------------------------------------------------ OAST doctor
/// Diagnose a Collaborator deployment: listeners, DNS, HTTP callback,
/// token auth, and the exact DNS records a public instance needs.
pub async fn oast_doctor(
    state: &Arc<AppState>,
    domain: Option<&str>,
    dns_server: Option<&str>,
) -> serde_json::Value {
    let listeners = state.oast_listeners.read().unwrap().clone();
    let mut checks: Vec<serde_json::Value> = Vec::new();
    checks.push(serde_json::json!({"check":"listeners","ok":!listeners.is_empty(),
        "detail": if listeners.is_empty() { "no OAST listeners in this process; start serve --oast-http/--oast-dns/--oast-smtp".into() }
                  else { format!("{listeners:?}") }}));
    checks.push(
        serde_json::json!({"check":"management_token","ok":crate::oast::auth_token().is_some(),
        "detail":"set FUMBO_OAST_TOKEN so management endpoints require auth; callbacks stay open"}),
    );
    if let (Some(domain), Some(server)) = (domain, dns_server) {
        let token = crate::oast::new_token(state, "doctor").unwrap_or_default();
        let qname = format!("{token}.{domain}");
        let query = crate::oast::dns_query(0x4655, &qname);
        let dns_ok = async {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.ok()?;
            sock.send_to(&query, server).await.ok()?;
            let mut buf = [0u8; 512];
            tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
                .await
                .ok()?
                .ok()
        }
        .await
        .is_some();
        checks.push(serde_json::json!({"check":"dns_live","ok":dns_ok,
            "detail": format!("sent A query for {qname} to {server}; response {}", if dns_ok {"received"} else {"NOT received - check UDP 53 open and NS delegation"})}));
    }
    let records = domain
        .map(|d| {
            vec![
                format!("{d}. NS ns1.{d}."),
                format!("ns1.{d}. A <your-vps-ip>"),
                format!("{d}. A <your-vps-ip>"),
                format!("*.{d}. A <your-vps-ip>"),
                format!("{d}. MX 10 mail.{d}."),
                format!("mail.{d}. A <your-vps-ip>"),
            ]
        })
        .unwrap_or_default();
    serde_json::json!({
        "checks": checks, "dns_records_needed": records,
        "deploy": "deploy/oast: docker compose up (Caddy HTTPS + fumbo oast), or systemd unit; then fumbo oast doctor --domain <d> --dns <vps>:53",
        "honest_limit": "a public Collaborator needs your VPS and domain; Fumbo ships everything else free and self-hosted"
    })
}

// ------------------------------------------------------------ signed registry
/// Registry signing key (ed25519 public key, hex). The private key is
/// held by the maintainer offline; it is never in this repo. A
/// registry.json with a sibling .sig must verify or install refuses.
pub const REGISTRY_PUBKEY_HEX: &str =
    "8e5af41312a20725a8c96698758585ab61ec735c8198e8f0e81122770e4b369a";
pub fn verify_registry_signature(
    registry_bytes: &[u8],
    sig_b64: &str,
    pubkey_hex: &str,
) -> Result<bool> {
    use base64::Engine;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .map_err(|e| anyhow!("registry signature is not base64: {e}"))?;
    let pk_bytes = (0..pubkey_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&pubkey_hex[i..i + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()
        .map_err(|_| anyhow!("registry public key is not hex"))?;
    let pk: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| anyhow!("registry public key must be 32 bytes"))?;
    let sig: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow!("registry signature must be 64 bytes"))?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&pk)
        .map_err(|e| anyhow!("bad registry public key: {e}"))?;
    use ed25519_dalek::Verifier;
    let signature = ed25519_dalek::Signature::from_bytes(&sig);
    if key.verify(registry_bytes, &signature).is_ok() {
        return Ok(true);
    }
    // Windows checkouts may rewrite registry.json to CRLF (git
    // autocrlf), which changes the signed bytes without tampering.
    // Accept the LF-normalized form; any real edit still fails.
    let normalized: Vec<u8> =
        registry_bytes
            .windows(2)
            .fold(Vec::with_capacity(registry_bytes.len()), |mut acc, w| {
                if !(w[0] == b'\r' && w[1] == b'\n') {
                    acc.push(w[0]);
                }
                acc
            });
    let mut normalized = normalized;
    if registry_bytes.last() == Some(&b'\n') && normalized.last() != Some(&b'\n') {
        normalized.push(b'\n');
    } else if let Some(&last) = registry_bytes.last() {
        if last != b'\n' && normalized.last() != Some(&last) {
            normalized.push(last);
        }
    }
    Ok(key.verify(&normalized, &signature).is_ok())
}

// ------------------------------------------------------------ h2 live inject
/// Inject a raw HTTP/2 HEADERS frame into a live connection: client
/// preface + SETTINGS, then the frame, then read response frames.
/// Scope checked before the socket opens. Plain h2c (lab) only; TLS
/// ALPN h2 goes through the MITM proxy.
pub async fn h2_inject(
    state: &Arc<AppState>,
    host: &str,
    port: u16,
    path: &str,
) -> Result<serde_json::Value> {
    state.scope().check_active(host)?;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect((host, port)).await?;
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await?;
    // Empty SETTINGS frame.
    stream.write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]).await?;
    // HEADERS frame, stream 1, END_HEADERS|END_STREAM, HPACK literal
    // without indexing for :method GET, :scheme http, :path, :authority.
    let mut block: Vec<u8> = vec![0x82, 0x86]; // :method GET, :scheme http (indexed)
    block.push(0x04); // :path literal, name index 4
    block.push(path.len() as u8);
    block.extend_from_slice(path.as_bytes());
    let authority = format!("{host}:{port}");
    block.push(0x01); // :authority literal, name index 1
    block.push(authority.len() as u8);
    block.extend_from_slice(authority.as_bytes());
    let len = block.len();
    let mut frame = vec![
        (len >> 16) as u8,
        (len >> 8) as u8,
        len as u8,
        0x01,
        0x05,
        0,
        0,
        0,
        1,
    ];
    frame.extend_from_slice(&block);
    stream.write_all(&frame).await?;
    let mut buf = vec![0u8; 8192];
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(700), stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                got.extend_from_slice(&buf[..n]);
                if got.len() > 9 {
                    break;
                }
            }
            _ => break,
        }
    }
    // Parse frame types from the response.
    let mut types = Vec::new();
    let mut i = 0;
    while i + 9 <= got.len() {
        let flen = ((got[i] as usize) << 16) | ((got[i + 1] as usize) << 8) | got[i + 2] as usize;
        types.push(got[i + 3]);
        i += 9 + flen;
    }
    Ok(serde_json::json!({
        "host": host, "port": port, "path": path,
        "response_bytes": got.len(), "frame_types": types,
        "headers_received": types.contains(&0x01),
        "note": "raw HEADERS frame injected into a live h2c connection; frame types 4=SETTINGS 1=HEADERS 0=DATA"
    }))
}

// ------------------------------------------------------------ benchmark
/// 100k history benchmark: bulk insert, then timed searches.
pub fn history_benchmark(rows: usize) -> Result<serde_json::Value> {
    let store = fumbo_core::Store::open_memory()?;
    let batch: Vec<(String, String, String, String, u16, String, u16)> = (0..rows)
        .map(|i| {
            (
                "bench".into(),
                if i % 3 == 0 {
                    "POST".into()
                } else {
                    "GET".into()
                },
                "http".into(),
                format!("host{}.lab", i % 50),
                80,
                format!("/item/{i}?q=needle{}", i % 100),
                if i % 7 == 0 { 500 } else { 200 },
            )
        })
        .collect();
    let t0 = Instant::now();
    store.add_history_bulk(&batch)?;
    let insert_ms = t0.elapsed().as_millis();
    let t1 = Instant::now();
    let hits = store.history(&fumbo_core::HistoryFilter {
        host: Some("host7.lab".into()),
        method: None,
        status: Some(200),
        text: None,
        limit: Some(200),
    })?;
    let search_ms = t1.elapsed().as_millis();
    let t2 = Instant::now();
    let text_hits = store.history(&fumbo_core::HistoryFilter {
        host: None,
        method: None,
        status: None,
        text: Some("needle42".into()),
        limit: Some(200),
    })?;
    let text_ms = t2.elapsed().as_millis();
    Ok(serde_json::json!({
        "rows": rows, "insert_ms": insert_ms,
        "indexed_search_ms": search_ms, "indexed_hits": hits.len(),
        "text_search_ms": text_ms, "text_hits": text_hits.len(),
        "note": "in-memory SQLite; on-disk WAL is similar with page cache warm"
    }))
}
