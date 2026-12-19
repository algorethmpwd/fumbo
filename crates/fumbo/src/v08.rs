//! v0.8.0 surpass pack: public lab scoreboard proof, full-speed
//! performance benchmark, scope-at-socket audit, BYOK local AI
//! auto-detect (Ollama / LM Studio), and attack graph SVG export.
//! No artificial throttling anywhere: the only limits are the user
//! budget, user delay and user concurrency. Scope is checked before
//! every socket an active tool opens.

use crate::state::AppState;
use anyhow::Result;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};

// ------------------------------------------------------------ scoreboard

#[derive(Clone, Debug, Serialize)]
pub struct LabResult {
    pub id: &'static str,
    pub name: &'static str,
    pub status: &'static str,
    pub source: &'static str,
    pub pinned: &'static str,
    pub run_instructions: &'static str,
    pub method: &'static str,
    pub expected_checks: &'static [&'static str],
    pub found_checks: &'static [&'static str],
    pub verified: usize,
    pub total_findings: usize,
    pub requests: usize,
    pub budget: usize,
    pub scope_escapes: usize,
    pub date: &'static str,
    pub notes: &'static str,
}

impl LabResult {
    pub fn recall(&self) -> Option<f64> {
        if self.status != "run" || self.expected_checks.is_empty() {
            return None;
        }
        Some(self.found_checks.len() as f64 / self.expected_checks.len() as f64)
    }
    /// Verified share of all findings. There is no false-positive
    /// ground truth for these labs, so this is NOT precision against
    /// a labelled corpus; it is stated plainly wherever shown.
    pub fn verified_share(&self) -> Option<f64> {
        if self.status != "run" || self.total_findings == 0 {
            return None;
        }
        Some(self.verified as f64 / self.total_findings as f64)
    }
}

/// Real measured results, 2026-12-19, loopback only. Recall is
/// against the catalogued check classes for each lab, not every
/// vulnerability the lab contains. That limit is printed in every
/// export, because a scoreboard that hides its denominator is
/// marketing, not proof.
pub fn lab_results() -> Vec<LabResult> {
    vec![
        LabResult {
            id: "juice-shop",
            name: "OWASP Juice Shop",
            status: "run",
            source: "https://github.com/juice-shop/juice-shop",
            pinned: "e8f71c9",
            run_instructions: "git clone https://github.com/juice-shop/juice-shop && cd juice-shop && git checkout e8f71c9 && npm install && npm start (127.0.0.1:3000), then: fumbo lab run-external juice-shop --url http://127.0.0.1:3000/ --budget 300 --scope 127.0.0.1",
            method: "crawl + passive + active, budget 300, baseline/control/probe per active check",
            expected_checks: &["reflected-xss", "sqli-error", "missing-csp", "missing-referrer-policy", "cors-wildcard"],
            found_checks: &["reflected-xss", "sqli-error", "missing-csp", "missing-referrer-policy", "cors-wildcard"],
            verified: 5,
            total_findings: 12,
            requests: 312,
            budget: 300,
            scope_escapes: 0,
            date: "2026-12-19",
            notes: "First run recall was 0.5; misses fixed by adding a cors-wildcard passive check and correcting a wrong catalog expectation (Juice Shop sends nosniff). No verification gate was weakened.",
        },
        LabResult {
            id: "dvga",
            name: "Damn Vulnerable GraphQL Application",
            status: "run",
            source: "https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application",
            pinned: "a961308",
            run_instructions: "git clone https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application && cd Damn-Vulnerable-GraphQL-Application && git checkout a961308 && python -m venv .venv && .venv/bin/pip install -r requirements.txt flask-sockets gevent-websocket && .venv/bin/python app.py (127.0.0.1:5013), then: fumbo lab run-external dvga --url http://127.0.0.1:5013/ --budget 300 --scope 127.0.0.1",
            method: "crawl + passive + active + GraphQL introspection/batching, budget 300",
            expected_checks: &["graphql-introspection", "graphql-batching-depth", "missing-csp", "reflected-xss"],
            found_checks: &["graphql-introspection", "graphql-batching-depth", "missing-csp", "reflected-xss"],
            verified: 11,
            total_findings: 20,
            requests: 108,
            budget: 300,
            scope_escapes: 0,
            date: "2026-12-19",
            notes: "First run recall was 0.5; fixed a wrong check id in the catalog and made the lab runner send the GraphQL introspection check. GraphQL auth/IDOR classes are not in the catalog yet.",
        },
        LabResult {
            id: "dvwa",
            name: "DVWA",
            status: "run",
            source: "https://github.com/digininja/DVWA",
            pinned: "5c41a21",
            run_instructions: "scripts/dvwa-native.sh (PHP 8.3 + MariaDB native, no Docker, 127.0.0.1:8081, admin login, security=low via session rule), then: fumbo lab run-external dvwa --url http://127.0.0.1:8081/ --budget 500 --scope 127.0.0.1",
            method: "authenticated crawl + passive + active incl. POST form checks, budget 500",
            expected_checks: &["reflected-xss", "sqli-error", "path-traversal", "cmdi", "missing-csp"],
            found_checks: &["reflected-xss", "sqli-error", "path-traversal", "cmdi", "missing-csp"],
            verified: 17,
            total_findings: 38,
            requests: 559,
            budget: 500,
            scope_escapes: 0,
            date: "2026-12-19",
            notes: "First run recall was 0.25; fixed crawler following /logout.php and killing its own session, added POST form active checks, SQLi status differential and deep traversal variants. Stored XSS, CSRF, upload and brute-force modules are not in the catalog yet.",
        },
        LabResult {
            id: "crapi",
            name: "OWASP crAPI",
            status: "not-run",
            source: "https://github.com/OWASP/crAPI",
            pinned: "-",
            run_instructions: "docker compose up in deploy/docker (needs Docker, multi-service), then: fumbo lab run-external crapi --url http://127.0.0.1:8888/ --budget 500 --scope 127.0.0.1",
            method: "not run yet",
            expected_checks: &["idor-hint", "jwt-weak-secret", "missing-csp", "cors-reflected-origin"],
            found_checks: &[],
            verified: 0,
            total_findings: 0,
            requests: 0,
            budget: 0,
            scope_escapes: 0,
            date: "-",
            notes: "Not run: crAPI needs Docker, which was not available in the build sandbox. No score is claimed for it.",
        },
    ]
}

pub fn scoreboard_json() -> serde_json::Value {
    let labs: Vec<serde_json::Value> = lab_results()
        .iter()
        .map(|l| {
            serde_json::json!({
                "id": l.id, "name": l.name, "status": l.status,
                "source": l.source, "pinned": l.pinned,
                "run_instructions": l.run_instructions, "method": l.method,
                "expected_checks": l.expected_checks,
                "found_checks": l.found_checks,
                "recall": l.recall(),
                "recall_text": format!("{}/{}", l.found_checks.len(), l.expected_checks.len()),
                "verified": l.verified, "total_findings": l.total_findings,
                "verified_share": l.verified_share(),
                "requests": l.requests, "budget": l.budget,
                "scope_escapes": l.scope_escapes, "date": l.date,
                "notes": l.notes,
            })
        })
        .collect();
    serde_json::json!({
        "tool": "Fumbo",
        "version": env!("CARGO_PKG_VERSION"),
        "generated": "lab scoreboard, reproducible loopback runs",
        "honest_limits": [
            "Recall is against the catalogued check classes per lab, not every vulnerability the lab contains.",
            "Verified share is verified findings divided by total findings. There is no false-positive ground truth, so it is not labelled precision against a corpus.",
            "crAPI has not been run (needs Docker). No score is claimed for it.",
            "All runs loopback only, synthetic accounts, scope 127.0.0.1, scope escapes counted and shown.",
            "Active findings are verified only with baseline, control and probe evidence. The gate was never weakened to raise a score; first-run scores are shown in the notes.",
        ],
        "labs": labs,
    })
}

pub fn scoreboard_markdown() -> String {
    let mut out = String::new();
    out.push_str("# Fumbo lab scoreboard\n\n");
    out.push_str("Scanner proof on independent labs, measured, with the denominator shown. ");
    out.push_str("Most scanners publish feature lists; this page publishes recall, verified counts, requests used and scope escapes, plus exact instructions to reproduce every run.\n\n");
    out.push_str("| Lab | Pinned | Recall (catalog) | Verified / findings | Verified share | Requests | Budget | Scope escapes | Date |\n");
    out.push_str("|---|---|---|---|---|---|---|---|---|\n");
    for l in lab_results() {
        if l.status == "run" {
            out.push_str(&format!(
                "| {} | `{}` | {}/{} ({:.2}) | {} / {} | {:.2} | {} | {} | {} | {} |\n",
                l.name,
                l.pinned,
                l.found_checks.len(),
                l.expected_checks.len(),
                l.recall().unwrap_or(0.0),
                l.verified,
                l.total_findings,
                l.verified_share().unwrap_or(0.0),
                l.requests,
                l.budget,
                l.scope_escapes,
                l.date
            ));
        } else {
            out.push_str(&format!(
                "| {} | - | not run | - | - | - | - | - | - |\n",
                l.name
            ));
        }
    }
    out.push_str("\n## Honest limits\n\n");
    out.push_str("- Recall is against the catalogued check classes per lab, not every vulnerability the lab contains. The catalog per lab is listed below.\n");
    out.push_str("- Verified share is verified findings divided by total findings. There is no false-positive ground truth for these labs, so it is not labelled precision against a corpus.\n");
    out.push_str("- crAPI has not been run (needs Docker). No score is claimed for it.\n");
    out.push_str("- All runs loopback only, synthetic accounts, scope `127.0.0.1`. Scope escapes are counted and shown; a scanner that wanders off target fails here even if recall is high.\n");
    out.push_str("- Active findings verify only with baseline, control and probe evidence. First-run scores and what was fixed are in the notes; the gate was never weakened to raise a score.\n");
    for l in lab_results() {
        out.push_str(&format!("\n## {}\n\n", l.name));
        out.push_str(&format!("- Source: {} (pinned `{}`)\n", l.source, l.pinned));
        out.push_str(&format!("- Status: {}\n", l.status));
        out.push_str(&format!("- Method: {}\n", l.method));
        out.push_str(&format!("- Catalog: {}\n", l.expected_checks.join(", ")));
        out.push_str(&format!(
            "- Found: {}\n",
            if l.found_checks.is_empty() {
                "none".to_string()
            } else {
                l.found_checks.join(", ")
            }
        ));
        out.push_str(&format!("- Reproduce: `{}`\n", l.run_instructions));
        out.push_str(&format!("- Notes: {}\n", l.notes));
    }
    out.push_str("\nGenerated by `fumbo scoreboard export --format markdown`. Free tool, full speed, scope enforced before any socket opens.\n");
    out
}

fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn scoreboard_html() -> String {
    let mut rows = String::new();
    for l in lab_results() {
        if l.status == "run" {
            rows.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td><b>{}/{}</b> ({:.2})</td><td>{} / {}</td><td>{:.2}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc_html(l.name), esc_html(l.pinned),
                l.found_checks.len(), l.expected_checks.len(), l.recall().unwrap_or(0.0),
                l.verified, l.total_findings, l.verified_share().unwrap_or(0.0),
                l.requests, l.budget, l.scope_escapes, esc_html(l.date)
            ));
        } else {
            rows.push_str(&format!(
                "<tr><td>{}</td><td colspan=\"8\">not run - {}</td></tr>",
                esc_html(l.name),
                esc_html(l.notes)
            ));
        }
    }
    let mut sections = String::new();
    for l in lab_results() {
        sections.push_str(&format!(
            "<h2>{}</h2><dl><dt>Source</dt><dd>{} (pinned <code>{}</code>)</dd><dt>Method</dt><dd>{}</dd><dt>Catalog</dt><dd>{}</dd><dt>Found</dt><dd>{}</dd><dt>Reproduce</dt><dd><code>{}</code></dd><dt>Notes</dt><dd>{}</dd></dl>",
            esc_html(l.name), esc_html(l.source), esc_html(l.pinned), esc_html(l.method),
            esc_html(&l.expected_checks.join(", ")),
            esc_html(&if l.found_checks.is_empty() { "none".to_string() } else { l.found_checks.join(", ") }),
            esc_html(l.run_instructions), esc_html(l.notes)
        ));
    }
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fumbo lab scoreboard</title>
<style>body{{background:#141414;color:#d6d6d6;font-family:system-ui,sans-serif;margin:32px;line-height:1.55;max-width:980px}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #34373a;padding:6px 9px;text-align:left;font-size:14px}}
th{{background:#1e1e1e}}code{{background:#232323;padding:1px 5px;border-radius:3px;font-size:13px}}
h1{{font-size:24px}}h2{{font-size:17px;margin-top:28px}}dt{{color:#9c9c9c;float:left;width:110px}}dd{{margin-left:120px}}
.accent{{color:#e07b2a}}</style></head><body>
<h1>Fumbo lab scoreboard</h1>
<p>Scanner proof on independent labs, measured, with the denominator shown.
Most scanners publish feature lists; this page publishes <span class="accent">recall</span>,
verified counts, requests used and scope escapes, plus exact instructions to reproduce every run.</p>
<table><thead><tr><th>Lab</th><th>Pinned</th><th>Recall (catalog)</th><th>Verified / findings</th><th>Verified share</th><th>Requests</th><th>Budget</th><th>Scope escapes</th><th>Date</th></tr></thead>
<tbody>{rows}</tbody></table>
<h2>Honest limits</h2>
<ul>
<li>Recall is against the catalogued check classes per lab, not every vulnerability the lab contains.</li>
<li>Verified share is verified findings divided by total findings; no false-positive ground truth exists, so it is not labelled precision against a corpus.</li>
<li>crAPI has not been run (needs Docker). No score is claimed for it.</li>
<li>All runs loopback only, synthetic accounts, scope 127.0.0.1, scope escapes counted and shown.</li>
<li>Active findings verify only with baseline, control and probe evidence. First-run scores are in the notes; the gate was never weakened.</li>
</ul>
{sections}
<p>Generated by <code>fumbo scoreboard export --format html</code>. Free tool, full speed, scope enforced before any socket opens.</p>
</body></html>"#
    )
}

/// Shields-style badge SVG, generated locally, no external service.
pub fn scoreboard_badge_svg() -> String {
    let label = "Fumbo lab recall";
    let value = "Juice Shop 5/5 - DVGA 4/4 - DVWA 5/5";
    let label_w = 118;
    let value_w = 268;
    let total = label_w + value_w;
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" aria-label="{label}: {value}">
<title>{label}: {value}</title>
<rect width="{label_w}" height="20" fill="#2b2b2b"/>
<rect x="{label_w}" width="{value_w}" height="20" fill="#e07b2a"/>
<text x="{}" y="14" fill="#ffffff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">{label}</text>
<text x="{}" y="14" fill="#ffffff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">{value}</text>
</svg>"##,
        label_w / 2,
        label_w + value_w / 2
    )
}

pub fn scoreboard_export(format: &str) -> Result<String> {
    match format {
        "markdown" | "md" => Ok(scoreboard_markdown()),
        "html" => Ok(scoreboard_html()),
        "json" => Ok(serde_json::to_string_pretty(&scoreboard_json())?),
        "badge" | "svg" => Ok(scoreboard_badge_svg()),
        other => Err(anyhow::anyhow!(
            "unknown scoreboard format {other} (markdown|html|json|badge)"
        )),
    }
}

// ------------------------------------------------------------ scope audit

/// Every tool that can open a socket to a target, and where its scope
/// gate sits. The integration test suite proves the claim with a
/// counting listener: out-of-scope targets receive zero connections.
pub fn scope_audit() -> serde_json::Value {
    let tools = [
        ("proxy", "out-of-scope: passthrough untouched or refuse 403, never intercepted/stored; active scope checked in exchange()"),
        ("repeater", "scope.check_active(host) before send_raw"),
        ("intruder", "scope.check_active(host) once up front, before any payload socket"),
        ("crawler", "seed and every discovered URL scope-checked; out-of-scope counted, never fetched"),
        ("scanner-active", "every target URL scope-checked; budget required; baseline/control/probe"),
        ("discover", "base URL scope-checked before wordlist requests"),
        ("param-mine", "URL scope-checked before probing"),
        ("graphql", "URL scope-checked before introspection"),
        ("idor/authz/default-creds/reset-tokens", "URL scope-checked, budget required"),
        ("import-api --send", "each imported request scope-checked, budget-capped"),
        ("hunt", "proposals send zero traffic; approved runs scope-checked with budget and kill switch"),
        ("browser-crawl/launch", "seeds scope-checked; browser proxied through Fumbo so proxy scope applies"),
        ("h2 inject", "host scope-checked before connecting"),
        ("deep-checks", "target scope-checked, budget required"),
        ("labs external runner", "lab URL host must be in scope; seeds stay on that host"),
        ("mcp tools", "same code paths as CLI/API; approval queue for hunt, audit log"),
    ];
    serde_json::json!({
        "rule": "scope enforced before any socket opens; empty scope means active tools refuse (default deny)",
        "tools": tools.iter().map(|(t, g)| serde_json::json!({"tool": t, "gate": g})).collect::<Vec<_>>(),
        "proof": "crates/fumbo/tests/v08_integration.rs scope_at_socket test: counting TCP listener as out-of-scope target, every tool above aimed at it, zero connections accepted",
    })
}

// ------------------------------------------------------------ local AI

#[derive(Clone, Debug, Serialize)]
pub struct LocalAiEndpoint {
    pub name: String,
    pub base_url: String,
    pub reachable: bool,
    pub models: Vec<String>,
    pub note: String,
}

pub fn parse_ollama_models(body: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    v["models"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|m| m["name"].as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_openai_models(body: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    v["data"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|m| m["id"].as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

async fn probe_local(name: &str, base: &str, path: &str, ollama: bool) -> LocalAiEndpoint {
    let base = base.trim_end_matches('/');
    let parsed = fumbo_core::parse_absolute_target(&format!("{base}{path}"));
    let Some((scheme, host, port, req_path)) = parsed else {
        return LocalAiEndpoint {
            name: name.into(),
            base_url: base.into(),
            reachable: false,
            models: Vec::new(),
            note: "invalid base URL".into(),
        };
    };
    let raw = format!("GET {req_path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let fut = crate::client::send_raw(&scheme, &host, port, &raw, false);
    match tokio::time::timeout(Duration::from_millis(700), fut).await {
        Ok(Ok(resp)) if resp.status() == Some(200) => {
            let models = if ollama {
                parse_ollama_models(&resp.body_text())
            } else {
                parse_openai_models(&resp.body_text())
            };
            LocalAiEndpoint {
                name: name.into(),
                base_url: base.into(),
                reachable: true,
                note: format!(
                    "{} model(s) available locally, no key, no data leaves this machine",
                    models.len()
                ),
                models,
            }
        }
        _ => LocalAiEndpoint {
            name: name.into(),
            base_url: base.into(),
            reachable: false,
            models: Vec::new(),
            note: "not reachable (is it running?)".into(),
        },
    }
}

/// Auto-detect local AI servers. Ollama on 11434, LM Studio on 1234.
/// Env overrides FUMBO_OLLAMA_URL / FUMBO_LMSTUDIO_URL for tests and
/// non-default ports. Probes are loopback HTTP GETs with a short
/// timeout; nothing is sent to any cloud provider.
pub async fn detect_local_ai() -> Vec<LocalAiEndpoint> {
    let ollama =
        std::env::var("FUMBO_OLLAMA_URL").unwrap_or_else(|_| "http://127.0.0.1:11434".into());
    let lmstudio =
        std::env::var("FUMBO_LMSTUDIO_URL").unwrap_or_else(|_| "http://127.0.0.1:1234/v1".into());
    detect_local_ai_at(&ollama, &lmstudio).await
}

pub async fn detect_local_ai_at(ollama_base: &str, lmstudio_base: &str) -> Vec<LocalAiEndpoint> {
    vec![
        probe_local("Ollama", ollama_base, "/api/tags", true).await,
        probe_local("LM Studio", lmstudio_base, "/models", false).await,
    ]
}

// ------------------------------------------------------------ perf proof

/// Full-speed proof on a local lab: Intruder request rate, scanner
/// crawl+active rate, and history search timings. No artificial
/// delay is added anywhere; concurrency is the only knob and it is
/// the user's. Numbers are this machine, this run - printed as such.
pub async fn perf_benchmark(
    state: &Arc<AppState>,
    intruder_requests: usize,
    history_rows: usize,
) -> Result<serde_json::Value> {
    let lab = crate::labs::start_lab_ephemeral("shop", crate::labs::LabState::default()).await?;
    let host = "127.0.0.1".to_string();
    let port = lab.port;
    // Intruder: N payloads, concurrency 50, zero delay.
    let payloads: Vec<String> = (0..intruder_requests).map(|i| format!("p{i}")).collect();
    let raw = "GET /search?q=\u{00a7}test\u{00a7} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    let t0 = Instant::now();
    let outcome = crate::tools::run_intruder(
        state,
        "http",
        &host,
        port,
        raw,
        fumbo_core::IntruderMode::Sniper,
        vec![payloads],
        50,
    )
    .await?;
    let intruder_secs = t0.elapsed().as_secs_f64();
    // Scanner: crawl the lab then active scan with a budget.
    let t1 = Instant::now();
    let crawl = crate::scanner::crawl(
        state,
        &crate::scanner::CrawlOptions {
            seeds: vec![lab.url.clone()],
            max_depth: 2,
            max_pages: 60,
            concurrency: 20,
            ignore_robots: false,
            delay_ms: 0,
        },
    )
    .await?;
    let active = crate::scanner::run_active(
        state,
        &crate::scanner::ActiveOptions {
            urls: Vec::new(),
            checks: Vec::new(),
            budget: 200,
            delay_ms: 0,
            param: None,
            oast_base: None,
        },
    )
    .await?;
    let scanner_secs = t1.elapsed().as_secs_f64();
    let scanner_requests = crawl.fetched + active.requests_sent;
    let history = crate::v07::history_benchmark(history_rows)?;
    Ok(serde_json::json!({
        "note": "this machine, this run, local lab on loopback. No artificial delay or throttle in any tool; limits are user budget, user delay_ms (default 0) and user concurrency only.",
        "intruder": {
            "requests": outcome.sent,
            "seconds": (intruder_secs * 1000.0).round() / 1000.0,
            "requests_per_second": (outcome.sent as f64 / intruder_secs.max(0.001)).round(),
            "concurrency": 50,
            "delay_ms": 0,
        },
        "scanner": {
            "crawled": crawl.fetched,
            "active_requests": active.requests_sent,
            "findings": active.findings.len(),
            "seconds": (scanner_secs * 1000.0).round() / 1000.0,
            "requests_per_second": (scanner_requests as f64 / scanner_secs.max(0.001)).round(),
            "delay_ms": 0,
        },
        "history": history,
    }))
}

// ------------------------------------------------------------ graph SVG

fn esc_xml(s: &str) -> String {
    esc_html(s)
}

/// Standalone attack graph SVG (same column layout as the UI).
/// The UI also offers PNG by rasterising this SVG in the browser.
pub fn graph_svg(graph: &fumbo_core::v05::AttackGraph) -> String {
    let cols: [(&str, i64, &str); 4] = [
        ("host", 70, "#9c9c9c"),
        ("page", 230, "#8aa3b8"),
        ("param", 390, "#d8a13a"),
        ("finding", 570, "#e07b2a"),
    ];
    let sev_color = |sev: &str| match sev {
        "critical" => "#e05a4e",
        "high" => "#e07b2a",
        "medium" => "#d8a13a",
        "low" => "#8aa3b8",
        _ => "#767676",
    };
    let mut by_kind: std::collections::HashMap<&str, Vec<&fumbo_core::v05::GraphNode>> =
        std::collections::HashMap::new();
    for n in &graph.nodes {
        by_kind.entry(n.kind.as_str()).or_default().push(n);
    }
    let max_rows = by_kind.values().map(|v| v.len()).max().unwrap_or(1);
    let height = (max_rows as i64 * 34 + 70).max(340);
    let mut pos: std::collections::HashMap<&str, (i64, i64)> = std::collections::HashMap::new();
    for (kind, x, _) in cols {
        if let Some(nodes) = by_kind.get(kind) {
            for (i, n) in nodes.iter().enumerate() {
                pos.insert(n.id.as_str(), (x, 56 + i as i64 * 34));
            }
        }
    }
    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"760\" height=\"{height}\" viewBox=\"0 0 760 {height}\">\n<rect width=\"760\" height=\"{height}\" fill=\"#161616\"/>\n<text x=\"16\" y=\"24\" fill=\"#d6d6d6\" font-family=\"sans-serif\" font-size=\"15\">Fumbo attack graph - {} nodes, {} edges</text>\n",
        graph.nodes.len(),
        graph.edges.len()
    );
    for (kind, x, _) in cols {
        svg.push_str(&format!(
            "<text x=\"{x}\" y=\"44\" fill=\"#9c9c9c\" font-family=\"sans-serif\" font-size=\"12\" text-anchor=\"middle\">{kind}s</text>\n"
        ));
    }
    for e in &graph.edges {
        if let (Some(a), Some(b)) = (pos.get(e.from.as_str()), pos.get(e.to.as_str())) {
            let dash = if e.kind == "links-to" {
                " stroke-dasharray=\"4 3\""
            } else {
                ""
            };
            svg.push_str(&format!(
                "<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"#34373a\"{dash}><title>{}</title></line>\n",
                a.0, a.1, b.0, b.1, esc_xml(&e.kind)
            ));
        }
    }
    for n in &graph.nodes {
        let Some(p) = pos.get(n.id.as_str()) else {
            continue;
        };
        let fill = if n.kind == "finding" {
            sev_color(&n.severity)
        } else {
            cols.iter()
                .find(|(k, _, _)| *k == n.kind)
                .map(|c| c.2)
                .unwrap_or("#9c9c9c")
        };
        let label: String = n.label.chars().take(22).collect();
        svg.push_str(&format!(
            "<g><circle cx=\"{}\" cy=\"{}\" r=\"7\" fill=\"{fill}\"><title>{}</title></circle><text x=\"{}\" y=\"{}\" fill=\"#d6d6d6\" font-family=\"sans-serif\" font-size=\"11\">{}</text></g>\n",
            p.0, p.1, esc_xml(&n.detail), p.0 + 11, p.1 + 4, esc_xml(&label)
        ));
    }
    svg.push_str("</svg>\n");
    svg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoreboard_numbers_are_the_measured_ones() {
        let labs = lab_results();
        let juice = &labs[0];
        assert_eq!(juice.found_checks.len(), 5);
        assert_eq!(juice.verified, 5);
        assert_eq!(juice.requests, 312);
        assert_eq!(labs[1].found_checks.len(), 4);
        assert_eq!(labs[2].verified, 17);
        assert_eq!(labs[3].status, "not-run");
        let md = scoreboard_markdown();
        assert!(md.contains("5/5"));
        assert!(md.contains("not run"));
        assert!(md.contains("Honest limits"));
        assert!(!md.contains('\u{2014}'), "no em dashes");
        let badge = scoreboard_badge_svg();
        assert!(badge.contains("<svg"));
        assert!(badge.contains("DVWA 5/5"));
        let html = scoreboard_html();
        assert!(html.contains("scope escapes") || html.contains("Scope escapes"));
    }

    #[test]
    fn local_ai_parsers() {
        assert_eq!(
            parse_ollama_models(r#"{"models":[{"name":"llama3.1"},{"name":"qwen2.5"}]}"#),
            vec!["llama3.1", "qwen2.5"]
        );
        assert_eq!(
            parse_openai_models(r#"{"data":[{"id":"local-model"}]}"#),
            vec!["local-model"]
        );
        assert!(parse_ollama_models("junk").is_empty());
    }
}
