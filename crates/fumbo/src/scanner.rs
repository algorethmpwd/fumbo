//! Phase 2 scanner engine: crawler, passive checks runner, first active
//! checks with negative controls, content discovery, and authenticated
//! session handling. Every send is scope-checked before any socket opens,
//! rate-limited, and recorded in history.

use crate::client;
use crate::state::AppState;
use anyhow::{anyhow, Result};
use fumbo_core::findings::{is_soft404, passive_checks, soft404_signature, Finding, NewFinding};
use fumbo_core::web::{
    extract_html, extract_js_endpoints, parse_robots, parse_sitemap, title_of, Robots, Url,
};
use fumbo_core::HistoryFilter;
use serde::Serialize;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize)]
pub struct FetchResult {
    pub history_id: i64,
    pub status: Option<u16>,
    pub final_url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub duration_ms: i64,
}

impl FetchResult {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Fetch one URL through the scope gate, cookie jar and history.
/// Redirects are followed up to `follow_redirects` hops, each hop
/// scope-checked and recorded.
#[allow(clippy::too_many_arguments)]
pub async fn fetch(
    state: &Arc<AppState>,
    method: &str,
    url: &Url,
    body: Option<&str>,
    content_type: Option<&str>,
    source: &str,
    follow_redirects: usize,
) -> Result<FetchResult> {
    fetch_custom(
        state,
        method,
        url,
        body,
        content_type,
        source,
        follow_redirects,
        &[],
    )
    .await
}

/// Fetch with extra/overriding headers (Host, Origin, Cookie, ...).
/// Scope is still checked before any socket opens, on every hop.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_custom(
    state: &Arc<AppState>,
    method: &str,
    url: &Url,
    body: Option<&str>,
    content_type: Option<&str>,
    source: &str,
    follow_redirects: usize,
    extra_headers: &[(String, String)],
) -> Result<FetchResult> {
    // Boxed: the fetch future grew with session rules; keep callers'
    // stack frames small.
    Box::pin(fetch_custom_inner(
        state,
        method,
        url,
        body,
        content_type,
        source,
        follow_redirects,
        extra_headers,
    ))
    .await
}

#[allow(clippy::too_many_arguments)]
async fn fetch_custom_inner(
    state: &Arc<AppState>,
    method: &str,
    url: &Url,
    body: Option<&str>,
    content_type: Option<&str>,
    source: &str,
    follow_redirects: usize,
    extra_headers: &[(String, String)],
) -> Result<FetchResult> {
    let mut current = url.clone();
    let mut current_method = method.to_uppercase();
    let mut current_body = body.map(|b| b.to_string());
    for hop in 0..=follow_redirects {
        state.scope().check_active(&current.host)?;
        let cookie = state.store.lock().unwrap().cookie_header(
            &current.scheme,
            &current.host,
            &current.path,
        )?;
        let host_override = extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone());
        let mut raw = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Fumbo/0.1\r\nAccept: */*\r\n",
            current_method,
            current.path_and_query(),
            host_override.unwrap_or_else(|| current.authority())
        );
        let cookie_override = extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cookie"));
        if let Some(cookie) = cookie {
            if !cookie_override {
                raw.push_str(&format!("Cookie: {cookie}\r\n"));
            }
        }
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("host") {
                continue;
            }
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        // Session token rules: apply extracted tokens (for example a
        // Bearer token from a login response) unless the caller set
        // that header explicitly.
        {
            let store = state.store.lock().unwrap();
            if let Ok(rules) = store.token_rules() {
                for rule in rules {
                    if extra_headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case(&rule.header_name))
                    {
                        continue;
                    }
                    if let Ok(Some(value)) = store.token_value(&rule.name) {
                        let (name, header_value) =
                            fumbo_core::phase4::apply_token_template(&rule, &value);
                        raw.push_str(&format!("{name}: {header_value}\r\n"));
                    }
                }
            }
        }
        // Session handling rule chains (v0.6): ordered per-tool rules
        // can set/remove headers and merge cookies. Tool name comes
        // from the traffic source (scanner-active, crawler, hunt...).
        {
            let tool = if source.starts_with("scanner") {
                "scanner"
            } else if source.starts_with("crawl") {
                "crawler"
            } else if source.starts_with("hunt") {
                "hunt"
            } else {
                source
            };
            let rules = state
                .store
                .lock()
                .unwrap()
                .session_rules()
                .unwrap_or_default();
            if !rules.is_empty() {
                if let Ok(mut msg) = fumbo_core::parse_raw_message(raw.as_bytes()) {
                    msg.headers = fumbo_core::v06::apply_session_rules(&msg.headers, &rules, tool);
                    msg.body = Vec::new();
                    raw = String::from_utf8_lossy(&msg.to_bytes())
                        .trim_end_matches("\r\n\r\n")
                        .to_string()
                        + "\r\n";
                }
            }
        }
        if let Some(b) = &current_body {
            raw.push_str(&format!(
                "Content-Type: {}\r\nContent-Length: {}\r\n",
                content_type.unwrap_or("application/x-www-form-urlencoded"),
                b.len()
            ));
        }
        raw.push_str("\r\n");
        if let Some(b) = &current_body {
            raw.push_str(b);
        }
        let started = Instant::now();
        let resp = client::send_raw(
            &current.scheme,
            &current.host,
            current.port,
            &raw,
            state.insecure_upstream,
        )
        .await?;
        let duration_ms = started.elapsed().as_millis() as i64;
        let req = fumbo_core::parse_raw_message(raw.as_bytes())?;
        let set_cookies: Vec<String> = resp
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.clone())
            .collect();
        let history_id = {
            let store = state.store.lock().unwrap();
            let _ = store.store_cookies(&current.host, &set_cookies);
            // Token extraction rules learn from every response.
            if let Ok(rules) = store.token_rules() {
                for rule in &rules {
                    if let Some(value) = fumbo_core::phase4::extract_token(
                        rule,
                        &resp.head_text(),
                        &resp.body_text(),
                    ) {
                        let _ = store.token_value_set(&rule.name, &value);
                    }
                }
            }
            let id = store.add_history(
                source,
                &current.scheme,
                &current.host,
                current.port,
                &req,
                Some(&resp),
                duration_ms,
                "",
            )?;
            // Discovery probes only become endpoints when found, so
            // soft-404 guesses do not pollute the site map.
            if source != "discovery" {
                let _ = store.upsert_endpoint(
                    &current.scheme,
                    &current.host,
                    current.port,
                    &current.path,
                    &current_method,
                    &current.param_names(),
                    resp.status(),
                    true,
                    source,
                );
            }
            id
        };
        let status = resp.status();
        let location = resp.header("location").map(|s| s.to_string());
        let result = FetchResult {
            history_id,
            status,
            final_url: current.to_url_string(),
            headers: resp.headers.clone(),
            body: resp.body_text(),
            duration_ms,
        };
        let is_redirect = matches!(status, Some(301 | 302 | 303 | 307 | 308));
        if is_redirect && hop < follow_redirects {
            if let Some(location) = location {
                if let Some(next) = current.resolve(&location) {
                    if matches!(status, Some(301..=303)) {
                        current_method = "GET".to_string();
                        current_body = None;
                    }
                    current = next;
                    continue;
                }
            }
        }
        return Ok(result);
    }
    Err(anyhow!("too many redirects"))
}

// ---------------------------------------------------------------- session

/// Replay the recorded login macro (history ids, in order), refreshing the
/// cookie jar from each response. Returns requests sent.
pub async fn session_login(state: &Arc<AppState>) -> Result<usize> {
    let config = state.store.lock().unwrap().session_config()?;
    if config.login_history_ids.is_empty() {
        return Err(anyhow!(
            "no login macro configured. Set one with: fumbo session set --login-ids <ids> --check-url <url> --expect <text>"
        ));
    }
    let mut sent = 0;
    for id in &config.login_history_ids {
        let entry = state
            .store
            .lock()
            .unwrap()
            .history_one(*id)?
            .ok_or_else(|| anyhow!("login macro history id {id} not found"))?;
        state.scope().check_active(&entry.host)?;
        let mut req = fumbo_core::parse_raw_message(
            format!("{}\n{}", entry.req_head, entry.req_body).as_bytes(),
        )?;
        // Refresh cookies from the jar so multi-step logins chain correctly.
        if let Some(cookie) =
            state
                .store
                .lock()
                .unwrap()
                .cookie_header(&entry.scheme, &entry.host, &entry.path)?
        {
            req.set_header("Cookie", &cookie);
        }
        let raw = format!("{}\n{}", req.head_text(), req.body_text());
        let started = Instant::now();
        let resp = client::send_raw(
            &entry.scheme,
            &entry.host,
            entry.port,
            &raw,
            state.insecure_upstream,
        )
        .await?;
        let duration_ms = started.elapsed().as_millis() as i64;
        let set_cookies: Vec<String> = resp
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.clone())
            .collect();
        let store = state.store.lock().unwrap();
        let _ = store.store_cookies(&entry.host, &set_cookies);
        store.add_history(
            "session",
            &entry.scheme,
            &entry.host,
            entry.port,
            &req,
            Some(&resp),
            duration_ms,
            "login macro",
        )?;
        sent += 1;
    }
    Ok(sent)
}

/// True when the session check URL returns the expected text.
pub async fn session_check(state: &Arc<AppState>) -> Result<bool> {
    let config = state.store.lock().unwrap().session_config()?;
    if config.check_url.is_empty() {
        return Err(anyhow!("no session check URL configured"));
    }
    let url = Url::parse(&config.check_url)?;
    let result = fetch(state, "GET", &url, None, None, "session", 3).await?;
    Ok(result.body.contains(&config.expected_text))
}

/// Ensure an authenticated session before scanning: check, and re-login
/// once if the check fails. No-op when no session is configured.
pub async fn ensure_session(state: &Arc<AppState>) -> Result<bool> {
    let config = state.store.lock().unwrap().session_config()?;
    if config.login_history_ids.is_empty() && config.check_url.is_empty() {
        return Ok(true);
    }
    if !config.check_url.is_empty() && session_check(state).await.unwrap_or(false) {
        return Ok(true);
    }
    if config.login_history_ids.is_empty() {
        return Ok(false);
    }
    session_login(state).await?;
    if config.check_url.is_empty() {
        return Ok(true);
    }
    session_check(state).await
}

// ---------------------------------------------------------------- crawler

#[derive(Clone, Debug)]
pub struct CrawlOptions {
    pub seeds: Vec<String>,
    pub max_depth: usize,
    pub max_pages: usize,
    pub concurrency: usize,
    pub ignore_robots: bool,
    pub delay_ms: u64,
}

impl Default for CrawlOptions {
    fn default() -> Self {
        CrawlOptions {
            seeds: Vec::new(),
            max_depth: 3,
            max_pages: 200,
            concurrency: 5,
            ignore_robots: false,
            delay_ms: 0,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CrawlOutcome {
    pub fetched: usize,
    pub discovered: usize,
    pub out_of_scope_skipped: usize,
    pub destructive_skipped: usize,
    pub urls: Vec<String>,
    pub errors: Vec<String>,
}

/// Session-ending or destructive GET paths a crawler must never follow
/// on its own: following /logout.php kills the authenticated session
/// mid-scan (proven on DVWA, recall collapsed to passive-only), and
/// delete/reset links change state. Explicit user seeds are still
/// honoured; only discovered links are guarded.
pub fn is_destructive_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    let last = lower.rsplit('/').next().unwrap_or("");
    let stem = last.split('.').next().unwrap_or(last);
    matches!(
        stem,
        "logout"
            | "log-out"
            | "signout"
            | "sign-out"
            | "delete"
            | "remove"
            | "destroy"
            | "reset"
            | "drop"
            | "wipe"
    ) || lower.contains("/logout")
        || lower.contains("/signout")
}

pub async fn crawl(state: &Arc<AppState>, options: &CrawlOptions) -> Result<CrawlOutcome> {
    Box::pin(crawl_inner(state, options)).await
}

async fn crawl_inner(state: &Arc<AppState>, options: &CrawlOptions) -> Result<CrawlOutcome> {
    if options.seeds.is_empty() {
        return Err(anyhow!("crawl needs at least one seed URL"));
    }
    let mut seeds = Vec::new();
    for seed in &options.seeds {
        // Accept bare hosts like example.com, assume https.
        let normalized = if seed.contains("://") {
            seed.clone()
        } else {
            format!("https://{seed}")
        };
        let url = Url::parse(&normalized)?;
        // Hard scope gate for every seed before any socket opens.
        state.scope().check_active(&url.host)?;
        seeds.push(url);
    }
    let _ = ensure_session(state).await;

    let mut outcome = CrawlOutcome::default();
    let mut queue: VecDeque<(Url, usize)> = VecDeque::new();
    let mut queued: HashSet<String> = HashSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut robots_by_origin: std::collections::HashMap<String, Robots> =
        std::collections::HashMap::new();

    let enqueue = |url: Url,
                   depth: usize,
                   queue: &mut VecDeque<(Url, usize)>,
                   queued: &mut HashSet<String>| {
        if queued.insert(url.normalized_key()) {
            queue.push_back((url, depth));
        }
    };
    for seed in &seeds {
        enqueue(seed.clone(), 0, &mut queue, &mut queued);
    }

    // robots.txt and sitemap.xml per seed origin.
    let mut origins: Vec<Url> = Vec::new();
    for seed in &seeds {
        if !origins.iter().any(|o: &Url| o.origin() == seed.origin()) {
            origins.push(seed.clone());
        }
    }
    for origin in &origins {
        if outcome.fetched >= options.max_pages {
            break;
        }
        if let Some(robots_url) = origin.resolve("/robots.txt") {
            if let Ok(result) = fetch(state, "GET", &robots_url, None, None, "crawler", 2).await {
                outcome.fetched += 1;
                if result.status == Some(200) {
                    let robots = parse_robots(&result.body);
                    for sitemap in &robots.sitemaps {
                        if let Ok(sm_url) = Url::parse(sitemap) {
                            if state.scope().allows(&sm_url.host) {
                                enqueue(sm_url, 0, &mut queue, &mut queued);
                            }
                        }
                    }
                    robots_by_origin.insert(origin.origin(), robots);
                }
            }
        }
        if let Some(sitemap_url) = origin.resolve("/sitemap.xml") {
            enqueue(sitemap_url, 0, &mut queue, &mut queued);
        }
    }

    while !queue.is_empty() && outcome.fetched < options.max_pages {
        // Take one BFS batch.
        let mut batch: Vec<(Url, usize)> = Vec::new();
        while batch.len() < options.concurrency.clamp(1, 50) && !queue.is_empty() {
            let (url, depth) = queue.pop_front().unwrap();
            if depth > options.max_depth {
                continue;
            }
            if !visited.insert(url.normalized_key()) {
                continue;
            }
            if !options.ignore_robots {
                if let Some(robots) = robots_by_origin.get(&url.origin()) {
                    if !robots.allows_path(&url.path) {
                        continue;
                    }
                }
            }
            batch.push((url, depth));
            if outcome.fetched + batch.len() >= options.max_pages {
                break;
            }
        }
        if batch.is_empty() {
            continue;
        }
        if options.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(options.delay_ms)).await;
        }
        let mut handles = Vec::new();
        for (url, depth) in batch {
            let state = state.clone();
            handles.push(tokio::spawn(async move {
                let result = fetch(&state, "GET", &url, None, None, "crawler", 5).await;
                (url, depth, result)
            }));
        }
        for handle in handles {
            let (url, depth, result) = match handle.await {
                Ok(v) => v,
                Err(e) => {
                    outcome.errors.push(format!("crawl task failed: {e}"));
                    continue;
                }
            };
            outcome.fetched += 1;
            let result = match result {
                Ok(r) => r,
                Err(e) => {
                    outcome
                        .errors
                        .push(format!("{}: {e:#}", url.to_url_string()));
                    continue;
                }
            };
            outcome.urls.push(result.final_url.clone());
            let final_url = Url::parse(&result.final_url).unwrap_or_else(|_| url.clone());
            let content_type = result.header("content-type").unwrap_or("").to_lowercase();
            let is_sitemap = final_url.path.ends_with("sitemap.xml")
                || result.body.contains("<urlset")
                || result.body.contains("<sitemapindex");
            let mut discovered_urls: Vec<Url> = Vec::new();
            if is_sitemap {
                for loc in parse_sitemap(&result.body) {
                    if let Ok(u) = Url::parse(&loc) {
                        discovered_urls.push(u);
                    }
                }
            } else if content_type.contains("javascript") || final_url.path.ends_with(".js") {
                discovered_urls.extend(extract_js_endpoints(&result.body, &final_url));
            } else if content_type.contains("html")
                || result.body.contains("<html")
                || result.body.contains("<a ")
            {
                let extracted = extract_html(&result.body, &final_url);
                discovered_urls.extend(extracted.links);
                discovered_urls.extend(extracted.scripts);
                discovered_urls.extend(extracted.js_endpoints);
                // Forms go into the inventory; Fumbo does not submit them
                // during a crawl. GET form actions are crawled.
                for form in &extracted.forms {
                    if let Ok(action) = Url::parse(&form.action) {
                        let in_scope = state.scope().allows(&action.host);
                        let _ = state.store.lock().unwrap().upsert_endpoint(
                            &action.scheme,
                            &action.host,
                            action.port,
                            &action.path,
                            &form.method,
                            &form.fields,
                            None,
                            in_scope,
                            "form",
                        );
                        if form.method == "GET" {
                            discovered_urls.push(action);
                        }
                    }
                }
            }
            for discovered in discovered_urls {
                outcome.discovered += 1;
                if is_destructive_path(&discovered.path) {
                    outcome.destructive_skipped += 1;
                    continue;
                }
                if !state.scope().allows(&discovered.host) {
                    outcome.out_of_scope_skipped += 1;
                    let _ = state.store.lock().unwrap().upsert_endpoint(
                        &discovered.scheme,
                        &discovered.host,
                        discovered.port,
                        &discovered.path,
                        "GET",
                        &discovered.param_names(),
                        None,
                        false,
                        "crawler",
                    );
                    continue;
                }
                if depth < options.max_depth {
                    enqueue(discovered, depth + 1, &mut queue, &mut queued);
                }
            }
        }
    }
    let _ = state
        .store
        .lock()
        .unwrap()
        .sync_endpoints_from_history(&state.scope());
    Ok(outcome)
}

// ---------------------------------------------------------------- passive

#[derive(Clone, Debug, Default, Serialize)]
pub struct PassiveOutcome {
    pub scanned: usize,
    pub new_findings: usize,
    pub total_findings: i64,
}

pub fn run_passive(state: &Arc<AppState>, limit: i64) -> Result<PassiveOutcome> {
    let entries = state.store.lock().unwrap().history(&HistoryFilter {
        limit: Some(limit.clamp(1, 5000)),
        ..Default::default()
    })?;
    let mut new_findings = 0;
    for entry in &entries {
        let mut entry_findings = passive_checks(entry);
        if let Some(f) = fumbo_core::phase3::dom_finding(entry) {
            entry_findings.push(f);
        }
        for token in fumbo_core::phase3::find_jwts(&format!(
            "{}\n{}\n{}",
            entry.req_head, entry.req_body, entry.resp_body
        )) {
            if let Ok(issues) = fumbo_core::phase3::jwt_checks(&token, &[]) {
                for issue in issues {
                    entry_findings.push(NewFinding {
                        check_id: issue.check_id,
                        title: issue.title,
                        severity: issue.severity,
                        confidence: "firm".into(),
                        host: entry.host.clone(),
                        path: entry.path.clone(),
                        param: String::new(),
                        evidence: issue.evidence,
                        cwe: "CWE-347".into(),
                        remediation:
                            "Use strong random signing keys, short expiry, and reject alg none."
                                .into(),
                        history_id: entry.id,
                        source: "passive".into(),
                    });
                }
            }
        }
        for finding in entry_findings {
            let (_, created) = state.store.lock().unwrap().upsert_finding(&finding)?;
            if created {
                new_findings += 1;
            }
        }
    }
    let _ = state
        .store
        .lock()
        .unwrap()
        .sync_endpoints_from_history(&state.scope());
    Ok(PassiveOutcome {
        scanned: entries.len(),
        new_findings,
        total_findings: state.store.lock().unwrap().findings_count()?,
    })
}

// ---------------------------------------------------------------- active

#[derive(Clone, Debug)]
pub struct ActiveOptions {
    /// Explicit target URLs. Empty means: use crawl/history inventory.
    pub urls: Vec<String>,
    /// xss, sqli, redirect, traversal. Empty means all.
    pub checks: Vec<String>,
    pub budget: usize,
    pub delay_ms: u64,
    /// Only test this parameter name when set.
    pub param: Option<String>,
    /// OAST base URL for SSRF/XXE callbacks, e.g. http://127.0.0.1:18080
    pub oast_base: Option<String>,
}

impl Default for ActiveOptions {
    fn default() -> Self {
        ActiveOptions {
            urls: Vec::new(),
            checks: Vec::new(),
            budget: 100,
            delay_ms: 0,
            param: None,
            oast_base: None,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ActiveOutcome {
    pub requests_sent: usize,
    pub tested: Vec<String>,
    pub findings: Vec<Finding>,
    pub skipped: Vec<String>,
}

fn marker() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}", t % 0xffff_ffff)
}

fn sql_error_in(body: &str) -> Option<String> {
    let patterns = [
        r"(?i)you have an error in your sql syntax",
        r"(?i)mysql_fetch|mysql_num_rows|mysqli?_",
        r"(?i)ora-\d{5}",
        r"(?i)postgresql.*(error|syntax)|pg_query",
        r"(?i)sqlite3?\.operationalerror|sqlite.*syntax error",
        r"(?i)microsoft ole db|odbc.*driver|unclosed quotation mark",
        r"(?i)syntax error at or near",
        r"(?i)quoted string not properly terminated",
    ];
    for pat in patterns {
        if let Ok(re) = regex::Regex::new(pat) {
            if let Some(m) = re.find(body) {
                return Some(body[m.start()..(m.start() + 100).min(body.len())].replace('\n', " "));
            }
        }
    }
    None
}

struct Target {
    url: Url,
    param: String,
    original: String,
}

fn collect_targets(state: &Arc<AppState>, options: &ActiveOptions) -> Result<Vec<Target>> {
    let mut targets: Vec<Target> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |url: Url, targets: &mut Vec<Target>| {
        for (name, value) in url.query_params() {
            if let Some(only) = &options.param {
                if &name != only {
                    continue;
                }
            }
            let key = format!("{}|{}|{}", url.host, url.path, name);
            if seen.insert(key) {
                targets.push(Target {
                    url: url.clone(),
                    param: name,
                    original: value,
                });
            }
        }
    };
    if !options.urls.is_empty() {
        for raw in &options.urls {
            let url = Url::parse(raw)?;
            state.scope().check_active(&url.host)?;
            if url.query_params().is_empty() {
                return Err(anyhow!(
                    "active target {raw} has no query parameters to test"
                ));
            }
            push(url, &mut targets);
        }
        return Ok(targets);
    }
    // Inventory: history URLs with query parameters, in scope only.
    let entries = state.store.lock().unwrap().history(&HistoryFilter {
        limit: Some(5000),
        ..Default::default()
    })?;
    for entry in entries {
        if !state.scope().allows(&entry.host) {
            continue;
        }
        let authority = if (entry.scheme == "https" && entry.port == 443)
            || (entry.scheme == "http" && entry.port == 80)
        {
            entry.host.clone()
        } else {
            format!("{}:{}", entry.host, entry.port)
        };
        if let Ok(url) = Url::parse(&format!("{}://{}{}", entry.scheme, authority, entry.path)) {
            if !url.query_params().is_empty() {
                push(url, &mut targets);
            }
        }
    }
    Ok(targets)
}

const REDIRECT_PARAMS: &[&str] = &[
    "redirect",
    "url",
    "next",
    "return",
    "returnurl",
    "callback",
    "dest",
    "destination",
    "goto",
    "target",
    "continue",
    "redir",
];
const FILE_PARAMS: &[&str] = &[
    "file", "filename", "path", "page", "template", "include", "doc", "document", "name", "load",
    "view", "download", "image", "img",
];

/// First active checks. Every check sends baseline, control and probe, and
/// only reports when the probe behaves as the bug predicts and the control
/// does not. Scope-gated, budget-capped, rate-limited.
pub async fn run_active(state: &Arc<AppState>, options: &ActiveOptions) -> Result<ActiveOutcome> {
    let outcome = Box::pin(run_active_inner(state, options)).await?;
    // Scanner brain: record confirmed findings and clean checks.
    // Learning reorders future plans only; it never suppresses.
    {
        let store = state.store.lock().unwrap();
        for finding in &outcome.findings {
            let entries = store
                .history(&HistoryFilter {
                    host: Some(finding.host.clone()),
                    limit: Some(100),
                    ..Default::default()
                })
                .unwrap_or_default();
            let fp = fumbo_core::v05::tech_fingerprint(&entries, &finding.host);
            let _ = store.brain_record(
                &finding.check_id,
                &finding.host,
                &fp,
                "confirmed",
                finding.id,
            );
        }
        let hosts: Vec<String> = {
            let mut seen = std::collections::HashSet::new();
            outcome
                .tested
                .iter()
                .filter_map(|t| t.split_whitespace().nth(1).map(|u| u.to_string()))
                .filter_map(|u| Url::parse(&u).ok().map(|url| url.host))
                .filter(|h| seen.insert(h.clone()))
                .collect()
        };
        for check in &options.checks {
            let ids = fumbo_core::v05::finding_ids_for_check(check);
            let hit = outcome.findings.iter().any(|f| ids.contains(&f.check_id));
            if !hit {
                for host in &hosts {
                    let _ = store.brain_record(check, host, "unknown", "no_finding", 0);
                }
            }
        }
    }
    Ok(outcome)
}

async fn run_active_inner(state: &Arc<AppState>, options: &ActiveOptions) -> Result<ActiveOutcome> {
    if options.budget == 0 {
        return Err(anyhow!("active scan needs a request budget above zero"));
    }
    if state.scope().is_empty() {
        return Err(anyhow!(
            "scope is empty: active scan refuses to send. Set scope first"
        ));
    }
    let checks: Vec<String> = if options.checks.is_empty() {
        vec![
            "xss".into(),
            "sqli".into(),
            "redirect".into(),
            "traversal".into(),
            "sqli-bool".into(),
            "sqli-time".into(),
            "ssti".into(),
            "cmdi".into(),
            "ldap".into(),
            "xpath".into(),
            "crlf".into(),
            "cors".into(),
            "host-header".into(),
            "cache".into(),
            "ssrf".into(),
            "xxe".into(),
            "deserialization".into(),
            "smuggling".into(),
            "race".into(),
            "stored-xss".into(),
            "auth-bypass".into(),
            "prototype-pollution".into(),
            "graphql-batch".into(),
            "hpp".into(),
            "second-order".into(),
        ]
    } else {
        options.checks.iter().map(|c| c.to_lowercase()).collect()
    };
    let _ = ensure_session(state).await;
    let targets = collect_targets(state, options)?;
    let mut outcome = ActiveOutcome::default();
    // POST form fields first with a reserved slice: GET-only scanning
    // missed DVWA command injection (POST exec form), and running
    // forms last starved them of budget entirely.
    {
        let form_budget = (options.budget / 4).clamp(0, 60);
        if form_budget >= 3 {
            match Box::pin(crate::scanner3::run_form_checks(state, form_budget)).await {
                Ok((sent, form_findings)) => {
                    outcome.requests_sent += sent;
                    if sent > 0 {
                        outcome.tested.push(format!("post-forms sent {sent}"));
                    }
                    for finding in form_findings {
                        let (id, _) = state.store.lock().unwrap().upsert_finding(&finding)?;
                        if let Some(stored) = state.store.lock().unwrap().finding_one(id)? {
                            outcome.findings.push(stored);
                        }
                    }
                }
                Err(e) => outcome.skipped.push(format!("post-forms: {e:#}")),
            }
        }
    }
    if targets.is_empty() {
        outcome.skipped.push(
            "no in-scope URLs with query parameters. Crawl first or pass explicit URLs".into(),
        );
        return Ok(outcome);
    }

    // Variant jobs run after every first-payload check, so WAF/context
    // variants never starve other check classes of budget.
    let mut variant_jobs: Vec<(String, Url, String, String, String, i64)> = Vec::new();
    // Reserve budget for the variant pass: first-payload checks alone
    // ate the whole DVWA budget, so deep traversal variants never ran.
    let first_pass_cap = if options.budget > 150 {
        options.budget - 40
    } else {
        options.budget
    };
    'first_pass: for check in &checks {
        for target in &targets {
            crate::v07::scan_gate(state).await?;
            let lparam = target.param.to_lowercase();
            if check == "ssrf" && options.oast_base.is_none() {
                continue;
            }
            // Relevance gating keeps budget and OAST waits for plausible
            // targets. An explicit --param overrides gating.
            if options.param.is_none() {
                let lpath = target.url.path.to_lowercase();
                let relevant = match check.as_str() {
                    "ssrf" => [
                        "url", "uri", "fetch", "redirect", "next", "callback", "webhook", "target",
                        "dest", "image", "img", "link", "src",
                    ]
                    .contains(&lparam.as_str()),
                    "xxe" => {
                        lpath.contains("xml") || lpath.contains("soap") || lpath.contains("api")
                    }
                    "upload" => {
                        lpath.contains("upload")
                            || ["file", "upload", "image", "avatar", "attachment"]
                                .contains(&lparam.as_str())
                    }
                    "ldap" => ["user", "username", "name", "login", "uid", "search", "q"]
                        .contains(&lparam.as_str()),
                    "race" => {
                        [
                            "redeem", "coupon", "vote", "like", "transfer", "withdraw", "claim",
                            "reward",
                        ]
                        .iter()
                        .any(|w| lpath.contains(w))
                            || ["code", "coupon", "voucher"].contains(&lparam.as_str())
                    }
                    "stored-xss" => {
                        [
                            "comment",
                            "review",
                            "post",
                            "message",
                            "guestbook",
                            "feedback",
                        ]
                        .iter()
                        .any(|w| lpath.contains(w))
                            || ["text", "comment", "name", "message", "body", "content"]
                                .contains(&lparam.as_str())
                    }
                    "auth-bypass" => [
                        "admin",
                        "account",
                        "profile",
                        "dashboard",
                        "settings",
                        "private",
                    ]
                    .iter()
                    .any(|w| lpath.contains(w)),
                    "prototype-pollution" => {
                        lpath.contains("api")
                            || lpath.contains("json")
                            || ["json", "data", "config", "settings"].contains(&lparam.as_str())
                    }
                    "graphql-batch" => lpath.contains("graphql"),
                    "deserialization" => {
                        [
                            "data",
                            "object",
                            "viewstate",
                            "serialized",
                            "state",
                            "token",
                        ]
                        .contains(&lparam.as_str())
                            || lpath.contains("api")
                    }
                    "second-order" => ["name", "text", "comment", "search", "q", "message"]
                        .contains(&lparam.as_str()),
                    _ => true,
                };
                if !relevant {
                    continue;
                }
            }
            if crate::scanner4::is_phase4_check(check) {
                let cost = crate::scanner4::check_cost(check);
                if outcome.requests_sent + cost > first_pass_cap {
                    outcome
                        .skipped
                        .push(format!("budget of {} requests reached", options.budget));
                    break 'first_pass;
                }
                match Box::pin(crate::scanner4::run_phase4_check(
                    state,
                    check,
                    &target.url,
                    &target.param,
                    &target.original,
                    options,
                ))
                .await
                {
                    Ok((sent, finding)) => {
                        outcome.requests_sent += sent;
                        outcome.tested.push(format!(
                            "{} {} param {}",
                            check,
                            target.url.to_url_string(),
                            target.param
                        ));
                        if let Some(finding) = finding {
                            let (id, _) = state.store.lock().unwrap().upsert_finding(&finding)?;
                            if let Some(stored) = state.store.lock().unwrap().finding_one(id)? {
                                outcome.findings.push(stored);
                            }
                        }
                    }
                    Err(e) => outcome
                        .skipped
                        .push(format!("{check} on {}: {e:#}", target.url.path)),
                }
                continue;
            }
            if crate::scanner3::is_phase3_check(check) {
                if outcome.requests_sent + 3 > first_pass_cap {
                    outcome
                        .skipped
                        .push(format!("budget of {} requests reached", options.budget));
                    break 'first_pass;
                }
                let mut remaining = options.clone();
                remaining.budget = options.budget.saturating_sub(outcome.requests_sent);
                match Box::pin(crate::scanner3::run_phase3_check(
                    state,
                    check,
                    &target.url,
                    &target.param,
                    &target.original,
                    &remaining,
                ))
                .await
                {
                    Ok((sent, finding)) => {
                        outcome.requests_sent += sent;
                        outcome.tested.push(format!(
                            "{} {} param {}",
                            check,
                            target.url.to_url_string(),
                            target.param
                        ));
                        if let Some(finding) = finding {
                            let (id, _) = state.store.lock().unwrap().upsert_finding(&finding)?;
                            if let Some(stored) = state.store.lock().unwrap().finding_one(id)? {
                                outcome.findings.push(stored);
                            }
                        }
                    }
                    Err(e) => outcome
                        .skipped
                        .push(format!("{check} on {}: {e:#}", target.url.path)),
                }
                continue;
            }
            let relevant = match check.as_str() {
                "redirect" => options.param.is_some() || REDIRECT_PARAMS.contains(&lparam.as_str()),
                "traversal" => options.param.is_some() || FILE_PARAMS.contains(&lparam.as_str()),
                "xss" | "sqli" => true,
                other => {
                    outcome.skipped.push(format!("unknown check {other}"));
                    false
                }
            };
            if !relevant {
                continue;
            }
            if outcome.requests_sent + 3 > first_pass_cap {
                outcome
                    .skipped
                    .push(format!("budget of {} requests reached", options.budget));
                break 'first_pass;
            }
            let token = marker();
            let (control_value, probe_value) = match check.as_str() {
                "xss" => (
                    format!("fumbo{token}control"),
                    format!("fumbo{token}\"><svg onload=alert({token})>"),
                ),
                "sqli" => (
                    format!("{}''", target.original),
                    format!("{}'", target.original),
                ),
                "redirect" => (
                    format!("/fumbo-control-{token}"),
                    format!("https://fumbo.invalid/{token}"),
                ),
                "traversal" => (
                    format!("fumbo-nonexistent-{token}.txt"),
                    "../../../../etc/passwd".to_string(),
                ),
                _ => unreachable!(),
            };
            let baseline_url = target.url.clone();
            let control_url = target.url.with_query_param(&target.param, &control_value);
            let probe_url = target.url.with_query_param(&target.param, &probe_value);

            let send = |url: Url| {
                let state = state.clone();
                async move { fetch(&state, "GET", &url, None, None, "scanner-active", 0).await }
            };
            let baseline = send(baseline_url).await;
            outcome.requests_sent += 1;
            if options.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(options.delay_ms)).await;
            }
            let control = send(control_url).await;
            outcome.requests_sent += 1;
            if options.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(options.delay_ms)).await;
            }
            let probe = send(probe_url).await;
            outcome.requests_sent += 1;
            if options.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(options.delay_ms)).await;
            }
            outcome.tested.push(format!(
                "{} {} param {}",
                check,
                target.url.to_url_string(),
                target.param
            ));
            let (Ok(baseline), Ok(control), Ok(probe)) = (baseline, control, probe) else {
                outcome.skipped.push(format!(
                    "{check} on {} param {}: a request failed",
                    target.url.path, target.param
                ));
                continue;
            };

            let finding: Option<NewFinding> = match check.as_str() {
                "xss" => {
                    let reflected_raw = probe.body.contains(&probe_value);
                    let control_clean = !control.body.contains("<svg onload=");
                    let baseline_clean = !baseline.body.contains(&probe_value);
                    if reflected_raw && control_clean && baseline_clean {
                        Some(NewFinding {
                            check_id: "reflected-xss".into(),
                            title: "Reflected cross-site scripting".into(),
                            severity: "high".into(),
                            confidence: "firm".into(),
                            host: target.url.host.clone(),
                            path: target.url.path.clone(),
                            param: target.param.clone(),
                            evidence: format!(
                                "probe payload reflected unencoded in response body. baseline history #{}, control #{}, probe #{}",
                                baseline.history_id, control.history_id, probe.history_id
                            ),
                            cwe: "CWE-79".into(),
                            remediation: "Contextually encode output; validate input; deploy a CSP.".into(),
                            history_id: probe.history_id,
                            source: "active".into(),
                        })
                    } else {
                        None
                    }
                }
                "sqli" => {
                    let probe_err = sql_error_in(&probe.body);
                    let control_err = sql_error_in(&control.body);
                    let baseline_err = sql_error_in(&baseline.body);
                    // Suppressed-error apps (DVWA/PHP display_errors off)
                    // return a bare 500 for the quote probe while the
                    // doubled-quote control and baseline stay 200. That
                    // status differential is the error signal.
                    let status_signal = probe.status.is_some_and(|s| s >= 500)
                        && baseline.status.is_some_and(|s| s < 400)
                        && control.status.is_some_and(|s| s < 400);
                    let err_text = probe_err.clone().or_else(|| {
                        status_signal.then(|| {
                            format!(
                                "probe HTTP {:?} vs baseline {:?} control {:?} (error text suppressed)",
                                probe.status, baseline.status, control.status
                            )
                        })
                    });
                    if let (Some(err), None, None) = (err_text, control_err, baseline_err) {
                        Some(NewFinding {
                            check_id: "sqli-error".into(),
                            title: "SQL injection (error-based)".into(),
                            severity: "high".into(),
                            confidence: "firm".into(),
                            host: target.url.host.clone(),
                            path: target.url.path.clone(),
                            param: target.param.clone(),
                            evidence: format!(
                                "single-quote probe produced a database error, baseline and control did not: {err}. baseline history #{}, control #{}, probe #{}",
                                baseline.history_id, control.history_id, probe.history_id
                            ),
                            cwe: "CWE-89".into(),
                            remediation: "Use parameterized queries everywhere; never concatenate input into SQL.".into(),
                            history_id: probe.history_id,
                            source: "active".into(),
                        })
                    } else {
                        None
                    }
                }
                "redirect" => {
                    let probe_loc = probe.header("location").unwrap_or("").to_string();
                    let control_loc = control.header("location").unwrap_or("").to_string();
                    if probe_loc.contains("fumbo.invalid") && !control_loc.contains("fumbo.invalid")
                    {
                        Some(NewFinding {
                            check_id: "open-redirect".into(),
                            title: "Open redirect".into(),
                            severity: "medium".into(),
                            confidence: "certain".into(),
                            host: target.url.host.clone(),
                            path: target.url.path.clone(),
                            param: target.param.clone(),
                            evidence: format!(
                                "probe redirected to {probe_loc}; control location was {control_loc:?}. baseline history #{}, control #{}, probe #{}",
                                baseline.history_id, control.history_id, probe.history_id
                            ),
                            cwe: "CWE-601".into(),
                            remediation: "Allowlist redirect paths/hosts; reject absolute URLs from users.".into(),
                            history_id: probe.history_id,
                            source: "active".into(),
                        })
                    } else {
                        None
                    }
                }
                "traversal" => {
                    let probe_hit =
                        probe.body.contains("root:x:0:0:") || probe.body.contains("[extensions]");
                    let control_hit = control.body.contains("root:x:0:0:");
                    let baseline_hit = baseline.body.contains("root:x:0:0:");
                    if probe_hit && !control_hit && !baseline_hit {
                        Some(NewFinding {
                            check_id: "path-traversal".into(),
                            title: "Path traversal (local file read)".into(),
                            severity: "high".into(),
                            confidence: "certain".into(),
                            host: target.url.host.clone(),
                            path: target.url.path.clone(),
                            param: target.param.clone(),
                            evidence: format!(
                                "traversal probe returned /etc/passwd content; control and baseline did not. baseline history #{}, control #{}, probe #{}",
                                baseline.history_id, control.history_id, probe.history_id
                            ),
                            cwe: "CWE-22".into(),
                            remediation: "Resolve paths inside an allowlisted directory; reject .. segments.".into(),
                            history_id: probe.history_id,
                            source: "active".into(),
                        })
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if finding.is_none() {
                variant_jobs.push((
                    check.clone(),
                    target.url.clone(),
                    target.param.clone(),
                    target.original.clone(),
                    baseline.body.clone(),
                    baseline.history_id,
                ));
            }
            if let Some(finding) = finding {
                let (id, _) = state.store.lock().unwrap().upsert_finding(&finding)?;
                if let Some(stored) = state.store.lock().unwrap().finding_one(id)? {
                    outcome.findings.push(stored);
                }
            }
        }
    }
    // Second pass: context/WAF payload variants for first-payload
    // misses, still inside the same budget, each with an inert control.
    // High-value classes first: xss variant jobs alone ate the whole
    // reserved slice on DVWA and traversal variants never ran.
    let mut variant_jobs = variant_jobs;
    variant_jobs.sort_by_key(|(check, ..)| match check.as_str() {
        "traversal" => 0,
        "sqli" => 1,
        "redirect" => 2,
        _ => 3,
    });
    for (check, url, param, original, baseline_body, baseline_id) in variant_jobs {
        let mut found = false;
        for variant in fumbo_core::v06::payload_variants(&check)
            .into_iter()
            .skip(1)
        {
            if found || outcome.requests_sent + 2 > options.budget {
                break;
            }
            let vtoken = marker();
            let vcontrol = fumbo_core::v06::fill_variant(&variant.control, &vtoken, &original);
            let vprobe = fumbo_core::v06::fill_variant(&variant.probe, &vtoken, &original);
            let control_url = url.with_query_param(&param, &vcontrol);
            let probe_url = url.with_query_param(&param, &vprobe);
            let vcontrol_res =
                fetch(state, "GET", &control_url, None, None, "scanner-active", 0).await;
            outcome.requests_sent += 1;
            if options.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(options.delay_ms)).await;
            }
            let vprobe_res = fetch(state, "GET", &probe_url, None, None, "scanner-active", 0).await;
            outcome.requests_sent += 1;
            outcome.tested.push(format!(
                "{}:{} {} param {}",
                check,
                variant.name,
                url.to_url_string(),
                param
            ));
            let (Ok(vcontrol_res), Ok(vprobe_res)) = (vcontrol_res, vprobe_res) else {
                continue;
            };
            let hit = match check.as_str() {
                "xss" => {
                    !variant.marker.is_empty()
                        && vprobe_res.body.contains(&variant.marker)
                        && vprobe_res.body.contains(&vprobe)
                        && !vcontrol_res.body.contains(&variant.marker)
                        && !baseline_body.contains(&variant.marker)
                }
                "sqli" => {
                    sql_error_in(&vprobe_res.body).is_some()
                        && sql_error_in(&vcontrol_res.body).is_none()
                        && sql_error_in(&baseline_body).is_none()
                }
                "redirect" => {
                    let loc = vprobe_res.header("location").unwrap_or("");
                    let cloc = vcontrol_res.header("location").unwrap_or("");
                    loc.contains("fumbo.invalid") && !cloc.contains("fumbo.invalid")
                }
                "traversal" => {
                    (vprobe_res.body.contains("root:x:0:0:")
                        || vprobe_res.body.contains("[extensions]"))
                        && !vcontrol_res.body.contains("root:x:0:0:")
                        && !baseline_body.contains("root:x:0:0:")
                }
                _ => false,
            };
            if hit {
                let (check_id, title, severity, cwe, fix) = match check.as_str() {
                    "xss" => (
                        "reflected-xss",
                        "Reflected cross-site scripting",
                        "high",
                        "CWE-79",
                        "Contextually encode output; validate input; deploy a CSP.",
                    ),
                    "sqli" => (
                        "sqli-error",
                        "SQL injection (error-based)",
                        "high",
                        "CWE-89",
                        "Use parameterized queries everywhere.",
                    ),
                    "redirect" => (
                        "open-redirect",
                        "Open redirect",
                        "medium",
                        "CWE-601",
                        "Allowlist redirect paths/hosts.",
                    ),
                    _ => (
                        "path-traversal",
                        "Path traversal (local file read)",
                        "high",
                        "CWE-22",
                        "Resolve paths inside an allowlisted directory.",
                    ),
                };
                let finding = NewFinding {
                    check_id: check_id.into(),
                    title: title.into(),
                    severity: severity.into(),
                    confidence: "firm".into(),
                    host: url.host.clone(),
                    path: url.path.clone(),
                    param: param.clone(),
                    evidence: format!(
                        "variant {} ({}) probe succeeded; baseline and control did not. baseline history #{}, control #{}, probe #{}",
                        variant.name,
                        variant.context,
                        baseline_id,
                        vcontrol_res.history_id,
                        vprobe_res.history_id
                    ),
                    cwe: cwe.into(),
                    remediation: fix.into(),
                    history_id: vprobe_res.history_id,
                    source: "active".into(),
                };
                let (id, _) = state.store.lock().unwrap().upsert_finding(&finding)?;
                if let Some(stored) = state.store.lock().unwrap().finding_one(id)? {
                    outcome.findings.push(stored);
                }
                found = true;
            }
        }
    }
    Ok(outcome)
}

// ---------------------------------------------------------------- discovery

pub const BUILTIN_WORDLIST: &[&str] = &[
    "admin",
    "administrator",
    "login",
    "logout",
    "register",
    "signup",
    "dashboard",
    "panel",
    "wp-admin",
    "wp-login.php",
    "phpmyadmin",
    "adminer.php",
    ".env",
    ".git/config",
    ".git/HEAD",
    ".svn/entries",
    "backup",
    "backup.zip",
    "backup.sql",
    "db.sql",
    "database.sql",
    "dump.sql",
    "config",
    "config.php",
    "config.json",
    "settings",
    "api",
    "api/docs",
    "swagger",
    "swagger-ui",
    "openapi.json",
    "graphql",
    "graphiql",
    "robots.txt",
    "sitemap.xml",
    "security.txt",
    ".well-known/security.txt",
    "server-status",
    "server-info",
    "phpinfo.php",
    "info.php",
    "test",
    "testing",
    "dev",
    "staging",
    "debug",
    "console",
    "actuator",
    "actuator/env",
    "actuator/health",
    "metrics",
    "health",
    "status",
    "private",
    "internal",
    "uploads",
    "files",
    "download",
    "downloads",
    "assets",
    "static",
    "js",
    "css",
    "images",
    "img",
    "media",
    "user",
    "users",
    "account",
    "profile",
    "settings.php",
    "admin.php",
    "login.php",
    "index.php",
    "home",
    "about",
    "contact",
    "search",
    "cart",
    "checkout",
    "orders",
    "invoice",
    "report",
    "reports",
    "export",
    "import",
    "web.config",
    ".htaccess",
    "composer.json",
    "package.json",
    "yarn.lock",
    "Dockerfile",
    "docker-compose.yml",
    ".DS_Store",
    "trace.axd",
    "elmah.axd",
];

#[derive(Clone, Debug, Serialize)]
pub struct Discovered {
    pub url: String,
    pub status: Option<u16>,
    pub length: usize,
    pub title: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct DiscoveryOutcome {
    pub tested: usize,
    pub found: Vec<Discovered>,
    pub errors: Vec<String>,
}

/// Wordlist content discovery with soft-404 clustering. Two random-path
/// baselines define the not-found signature; anything that differs and is
/// not a hard 404 is reported.
pub async fn discover(
    state: &Arc<AppState>,
    base: &str,
    words: &[String],
    concurrency: usize,
    delay_ms: u64,
) -> Result<DiscoveryOutcome> {
    let base_url = Url::parse(base)?;
    state.scope().check_active(&base_url.host)?;
    let _ = ensure_session(state).await;
    let mut baselines = Vec::new();
    for i in 0..2 {
        let probe = base_url
            .resolve(&format!("/fumbo-notfound-{}-{i}", marker()))
            .ok_or_else(|| anyhow!("bad base URL"))?;
        let result = fetch(state, "GET", &probe, None, None, "discovery", 0).await?;
        baselines.push(soft404_signature(result.status.unwrap_or(0), &result.body));
    }
    let base_dir = if base_url.path.ends_with('/') {
        base_url.path.clone()
    } else {
        format!("{}/", base_url.path)
    };
    let mut candidates: Vec<Url> = Vec::new();
    for word in words {
        let word = word.trim().trim_start_matches('/');
        if word.is_empty() || word.starts_with('#') {
            continue;
        }
        let path = format!("{base_dir}{word}");
        if let Some(url) = base_url.resolve(&path) {
            candidates.push(url);
        }
    }
    let mut outcome = DiscoveryOutcome::default();
    for chunk in candidates.chunks(concurrency.clamp(1, 50)) {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        let mut handles = Vec::new();
        for url in chunk {
            let state = state.clone();
            let url = url.clone();
            handles.push(tokio::spawn(async move {
                let result = fetch(&state, "GET", &url, None, None, "discovery", 0).await;
                (url, result)
            }));
        }
        for handle in handles {
            let (url, result) = match handle.await {
                Ok(v) => v,
                Err(e) => {
                    outcome.errors.push(format!("discovery task failed: {e}"));
                    continue;
                }
            };
            outcome.tested += 1;
            match result {
                Ok(result) => {
                    let sig = soft404_signature(result.status.unwrap_or(0), &result.body);
                    if result.status != Some(404) && !is_soft404(&sig, &baselines) {
                        let _ = state.store.lock().unwrap().upsert_endpoint(
                            &url.scheme,
                            &url.host,
                            url.port,
                            &url.path,
                            "GET",
                            &url.param_names(),
                            result.status,
                            true,
                            "discovery",
                        );
                        outcome.found.push(Discovered {
                            url: url.to_url_string(),
                            status: result.status,
                            length: result.body.len(),
                            title: title_of(&result.body).unwrap_or_default(),
                        });
                    }
                }
                Err(e) => outcome
                    .errors
                    .push(format!("{}: {e:#}", url.to_url_string())),
            }
        }
    }
    outcome.found.sort_by(|a, b| a.url.cmp(&b.url));
    Ok(outcome)
}
