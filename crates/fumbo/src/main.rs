use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use fumbo::ai;
use fumbo::ca::{self, Ca};
use fumbo::state::{AppState, OutOfScope};
use fumbo::{api, mcp, oast, proxy, scanner, scanner3, tools};
use fumbo_core::{HistoryFilter, IntruderMode, Scope, Store};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "fumbo", version, about = "Fumbo - solve web app mysteries. Free intercepting proxy and security testing toolkit in Rust, agent-native via MCP, BYOK AI.")]
struct Cli {
    /// Project file (SQLite). Created if missing.
    #[arg(long, global = true, default_value = "project.fumbo")]
    project: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the intercepting proxy plus localhost API and web UI.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        proxy_addr: String,
        #[arg(long, default_value = "127.0.0.1:8090")]
        api_addr: String,
        /// Scope entries to add, repeatable. Example: --scope example.com --scope "*.test.dev"
        #[arg(long = "scope")]
        scope: Vec<String>,
        /// What to do with out-of-scope traffic: passthrough or refuse.
        #[arg(long, default_value = "passthrough")]
        out_of_scope: String,
        /// Accept any upstream TLS certificate (labs with self-signed certs).
        #[arg(long)]
        insecure_upstream: bool,
        /// Start with intercept on.
        #[arg(long)]
        intercept: bool,
        /// Also run the OAST HTTP listener on this address, e.g. 127.0.0.1:18080
        #[arg(long)]
        oast_http: Option<String>,
        /// Also run the OAST DNS listener (UDP) on this address, e.g. 127.0.0.1:15353
        #[arg(long)]
        oast_dns: Option<String>,
    },
    /// Run the MCP stdio server for agents (ASTA, Claude Code, Codex).
    Mcp,
    /// Print the CA certificate path, generating the CA if needed.
    Ca {
        /// Copy the CA certificate to this path.
        #[arg(long)]
        export: Option<PathBuf>,
    },
    /// Manage scope.
    Scope {
        #[command(subcommand)]
        action: ScopeAction,
    },
    /// Search project history.
    History {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        method: Option<String>,
        #[arg(long)]
        status: Option<u16>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: i64,
        /// Show full request and response for one history id.
        #[arg(long)]
        id: Option<i64>,
    },
    /// Repeater: send a raw request from a file or history id.
    Repeater {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        history_id: Option<i64>,
        #[arg(long)]
        scheme: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long = "scope")]
        scope: Vec<String>,
    },
    /// Intruder: mark payload positions with section signs in the request file.
    Intruder {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "sniper")]
        mode: String,
        /// Payload list file, repeatable (one per position, or one shared).
        #[arg(long = "payloads", required = true)]
        payloads: Vec<PathBuf>,
        #[arg(long)]
        scheme: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, default_value_t = 10)]
        concurrency: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
    },
    /// Decoder: base64, url, hex, html, md5, sha1, sha256, jwt.
    Decoder {
        op: String,
        input: String,
    },
    /// Comparer: diff two files, or two history responses with --ids.
    Comparer {
        left: Option<PathBuf>,
        right: Option<PathBuf>,
        #[arg(long)]
        ids: Option<String>,
    },
    /// Sequencer: token randomness stats from a file, one token per line.
    Sequencer {
        file: PathBuf,
    },
    /// Match and replace rules.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },

    /// Crawler: scope-checked BFS crawl from seed URLs into the site map.
    Crawl {
        /// Seed URLs, repeatable or space separated.
        seeds: Vec<String>,
        #[arg(long, default_value_t = 3)]
        depth: usize,
        #[arg(long, default_value_t = 200)]
        max_pages: usize,
        #[arg(long, default_value_t = 5)]
        concurrency: usize,
        #[arg(long)]
        ignore_robots: bool,
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Passive checks over captured history. Sends nothing.
    ScanPassive {
        #[arg(long, default_value_t = 5000)]
        limit: i64,
    },
    /// Active checks with baseline/control/probe. Scope-gated, budget-capped.
    ScanActive {
        /// Target URLs with query parameters. Empty uses crawl/history inventory.
        urls: Vec<String>,
        /// Checks: xss, sqli, sqli-bool, sqli-time, ssti, cmdi, cmdi-time, ssrf, xxe, ldap, xpath, crlf, cors, host-header, cache, upload, redirect, traversal. Repeatable, empty means all.
        #[arg(long = "check")]
        checks: Vec<String>,
        /// Hard request budget. Required.
        #[arg(long, required = true)]
        budget: usize,
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long)]
        param: Option<String>,
        /// OAST base URL for ssrf/xxe callbacks, e.g. http://127.0.0.1:18080
        #[arg(long)]
        oast_base: Option<String>,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Content discovery: wordlist paths with soft-404 clustering.
    Discover {
        base_url: String,
        /// Wordlist file. Empty uses the built-in list.
        #[arg(long)]
        wordlist: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        concurrency: usize,
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// List scanner findings (issues).
    Issues {
        #[arg(long)]
        severity: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: i64,
        #[arg(long)]
        id: Option<i64>,
    },
    /// Print the site map tree built from crawl and history.
    Sitemap,
    /// Organizer: save and annotate history items in collections.
    Organizer {
        #[command(subcommand)]
        action: OrganizerAction,
    },
    /// Authenticated session: login macro, validity check, cookie jar.
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// HAR 1.2 import and export.
    Har {
        #[command(subcommand)]
        action: HarAction,
    },

    /// Self-hosted OAST (Collaborator equivalent): HTTP + DNS callbacks.
    Oast {
        #[command(subcommand)]
        action: OastAction,
    },
    /// Export a findings report: html, json or markdown.
    Report {
        #[arg(long, default_value = "html")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Import OpenAPI 3 (JSON/YAML), Postman or WSDL into the site map.
    ImportApi {
        file: PathBuf,
        /// auto, openapi, postman or wsdl
        #[arg(long, default_value = "auto")]
        kind: String,
        /// Override the base URL from the spec.
        #[arg(long)]
        base: Option<String>,
        /// Also send the imported requests (scope-gated, budget-capped).
        #[arg(long)]
        send: bool,
        #[arg(long, default_value_t = 100)]
        budget: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// GraphQL introspection and field-suggestion checks.
    Graphql {
        url: String,
        #[arg(long, required = true)]
        budget: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Param Miner: discover hidden query/header/cookie parameters.
    ParamMine {
        url: String,
        #[arg(long, required = true)]
        budget: usize,
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// IDOR helper: compare one URL across two sessions and anonymous.
    Idor {
        url: String,
        /// Cookie header for user A (test account; recorded in history).
        #[arg(long)]
        cookie_a: String,
        #[arg(long)]
        cookie_b: String,
        #[arg(long, required = true)]
        budget: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Clickbandit equivalent: CSRF and clickjacking PoC pages.
    Poc {
        #[command(subcommand)]
        action: PocAction,
    },
    /// Custom checks (BChecks-like JSON/TOML rule files).
    Checks {
        #[command(subcommand)]
        action: ChecksAction,
    },
    /// Bambdas-like filter over history. Example: status == 200 && body contains "admin"
    Filter {
        expr: String,
        #[arg(long, default_value_t = 5000)]
        limit: i64,
    },
    /// Offline JWT checks: alg none, expiry, weak HMAC secret.
    Jwt {
        token: String,
        /// Extra dictionary words file for the weak-secret check.
        #[arg(long)]
        wordlist: Option<PathBuf>,
    },
    /// Captured WebSocket frames.
    Ws {
        #[command(subcommand)]
        action: WsAction,
    },
    /// DOM reports from the browser extension or injected snippet.
    Dom {
        #[command(subcommand)]
        action: DomAction,
    },
    /// BYOK AI: bring your own key, stored in OS keyring or env only.
    Ai {
        #[command(subcommand)]
        action: AiAction,
    },
}

#[derive(Subcommand)]
enum ScopeAction {
    List,
    Add { pattern: String },
    Set { patterns: Vec<String> },
    Clear,
}

#[derive(Subcommand)]
enum RulesAction {
    List,
    Add {
        #[arg(long, default_value = "request")]
        target: String,
        #[arg(long, default_value = "all")]
        part: String,
        pattern: String,
        replacement: String,
    },
    Delete { id: i64 },
}


#[derive(Subcommand)]
enum OrganizerAction {
    Collections,
    List {
        #[arg(long)]
        collection: Option<String>,
    },
    Add {
        collection: String,
        history_id: i64,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long, default_value = "")]
        color: String,
        #[arg(long, default_value = "")]
        tags: String,
    },
    Remove { item_id: i64 },
}

#[derive(Subcommand)]
enum SessionAction {
    /// Configure the login macro from recorded history ids.
    Set {
        /// Comma-separated history ids replayed in order to log in.
        #[arg(long)]
        login_ids: String,
        #[arg(long)]
        check_url: String,
        /// Text that must appear on the check page when logged in.
        #[arg(long)]
        expect: String,
    },
    Show,
    /// Replay the login macro now and refresh the cookie jar.
    Login {
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Check whether the session is currently valid.
    Check {
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// List cookie jar entries (names and domains only, never values).
    Cookies,
    ClearCookies,
}

#[derive(Subcommand)]
enum HarAction {
    Export {
        file: PathBuf,
        #[arg(long, default_value_t = 5000)]
        limit: i64,
    },
    Import { file: PathBuf },
}


#[derive(Subcommand)]
enum OastAction {
    /// Run OAST listeners standalone. On a VPS use 0.0.0.0:80 and 0.0.0.0:53 with your domain delegated.
    Serve {
        #[arg(long, default_value = "127.0.0.1:18080")]
        http_addr: String,
        #[arg(long, default_value = "127.0.0.1:15353")]
        dns_addr: String,
        /// Your OAST domain, for printing callback URLs. Example: oast.example.com
        #[arg(long)]
        domain: Option<String>,
    },
    /// Mint a unique callback token.
    Token {
        #[arg(long, default_value = "manual")]
        note: String,
    },
    /// List recorded interactions.
    List {
        #[arg(long)]
        token: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
}

#[derive(Subcommand)]
enum PocAction {
    /// CSRF auto-submit form PoC from a captured history request.
    Csrf {
        history_id: i64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Clickjacking frame test page for a URL.
    Frame {
        url: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ChecksAction {
    /// Run custom checks: passive over history, active payloads on URLs.
    Run {
        file: PathBuf,
        urls: Vec<String>,
        #[arg(long, default_value_t = 100)]
        budget: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
}

#[derive(Subcommand)]
enum WsAction {
    List {
        #[arg(long)]
        history_id: Option<i64>,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
}

#[derive(Subcommand)]
enum DomAction {
    List {
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
    /// Print the injectable DOM sink/source snippet (paste in devtools or a test page).
    Snippet,
}

#[derive(Subcommand)]
enum AiAction {
    /// Show or update AI provider config. The key is never stored in config.
    Config {
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
        /// Read FUMBO_AI_API_KEY from the environment and store it in the OS keyring.
        #[arg(long)]
        store_key_from_env: bool,
    },
    /// Send a tiny test prompt to the configured provider.
    Test,
    /// Explain a history entry. Traffic is redacted before sending.
    Explain { history_id: i64 },
    /// Suggest next tests for a history entry. Traffic is redacted first.
    Suggest { history_id: i64 },
    /// Triage one scanner finding by issue id. Evidence is redacted first.
    Triage { issue_id: i64 },
    /// Suggest next tests from the site map. Redacted first.
    SuggestSitemap,
    /// Hunt suggestions from issues plus site map. Suggestions only, nothing is sent to targets.
    HuntSuggest,
    /// Generate an Intruder payload list for a bug class.
    Payloads {
        /// For example: sql-injection, xss, path-traversal, ssrf
        bug_class: String,
        #[arg(long, default_value_t = 30)]
        count: usize,
    },
}

fn open_state(project: &PathBuf, out_of_scope: OutOfScope, insecure: bool) -> Result<Arc<AppState>> {
    ca::install_crypto_provider();
    let store = Store::open(project)?;
    let ca = Ca::load_or_create(&ca::default_ca_dir())?;
    AppState::new(store, ca, out_of_scope, insecure)
}

fn read_lines(path: &PathBuf) -> Result<Vec<String>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(text
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// Resolve scheme/host/port for a raw request: explicit flags win, then an
/// absolute-form target, then the Host header.
fn resolve_target(
    raw: &str,
    scheme: Option<String>,
    host: Option<String>,
    port: Option<u16>,
) -> Result<(String, String, u16)> {
    let msg = fumbo_core::parse_raw_message(raw.as_bytes())?;
    let mut resolved_scheme = scheme;
    let mut resolved_host = host;
    let mut resolved_port = port;
    if let Some((s, h, p, _)) = fumbo_core::parse_absolute_target(msg.target()) {
        resolved_scheme.get_or_insert(s);
        resolved_host.get_or_insert(h);
        resolved_port.get_or_insert(p);
    }
    if resolved_host.is_none() {
        if let Some(host_header) = msg.header("host") {
            let default_port = if resolved_scheme.as_deref() == Some("https") { 443 } else { 80 };
            let (h, p) = fumbo_core::split_authority(host_header, default_port);
            resolved_host = Some(h);
            resolved_port.get_or_insert(p);
        }
    }
    let scheme = resolved_scheme.unwrap_or_else(|| "https".to_string());
    let host = resolved_host.ok_or_else(|| {
        anyhow::anyhow!("could not determine host. Pass --host or include a Host header")
    })?;
    let port = resolved_port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    Ok((scheme, host, port))
}


fn apply_scope_patterns(state: &Arc<AppState>, patterns: &[String]) -> Result<()> {
    for pattern in patterns {
        state.store.lock().unwrap().add_scope(pattern)?;
    }
    let current = state.store.lock().unwrap().scope()?;
    state.set_scope(current)
}

fn print_finding(f: &fumbo_core::findings::Finding) {
    println!(
        "#{} [{}|{}] {} - {} {} param={} ({}, history #{}, seen {}x)",
        f.id, f.severity, f.confidence, f.title, f.host, f.path, f.param, f.check_id,
        f.history_id, f.count
    );
    println!("    evidence: {}", f.evidence);
    println!("    {} fix: {}", f.cwe, f.remediation);
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            proxy_addr,
            api_addr,
            scope,
            out_of_scope,
            insecure_upstream,
            intercept,
            oast_http,
            oast_dns,
        } => {
            let mode = match out_of_scope.as_str() {
                "refuse" => OutOfScope::Refuse,
                _ => OutOfScope::Passthrough,
            };
            let state = open_state(&cli.project, mode, insecure_upstream)?;
            for pattern in &scope {
                state.store.lock().unwrap().add_scope(pattern)?;
            }
            let current = state.store.lock().unwrap().scope()?;
            state.set_scope(current)?;
            *state.intercept_on.write().unwrap() = intercept;
            let proxy_listener = tokio::net::TcpListener::bind(&proxy_addr)
                .await
                .with_context(|| format!("binding proxy {proxy_addr}"))?;
            let api_listener = tokio::net::TcpListener::bind(&api_addr)
                .await
                .with_context(|| format!("binding API {api_addr}"))?;
            println!("Fumbo proxy listening on {proxy_addr}");
            println!("Fumbo UI and API on http://{api_addr} (localhost only)");
            println!("CA certificate: {}", state.ca.cert_path().display());
            println!("Cert download through the proxy: http://fumbo.local/");
            if state.scope().is_empty() {
                println!("WARNING: scope is empty. Proxy intercepts everything; active tools (Repeater, Intruder) will refuse until you set scope.");
            } else {
                println!("Scope: {:?}", state.scope().patterns);
            }
            if let Some(addr) = &oast_http {
                let listener = tokio::net::TcpListener::bind(addr).await
                    .with_context(|| format!("binding OAST HTTP {addr}"))?;
                println!("Fumbo OAST HTTP listening on {addr} (callbacks: http://{addr}/<token>/...)");
                let oast_state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = oast::serve_http(listener, oast_state).await {
                        eprintln!("OAST HTTP error: {e:#}");
                    }
                });
            }
            if let Some(addr) = &oast_dns {
                let socket = tokio::net::UdpSocket::bind(addr).await
                    .with_context(|| format!("binding OAST DNS {addr}"))?;
                println!("Fumbo OAST DNS listening on {addr} (queries: <token>.<your-domain>)");
                let oast_state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = oast::serve_dns(socket, oast_state).await {
                        eprintln!("OAST DNS error: {e:#}");
                    }
                });
            }
            let api_state = state.clone();
            tokio::spawn(async move {
                if let Err(e) = api::serve_api(api_listener, api_state).await {
                    eprintln!("API server error: {e:#}");
                }
            });
            proxy::serve_proxy(proxy_listener, state).await
        }
        Command::Mcp => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            mcp::serve_mcp(state).await
        }
        Command::Ca { export } => {
            ca::install_crypto_provider();
            let ca = Ca::load_or_create(&ca::default_ca_dir())?;
            println!("CA certificate: {}", ca.cert_path().display());
            if let Some(path) = export {
                std::fs::write(&path, &ca.cert_pem)?;
                println!("Exported to {}", path.display());
            }
            println!("\n{}", ca.cert_pem);
            Ok(())
        }
        Command::Scope { action } => {
            let store = Store::open(&cli.project)?;
            match action {
                ScopeAction::List => println!("{:?}", store.scope()?.patterns),
                ScopeAction::Add { pattern } => {
                    println!("{:?}", store.add_scope(&pattern)?.patterns)
                }
                ScopeAction::Set { patterns } => {
                    store.set_scope(&Scope::new(patterns))?;
                    println!("{:?}", store.scope()?.patterns);
                }
                ScopeAction::Clear => {
                    store.set_scope(&Scope::default())?;
                    println!("scope cleared");
                }
            }
            Ok(())
        }
        Command::History {
            host,
            method,
            status,
            text,
            limit,
            id,
        } => {
            let store = Store::open(&cli.project)?;
            if let Some(id) = id {
                match store.history_one(id)? {
                    Some(e) => {
                        println!("#{} {} {}://{}:{}{} -> {:?}", e.id, e.method, e.scheme, e.host, e.port, e.path, e.status);
                        println!("\n--- request ---\n{}{}", e.req_head, e.req_body);
                        println!("\n--- response ---\n{}{}", e.resp_head, e.resp_body);
                    }
                    None => println!("history id {id} not found"),
                }
            } else {
                let entries = store.history(&HistoryFilter {
                    host,
                    method,
                    status,
                    text,
                    limit: Some(limit),
                })?;
                for e in entries {
                    println!(
                        "#{}\t{}\t{}://{}:{}{}\t{}\t{}",
                        e.id,
                        e.method,
                        e.scheme,
                        e.host,
                        e.port,
                        e.path,
                        e.status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                        e.source
                    );
                }
            }
            Ok(())
        }
        Command::Repeater {
            file,
            history_id,
            scheme,
            host,
            port,
            scope,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            for pattern in &scope {
                state.store.lock().unwrap().add_scope(pattern)?;
            }
            let current = state.store.lock().unwrap().scope()?;
            state.set_scope(current)?;
            let (raw, scheme, host, port) = if let Some(id) = history_id {
                let entry = state
                    .store
                    .lock()
                    .unwrap()
                    .history_one(id)?
                    .ok_or_else(|| anyhow::anyhow!("history id {id} not found"))?;
                let raw = format!("{}\n{}", entry.req_head, entry.req_body);
                (
                    raw,
                    scheme.unwrap_or(entry.scheme),
                    host.unwrap_or(entry.host),
                    port.unwrap_or(entry.port),
                )
            } else {
                let path = file.ok_or_else(|| anyhow::anyhow!("pass --file or --history-id"))?;
                let raw = std::fs::read_to_string(&path)?;
                let (s, h, p) = resolve_target(&raw, scheme, host, port)?;
                (raw, s, h, p)
            };
            let outcome = tools::send_repeater(&state, &scheme, &host, port, &raw, "repeater").await?;
            println!("history id: {}", outcome.history_id);
            println!("status: {:?}", outcome.status);
            println!("duration: {} ms\n", outcome.duration_ms);
            println!("{}{}", outcome.response_head, outcome.response_body);
            Ok(())
        }
        Command::Intruder {
            file,
            mode,
            payloads,
            scheme,
            host,
            port,
            concurrency,
            scope,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            for pattern in &scope {
                state.store.lock().unwrap().add_scope(pattern)?;
            }
            let current = state.store.lock().unwrap().scope()?;
            state.set_scope(current)?;
            let raw = std::fs::read_to_string(&file)?;
            let (scheme, host, port) = resolve_target(&raw, scheme, host, port)?;
            let mut payload_sets = Vec::new();
            for path in &payloads {
                payload_sets.push(read_lines(path)?);
            }
            let outcome = tools::run_intruder(
                &state,
                &scheme,
                &host,
                port,
                &raw,
                IntruderMode::parse(&mode)?,
                payload_sets,
                concurrency,
            )
            .await?;
            println!("attack {} sent {} requests", outcome.attack_id, outcome.sent);
            println!("values\tstatus\tlength\tms\thistory");
            for r in &outcome.results {
                println!(
                    "{}\t{}\t{}\t{}\t#{}",
                    r.position_values,
                    r.status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    r.length,
                    r.duration_ms,
                    r.history_id
                );
            }
            Ok(())
        }
        Command::Decoder { op, input } => {
            println!("{}", fumbo_core::decoder(&op, &input)?);
            Ok(())
        }
        Command::Comparer { left, right, ids } => {
            let (l, r) = if let Some(ids) = ids {
                let store = Store::open(&cli.project)?;
                let mut parts = ids.split(',');
                let a: i64 = parts.next().unwrap_or("0").trim().parse()?;
                let b: i64 = parts.next().unwrap_or("0").trim().parse()?;
                let ea = store.history_one(a)?.ok_or_else(|| anyhow::anyhow!("history {a} not found"))?;
                let eb = store.history_one(b)?.ok_or_else(|| anyhow::anyhow!("history {b} not found"))?;
                (
                    format!("{}{}", ea.resp_head, ea.resp_body),
                    format!("{}{}", eb.resp_head, eb.resp_body),
                )
            } else {
                let l = std::fs::read_to_string(left.ok_or_else(|| anyhow::anyhow!("pass two files or --ids a,b"))?)?;
                let r = std::fs::read_to_string(right.ok_or_else(|| anyhow::anyhow!("pass two files or --ids a,b"))?)?;
                (l, r)
            };
            print!("{}", fumbo_core::compare(&l, &r));
            Ok(())
        }
        Command::Sequencer { file } => {
            let tokens = read_lines(&file)?;
            let report = fumbo_core::sequencer(&tokens);
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Command::Rules { action } => {
            let store = Store::open(&cli.project)?;
            match action {
                RulesAction::List => {
                    for rule in store.rules()? {
                        println!(
                            "#{} {} {} {} {:?} -> {:?}",
                            rule.id,
                            if rule.enabled { "on" } else { "off" },
                            rule.target,
                            rule.part,
                            rule.pattern,
                            rule.replacement
                        );
                    }
                }
                RulesAction::Add {
                    target,
                    part,
                    pattern,
                    replacement,
                } => {
                    let id = store.add_rule(&target, &part, &pattern, &replacement)?;
                    println!("rule #{id} added");
                }
                RulesAction::Delete { id } => {
                    store.delete_rule(id)?;
                    println!("rule #{id} deleted");
                }
            }
            Ok(())
        }

        Command::Crawl { seeds, depth, max_pages, concurrency, ignore_robots, delay_ms, scope, insecure_upstream } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner::crawl(&state, &scanner::CrawlOptions {
                seeds, max_depth: depth, max_pages, concurrency, ignore_robots, delay_ms,
            }).await?;
            println!("crawled {} pages, discovered {} links, skipped {} out of scope", outcome.fetched, outcome.discovered, outcome.out_of_scope_skipped);
            for url in &outcome.urls { println!("  {url}"); }
            for e in &outcome.errors { println!("  error: {e}"); }
            let passive = scanner::run_passive(&state, 5000)?;
            println!("passive checks: scanned {} exchanges, {} new findings, {} total issues", passive.scanned, passive.new_findings, passive.total_findings);
            Ok(())
        }
        Command::ScanPassive { limit } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            let outcome = scanner::run_passive(&state, limit)?;
            println!("scanned {} exchanges, {} new findings, {} total issues", outcome.scanned, outcome.new_findings, outcome.total_findings);
            for f in state.store.lock().unwrap().findings(None, None, 100)? { print_finding(&f); }
            Ok(())
        }
        Command::ScanActive { urls, checks, budget, delay_ms, param, oast_base, scope, insecure_upstream } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner::run_active(&state, &scanner::ActiveOptions {
                urls, checks, budget, delay_ms, param, oast_base,
            }).await?;
            println!("active scan sent {} requests, tested {} check/param pairs", outcome.requests_sent, outcome.tested.len());
            for t in &outcome.tested { println!("  tested: {t}"); }
            for s in &outcome.skipped { println!("  skipped: {s}"); }
            if outcome.findings.is_empty() { println!("no verified findings"); }
            for f in &outcome.findings { print_finding(f); }
            Ok(())
        }
        Command::Discover { base_url, wordlist, concurrency, delay_ms, scope, insecure_upstream } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let words: Vec<String> = match &wordlist {
                Some(path) => read_lines(path)?,
                None => scanner::BUILTIN_WORDLIST.iter().map(|w| w.to_string()).collect(),
            };
            let outcome = scanner::discover(&state, &base_url, &words, concurrency, delay_ms).await?;
            println!("tested {} paths, {} interesting", outcome.tested, outcome.found.len());
            for d in &outcome.found {
                println!("  {} -> {:?} ({} bytes) {}", d.url, d.status, d.length, d.title);
            }
            for e in &outcome.errors { println!("  error: {e}"); }
            Ok(())
        }
        Command::Issues { severity, host, limit, id } => {
            let store = Store::open(&cli.project)?;
            if let Some(id) = id {
                match store.finding_one(id)? {
                    Some(f) => print_finding(&f),
                    None => println!("issue {id} not found"),
                }
            } else {
                let findings = store.findings(severity.as_deref(), host.as_deref(), limit)?;
                if findings.is_empty() { println!("no issues. Run crawl or scan-passive first"); }
                for f in &findings { print_finding(f); }
            }
            Ok(())
        }
        Command::Sitemap => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            state.store.lock().unwrap().sync_endpoints_from_history(&state.scope())?;
            println!("{}", serde_json::to_string_pretty(&state.store.lock().unwrap().sitemap_tree()?)?);
            Ok(())
        }
        Command::Organizer { action } => {
            let store = Store::open(&cli.project)?;
            match action {
                OrganizerAction::Collections => {
                    for c in store.organizer_collections()? {
                        println!("#{} {} ({} items)", c.id, c.name, c.item_count);
                    }
                }
                OrganizerAction::List { collection } => {
                    for item in store.organizer_items(collection.as_deref())? {
                        println!("#{} [{}] history #{} {} {}{} -> {:?} color={} tags={} note={}",
                            item.id, item.collection, item.history_id, item.method, item.host,
                            item.path, item.status, item.color, item.tags, item.note);
                    }
                }
                OrganizerAction::Add { collection, history_id, note, color, tags } => {
                    let id = store.organizer_add(&collection, history_id, &note, &color, &tags)?;
                    println!("organizer item #{id} saved to {collection}");
                }
                OrganizerAction::Remove { item_id } => {
                    store.organizer_remove(item_id)?;
                    println!("organizer item #{item_id} removed");
                }
            }
            Ok(())
        }
        Command::Session { action } => match action {
            SessionAction::Set { login_ids, check_url, expect } => {
                let store = Store::open(&cli.project)?;
                let ids: Vec<i64> = login_ids.split(',')
                    .map(|s| s.trim().parse::<i64>())
                    .collect::<std::result::Result<_, _>>()
                    .map_err(|_| anyhow::anyhow!("login ids must be comma-separated numbers"))?;
                store.set_session_config(&fumbo_core::store2::SessionConfig {
                    login_history_ids: ids, check_url, expected_text: expect,
                })?;
                println!("session configured. Note: the login macro replays recorded requests, so credentials in those history entries stay in your project file. Protect it.");
                Ok(())
            }
            SessionAction::Show => {
                let store = Store::open(&cli.project)?;
                println!("{}", serde_json::to_string_pretty(&store.session_config()?)?);
                Ok(())
            }
            SessionAction::Login { scope, insecure_upstream } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                apply_scope_patterns(&state, &scope)?;
                let sent = scanner::session_login(&state).await?;
                println!("login macro replayed {sent} requests, cookie jar refreshed");
                Ok(())
            }
            SessionAction::Check { scope, insecure_upstream } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                apply_scope_patterns(&state, &scope)?;
                let valid = scanner::session_check(&state).await?;
                println!("session valid: {valid}");
                Ok(())
            }
            SessionAction::Cookies => {
                let store = Store::open(&cli.project)?;
                for c in store.cookies()? {
                    println!("{} @ {}{} secure={} http_only={} host_only={} (value hidden)",
                        c.name, c.domain, c.path, c.secure, c.http_only, c.host_only);
                }
                Ok(())
            }
            SessionAction::ClearCookies => {
                let store = Store::open(&cli.project)?;
                store.clear_cookies()?;
                println!("cookie jar cleared");
                Ok(())
            }
        },
        Command::Har { action } => {
            let store = Store::open(&cli.project)?;
            match action {
                HarAction::Export { file, limit } => {
                    let mut entries = store.history(&HistoryFilter { limit: Some(limit), ..Default::default() })?;
                    entries.reverse();
                    let har = fumbo_core::findings::har_export(&entries);
                    std::fs::write(&file, serde_json::to_string_pretty(&har)?)?;
                    println!("exported {} entries to {}", entries.len(), file.display());
                }
                HarAction::Import { file } => {
                    let text = std::fs::read_to_string(&file)?;
                    let value: serde_json::Value = serde_json::from_str(&text)?;
                    let exchanges = fumbo_core::findings::har_import(&value)?;
                    let mut count = 0;
                    for ex in &exchanges {
                        store.add_history("har-import", &ex.scheme, &ex.host, ex.port, &ex.req, ex.resp.as_ref(), ex.duration_ms, "")?;
                        count += 1;
                    }
                    println!("imported {count} entries from {}", file.display());
                }
            }
            Ok(())
        }

        Command::Oast { action } => match action {
            OastAction::Serve { http_addr, dns_addr, domain } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                let http_listener = tokio::net::TcpListener::bind(&http_addr).await
                    .with_context(|| format!("binding OAST HTTP {http_addr}"))?;
                let dns_socket = tokio::net::UdpSocket::bind(&dns_addr).await
                    .with_context(|| format!("binding OAST DNS {dns_addr}"))?;
                println!("Fumbo OAST HTTP on {http_addr}, DNS on {dns_addr}");
                match &domain {
                    Some(d) => println!("Callbacks: http://<token>.{d}/ and DNS <token>.{d}. Point the domain A record and NS delegation at this host."),
                    None => println!("Callbacks: http://{http_addr}/<token>/... Mint tokens with: fumbo oast token"),
                }
                let dns_state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = oast::serve_dns(dns_socket, dns_state).await {
                        eprintln!("OAST DNS error: {e:#}");
                    }
                });
                oast::serve_http(http_listener, state).await
            }
            OastAction::Token { note } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                let token = oast::new_token(&state, &note)?;
                println!("{token}");
                println!("HTTP callback path: /{token}/...   DNS label: {token}.<your-oast-domain>");
                Ok(())
            }
            OastAction::List { token, limit } => {
                let store = Store::open(&cli.project)?;
                for i in store.oast_interactions(token.as_deref(), limit)? {
                    println!("#{} {} {} token={} from {} {}", i.id, i.ts, i.protocol, i.token, i.source_ip,
                        i.detail.lines().next().unwrap_or(""));
                }
                Ok(())
            }
        },
        Command::Report { format, out } => {
            let store = Store::open(&cli.project)?;
            let findings = store.findings(None, None, 10000)?;
            let data = fumbo_core::phase3::report_data(store.scope()?.patterns, findings);
            let text = match format.as_str() {
                "json" => fumbo_core::phase3::report_json(&data),
                "markdown" | "md" => fumbo_core::phase3::report_markdown(&data),
                "html" => fumbo_core::phase3::report_html(&data),
                other => return Err(anyhow::anyhow!("unknown report format {other}. Use html, json or markdown")),
            };
            match out {
                Some(path) => {
                    std::fs::write(&path, &text)?;
                    println!("report with {} findings written to {}", data.total, path.display());
                }
                None => println!("{text}"),
            }
            Ok(())
        }
        Command::ImportApi { file, kind, base, send, budget, scope, insecure_upstream } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let requests = fumbo_core::apispec::parse_api_spec(&text, &kind, base.as_deref())?;
            let outcome = scanner3::import_api(&state, requests, send, budget).await?;
            println!("imported {} API requests into the site map, sent {}, skipped {} (out of scope or over budget)",
                outcome.imported, outcome.sent, outcome.skipped_out_of_scope);
            for r in &outcome.requests {
                println!("  {} {} params={:?}", r.method, r.url, r.params);
            }
            if send {
                let passive = scanner::run_passive(&state, 5000)?;
                println!("passive checks: {} new findings, {} total", passive.new_findings, passive.total_findings);
            }
            Ok(())
        }
        Command::Graphql { url, budget, scope, insecure_upstream } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner3::graphql_check(&state, &url, budget).await?;
            println!("graphql check sent {} requests, introspection={}, suggestions={}, types={:?}",
                outcome.requests_sent, outcome.introspection, outcome.suggestions, outcome.types);
            for f in &outcome.findings {
                println!("[{}] {} - {}", f.severity, f.title, f.evidence);
            }
            Ok(())
        }
        Command::ParamMine { url, budget, delay_ms, scope, insecure_upstream } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner3::param_mine(&state, &url, budget, delay_ms).await?;
            println!("param mining sent {} requests, found {} candidates", outcome.requests_sent, outcome.found.len());
            for f in &outcome.found {
                println!("  {} {} status={:?} length={} history #{}", f.kind, f.name, f.status, f.length, f.history_id);
            }
            Ok(())
        }
        Command::Idor { url, cookie_a, cookie_b, budget, scope, insecure_upstream } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner3::idor_compare(&state, &url, &cookie_a, &cookie_b, budget).await?;
            println!("idor compare: A={:?} B={:?} anonymous={:?} similar={}",
                outcome.status_a, outcome.status_b, outcome.status_none, outcome.similar);
            match &outcome.finding {
                Some(f) => println!("[{}|{}] {} - {}", f.severity, f.confidence, f.title, f.evidence),
                None => println!("no IDOR hint. Confirm manually with object ids you do not own."),
            }
            Ok(())
        }
        Command::Poc { action } => {
            let (html, out) = match action {
                PocAction::Csrf { history_id, out } => {
                    let store = Store::open(&cli.project)?;
                    let entry = store.history_one(history_id)?
                        .ok_or_else(|| anyhow::anyhow!("history id {history_id} not found"))?;
                    (fumbo_core::phase3::csrf_poc(&entry), out)
                }
                PocAction::Frame { url, out } => (fumbo_core::phase3::frame_poc(&url), out),
            };
            match out {
                Some(path) => {
                    std::fs::write(&path, &html)?;
                    println!("PoC written to {}", path.display());
                }
                None => println!("{html}"),
            }
            Ok(())
        }
        Command::Checks { action } => match action {
            ChecksAction::Run { file, urls, budget, scope, insecure_upstream } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                apply_scope_patterns(&state, &scope)?;
                let text = std::fs::read_to_string(&file)?;
                let checks = fumbo_core::phase3::parse_custom_checks(&text)?;
                let outcome = scanner3::run_custom_checks(&state, &checks, &urls, budget).await?;
                println!("{}", serde_json::to_string_pretty(&outcome)?);
                Ok(())
            }
        },
        Command::Filter { expr, limit } => {
            let store = Store::open(&cli.project)?;
            let entries = store.history(&HistoryFilter { limit: Some(limit), ..Default::default() })?;
            let mut matched = 0;
            for e in &entries {
                if fumbo_core::phase3::filter_matches(&expr, e)? {
                    matched += 1;
                    println!("#{}\t{}\t{}://{}:{}{}\t{:?}", e.id, e.method, e.scheme, e.host, e.port, e.path, e.status);
                }
            }
            println!("{matched} of {} entries match", entries.len());
            Ok(())
        }
        Command::Jwt { token, wordlist } => {
            let words = match &wordlist {
                Some(path) => read_lines(path)?,
                None => Vec::new(),
            };
            let issues = fumbo_core::phase3::jwt_checks(&token, &words)?;
            if issues.is_empty() {
                println!("no JWT issues found by offline checks (alg, expiry, weak secret dictionary)");
            }
            for issue in &issues {
                println!("[{}] {} ({}) - {}", issue.severity, issue.title, issue.check_id, issue.evidence);
            }
            Ok(())
        }
        Command::Ws { action } => match action {
            WsAction::List { history_id, limit } => {
                let store = Store::open(&cli.project)?;
                for f in store.ws_frames(history_id, limit)? {
                    println!("#{} {} history #{} {} opcode={} len={} {}",
                        f.id, f.ts, f.history_id, f.direction, f.opcode, f.length,
                        f.payload.chars().take(120).collect::<String>());
                }
                Ok(())
            }
        },
        Command::Dom { action } => match action {
            DomAction::List { limit } => {
                let store = Store::open(&cli.project)?;
                for r in store.dom_reports(limit)? {
                    println!("#{} {} {} sink={} source={} {}", r.id, r.ts, r.page_url, r.sink, r.source, r.detail);
                }
                Ok(())
            }
            DomAction::Snippet => {
                println!("{}", include_str!("../assets/dom-snippet.js"));
                Ok(())
            }
        },
        Command::Ai { action } => match action {
            AiAction::Config {
                provider,
                model,
                base_url,
                store_key_from_env,
            } => {
                let mut config = ai::load_config();
                if let Some(p) = provider {
                    config.provider = p;
                }
                if let Some(m) = model {
                    config.model = m;
                }
                if let Some(b) = base_url {
                    config.base_url = b;
                }
                let path = ai::save_config(&config)?;
                if store_key_from_env {
                    let key = std::env::var("FUMBO_AI_API_KEY").context(
                        "FUMBO_AI_API_KEY is not set in the environment",
                    )?;
                    ai::store_key_in_keyring(&config.key_ref, &key)?;
                    println!("key stored in OS keyring (value never shown)");
                }
                println!("config: {}", path.display());
                println!("provider: {}", config.provider);
                println!("model: {}", config.model);
                println!("base_url: {}", config.base_url);
                println!("key: {}", ai::key_status(&config));
                Ok(())
            }
            AiAction::Test => {
                let config = ai::load_config();
                let reply = ai::chat(&config, "Reply with one word.", "Say OK").await?;
                println!("AI provider replied: {}", reply.trim());
                Ok(())
            }
            AiAction::Explain { history_id } => {
                let store = Store::open(&cli.project)?;
                let entry = store
                    .history_one(history_id)?
                    .ok_or_else(|| anyhow::anyhow!("history id {history_id} not found"))?;
                let prompt = ai::explain_prompt(&entry);
                println!("--- redacted prompt that will be sent ---\n{prompt}\n--- AI reply ---");
                let reply = ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await?;
                println!("{reply}");
                Ok(())
            }
            AiAction::Suggest { history_id } => {
                let store = Store::open(&cli.project)?;
                let entry = store
                    .history_one(history_id)?
                    .ok_or_else(|| anyhow::anyhow!("history id {history_id} not found"))?;
                let prompt = ai::suggest_prompt(&entry);
                println!("--- redacted prompt that will be sent ---\n{prompt}\n--- AI reply ---");
                let reply = ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await?;
                println!("{reply}");
                Ok(())
            }

            AiAction::Triage { issue_id } => {
                let store = Store::open(&cli.project)?;
                let finding = store.finding_one(issue_id)?
                    .ok_or_else(|| anyhow::anyhow!("issue {issue_id} not found"))?;
                let prompt = ai::triage_prompt(&finding);
                println!("--- redacted prompt that will be sent ---\n{prompt}\n--- AI reply ---");
                let reply = ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await?;
                println!("{reply}");
                Ok(())
            }
            AiAction::SuggestSitemap => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                state.store.lock().unwrap().sync_endpoints_from_history(&state.scope())?;
                let tree = state.store.lock().unwrap().sitemap_tree()?;
                let prompt = ai::sitemap_prompt(&tree.to_string());
                println!("--- redacted prompt that will be sent ---\n{prompt}\n--- AI reply ---");
                let reply = ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await?;
                println!("{reply}");
                Ok(())
            }
            AiAction::HuntSuggest => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                state.store.lock().unwrap().sync_endpoints_from_history(&state.scope())?;
                let issues = state.store.lock().unwrap().findings(None, None, 200)?;
                let tree = state.store.lock().unwrap().sitemap_tree()?;
                let prompt = ai::hunt_prompt(
                    &serde_json::to_string(&issues)?, &tree.to_string());
                println!("--- redacted prompt that will be sent ---\n{prompt}\n--- AI reply (suggestions only, nothing sent to targets) ---");
                let reply = ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await?;
                println!("{reply}");
                Ok(())
            }
            AiAction::Payloads { bug_class, count } => {
                let prompt = format!(
                    "Generate {count} Intruder payloads for testing {bug_class} in a web app the user is authorized to test. Output one payload per line, no numbering, no explanation."
                );
                let reply = ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await?;
                println!("{reply}");
                Ok(())
            }
        },
    }
}
