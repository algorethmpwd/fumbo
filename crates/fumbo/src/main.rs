use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use fumbo::ai;
use fumbo::ca::{self, Ca};
use fumbo::state::{AppState, OutOfScope};
use fumbo::{
    api, cdp, gaps, hunt, labs, mcp, oast, phone, plugins, proxy, scanner, scanner3, scanner4,
    tools, v07, v08,
};
use fumbo_core::{HistoryFilter, IntruderMode, Scope, Store};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "fumbo",
    version,
    about = "Fumbo - solve web app mysteries. Free intercepting proxy and security testing toolkit in Rust, agent-native via MCP, BYOK AI."
)]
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
        /// Also run the OAST SMTP listener on this address, e.g. 127.0.0.1:12525
        #[arg(long)]
        oast_smtp: Option<String>,
    },
    /// Run the MCP stdio server for agents (any MCP client).
    Mcp,
    /// Scan control: pause, resume, cancel, status, recovery.
    ScanControl { action: String },
    /// 100k history benchmark (insert + indexed/text search timings).
    Benchmark {
        #[arg(long, default_value_t = 100000)]
        rows: usize,
    },
    /// Lab scoreboard: public scanner proof (Juice Shop, DVGA, DVWA, crAPI).
    Scoreboard {
        #[command(subcommand)]
        action: ScoreboardAction,
    },
    /// Full-speed proof: Intruder and scanner request rates on a local
    /// lab plus history search timings. No artificial throttling.
    Perf {
        #[arg(long, default_value_t = 300)]
        intruder_requests: usize,
        #[arg(long, default_value_t = 20000)]
        history_rows: usize,
    },
    /// Scope-at-socket audit: every active tool and where its gate sits.
    ScopeAudit,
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
        /// Full speed by default; lower it only if the target needs care.
        #[arg(long, default_value_t = 50)]
        concurrency: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
    },
    /// Decoder: base64, url, hex, html, md5, sha1, sha256, jwt.
    Decoder { op: String, input: String },
    /// Comparer: diff two files, or two history responses with --ids.
    Comparer {
        left: Option<PathBuf>,
        right: Option<PathBuf>,
        #[arg(long)]
        ids: Option<String>,
    },
    /// Sequencer: token randomness stats from a file, one token per line.
    Sequencer { file: PathBuf },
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
        /// Checks: xss, sqli, sqli-bool, sqli-time, ssti, cmdi, cmdi-time, ssrf, xxe, ldap, xpath, crlf, cors, host-header, cache, upload, redirect, traversal, deserialization, smuggling, race, stored-xss, auth-bypass, prototype-pollution, graphql-batch, hpp, second-order. Repeatable, empty means all.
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
    /// Export a findings report: html, json, markdown, or bounty
    /// (one finding, --issue ID --platform hackerone|bugcrowd|intigriti).
    Report {
        #[arg(long, default_value = "html")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Finding id for --format bounty.
        #[arg(long)]
        issue: Option<i64>,
        /// hackerone, bugcrowd or intigriti, for --format bounty.
        #[arg(long, default_value = "hackerone")]
        platform: String,
    },
    /// Built-in vulnerable lab targets (localhost only).
    Lab {
        #[command(subcommand)]
        action: LabAction,
    },
    /// Attack graph export: hosts, pages, params, findings (json or svg).
    Graph {
        #[arg(long)]
        out: Option<PathBuf>,
        /// json or svg
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Phone proxy setup: QR code and setup page URL for your phone.
    Phone {
        #[arg(long, default_value_t = 8090)]
        api_port: u16,
        #[arg(long, default_value_t = 8080)]
        proxy_port: u16,
        /// LAN IP override when auto-detection picks the wrong interface.
        #[arg(long)]
        host: Option<String>,
        /// Write the QR code SVG to this file.
        #[arg(long)]
        qr_out: Option<PathBuf>,
    },
    /// Scanner brain: learning stats and false-positive marks.
    Brain {
        #[command(subcommand)]
        action: BrainAction,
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

    /// Browser-driven crawl with local Chromium/Chrome via CDP. JS renders.
    BrowserCrawl {
        seeds: Vec<String>,
        #[arg(long, default_value_t = 50)]
        max_pages: usize,
        #[arg(long, default_value_t = 800)]
        wait_ms: u64,
        #[arg(long = "scope")]
        scope: Vec<String>,
    },
    /// Per-user authorization matrix across stored session users.
    AuthzMatrix {
        url: String,
        #[arg(long, required = true)]
        budget: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Opt-in default credential check against one login form.
    DefaultCreds {
        url: String,
        #[arg(long, default_value = "username")]
        user_field: String,
        #[arg(long, default_value = "password")]
        pass_field: String,
        #[arg(long, required = true)]
        budget: usize,
        /// Confirm you have permission to test this login.
        #[arg(long)]
        i_have_permission: bool,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Sample reset-style tokens and judge predictability (FIPS tests).
    ResetTokens {
        url: String,
        #[arg(long, default_value_t = 20)]
        samples: usize,
        #[arg(long, required = true)]
        budget: usize,
        #[arg(long, default_value = "token[=:\\s\"]+([A-Za-z0-9_-]+)")]
        token_regex: String,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Import Burp XML, ZAP JSON, Caido JSON or HAR into history.
    Import {
        /// burp-xml, zap, caido or har
        kind: String,
        file: PathBuf,
    },
    /// Export history as Burp XML.
    ExportBurpXml {
        file: PathBuf,
        #[arg(long, default_value_t = 5000)]
        limit: i64,
    },
    /// Locator search across history, issues and site map.
    Search {
        query: String,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Save this search under a name.
        #[arg(long)]
        save: Option<String>,
    },
    /// Saved Locator searches.
    Searches,
    /// Inspector: structured view of one history entry.
    Inspect { history_id: i64 },
    /// Logger: all tool traffic with source tags.
    Logger {
        #[arg(long)]
        source: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
    /// Plugins: subprocess (any language) and WASM hooks.
    Plugin {
        #[command(subcommand)]
        action: PluginAction,
    },
    /// Agent hunt mode: AI proposes, human approves, budget and audit.
    Hunt {
        #[command(subcommand)]
        action: HuntAction,
    },
    /// BYOK AI: bring your own key, stored in OS keyring or env only.
    Ai {
        #[command(subcommand)]
        action: AiAction,
    },
    /// Launch Chrome/Chromium/Edge with isolated profile through Fumbo.
    Browser {
        #[command(subcommand)]
        action: BrowserAction,
    },
    /// HTTP/2 raw frame viewer and editor basics.
    H2 {
        #[command(subcommand)]
        action: H2Action,
    },
    /// TLS versions, ALPN, client certificate, upstream proxy.
    Tls {
        #[command(subcommand)]
        action: TlsAction,
    },
    /// Scan config profiles (quick, standard, deep, api, passive-only).
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Cron-like scheduled scans inside Fumbo.
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Export CI YAML (github or gitlab) for a scan profile.
    Ci {
        #[command(subcommand)]
        action: CiAction,
    },
    /// Team collab: comments, assignees, API tokens, project merge.
    Team {
        #[command(subcommand)]
        action: TeamAction,
    },
    /// Inspector in-place parameter editor for one history entry.
    InspectEdit {
        history_id: i64,
        /// Param edit name=value, repeatable (query, form or JSON).
        #[arg(long = "param")]
        params: Vec<String>,
        /// Header edit Name=value, repeatable.
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Send the modified request (scope-gated).
        #[arg(long)]
        send: bool,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Target analysis report from site map, findings and history.
    Analyze {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value = "markdown")]
        format: String,
    },
    /// Check for / silently install updates in place.
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
    /// Built-in Academy lessons using the labs.
    Academy {
        #[command(subcommand)]
        action: AcademyAction,
    },
}

#[derive(Subcommand)]
enum ScoreboardAction {
    /// Print the scoreboard (markdown default).
    Show {
        #[arg(long, default_value = "markdown")]
        format: String,
    },
    /// Export scoreboard proof: markdown, html, json or badge (SVG).
    Export {
        #[arg(long, default_value = "markdown")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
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
    Delete {
        id: i64,
    },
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
    Remove {
        item_id: i64,
    },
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
    /// Add a named session user for the authorization matrix. Cookie value stays in the project file, never listed.
    UserAdd {
        name: String,
        #[arg(long)]
        cookie: String,
        #[arg(long, default_value = "")]
        note: String,
    },
    /// List session users (names only).
    UserList,
    UserRemove {
        name: String,
    },
    /// Add a token extraction rule (regex, jsonpath or header), auto-applied to later requests.
    TokenRuleAdd {
        name: String,
        #[arg(long, default_value = "jsonpath")]
        kind: String,
        #[arg(long)]
        pattern: String,
        #[arg(long, default_value = "Authorization")]
        header_name: String,
        #[arg(long, default_value = "Bearer {token}")]
        header_template: String,
    },
    TokenRuleList,
    /// Add an ordered session rule for tools (proxy,repeater,intruder,
    /// scanner,crawler,hunt or *). Actions: set-header, remove-header,
    /// set-cookie, extract-token.
    RuleAdd {
        name: String,
        #[arg(long, default_value = "*")]
        tools: String,
        #[arg(long, default_value = "set-header")]
        action: String,
        #[arg(long, default_value = "")]
        header: String,
        #[arg(long, default_value = "")]
        value: String,
        #[arg(long, default_value_t = 0)]
        order: i64,
    },
    RuleList,
    RuleRemove {
        name: String,
    },
}

#[derive(Subcommand)]
enum HarAction {
    Export {
        file: PathBuf,
        #[arg(long, default_value_t = 5000)]
        limit: i64,
    },
    Import {
        file: PathBuf,
    },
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
        /// Also run the SMTP listener on this address, e.g. 0.0.0.0:25 on a VPS.
        #[arg(long)]
        smtp_addr: Option<String>,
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
    /// Write self-host deploy bundle (Docker, compose, systemd, install).
    /// You still need a VPS and a domain; no public infra is provided.
    Deploy {
        #[arg(long, default_value = "deploy/oast")]
        out: PathBuf,
        #[arg(long, default_value = "oast.example.com")]
        domain: String,
    },
    /// Diagnose a Collaborator deployment: listeners, DNS live, records needed.
    Doctor {
        #[arg(long)]
        domain: Option<String>,
        /// DNS server to query, e.g. 203.0.113.10:53
        #[arg(long)]
        dns: Option<String>,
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
    /// CORS credentialed-read proof of concept page for a URL.
    Cors {
        url: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Clickbandit-style clickjacking recorder PoC page.
    ClickjackRecorder {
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
enum PluginAction {
    /// List plugins discovered in a directory (default: plugins/).
    List {
        #[arg(long, default_value = "plugins")]
        dir: PathBuf,
    },
    /// Show a registry index file (local JSON, git-hostable).
    Registry { file: PathBuf },
    /// Run a plugin passive hook over history. Sends nothing.
    Passive {
        manifest: PathBuf,
        #[arg(long, default_value_t = 500)]
        limit: i64,
    },
    /// Run a plugin active hook: plugin proposes payload, Fumbo sends baseline/control/probe.
    Active {
        manifest: PathBuf,
        url: String,
        #[arg(long)]
        param: String,
        #[arg(long, required = true)]
        budget: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Run a plugin match-replace hook over text.
    MatchReplace {
        manifest: PathBuf,
        text: String,
        #[arg(long, default_value = "request")]
        target: String,
        #[arg(long, default_value = "body")]
        part: String,
    },
    /// Install from the static registry (local path or git URL),
    /// checksum-verified when the registry pins a sha256.
    Install {
        name: String,
        #[arg(long, default_value = "plugins/registry.json")]
        registry: PathBuf,
        #[arg(long, default_value = "plugins")]
        dir: PathBuf,
    },
    /// Update = reinstall from registry with checksum verification.
    Update {
        name: String,
        #[arg(long, default_value = "plugins/registry.json")]
        registry: PathBuf,
        #[arg(long, default_value = "plugins")]
        dir: PathBuf,
    },
    Remove {
        name: String,
        #[arg(long, default_value = "plugins")]
        dir: PathBuf,
    },
    /// Verify installed bundle against a sha256 (or registry pin).
    Verify {
        name: String,
        #[arg(long, default_value = "plugins")]
        dir: PathBuf,
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long, default_value = "plugins/registry.json")]
        registry: PathBuf,
    },
    /// Print bundle sha256 for a plugin directory (for registry pins).
    Hash { dir: PathBuf },
}

#[derive(Subcommand)]
enum LabAction {
    /// List built-in labs and expected findings.
    List,
    /// Serve one lab on 127.0.0.1 (shop, api, auth). Ctrl-C stops it.
    Serve {
        lab: String,
        /// Port; 0 uses the lab default port.
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
    /// Score project findings against a lab expected list.
    Score {
        lab: String,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
    },
    /// External independent labs (juice-shop, dvga, crapi, dvwa): catalog + run hints.
    External,
    /// Run Fumbo against a running external lab (loopback/scoped) and score it.
    RunExternal {
        lab: String,
        #[arg(long)]
        url: String,
        #[arg(long, required = true)]
        budget: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Deep verified checks (second-order, auth bypass, deserialization, smuggling).
    Deep {
        #[arg(long)]
        url: String,
        #[arg(long, required = true)]
        budget: usize,
        #[arg(long)]
        oast_base: Option<String>,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
}

#[derive(Subcommand)]
enum BrainAction {
    /// Calibration stats per check, host and tech fingerprint.
    Stats,
    /// Mark a finding false positive. It stays visible; ranking drops.
    MarkFp {
        issue_id: i64,
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Clear a false-positive mark.
    Unmark { issue_id: i64 },
    /// Show ranked checks for a host.
    Rank {
        host: String,
        #[arg(long = "check")]
        checks: Vec<String>,
    },
}

#[derive(Subcommand)]
enum HuntAction {
    /// Start a hunt with a goal and a hard request budget.
    Start {
        goal: String,
        #[arg(long, required = true)]
        budget: i64,
    },
    /// Ask BYOK AI for proposals. Queued pending; nothing is sent.
    ProposeAi {
        hunt_id: i64,
    },
    /// Add a proposal manually (also how MCP agents propose).
    Propose {
        hunt_id: i64,
        title: String,
        url: String,
        #[arg(long = "check")]
        checks: Vec<String>,
        #[arg(long, default_value_t = 30)]
        budget: i64,
        #[arg(long, default_value = "")]
        rationale: String,
    },
    /// Approve one proposal and run it inside hunt budget and scope.
    Approve {
        proposal_id: i64,
    },
    Reject {
        proposal_id: i64,
    },
    /// Deterministic planner round: optional crawl seed, passive,
    /// then ranked proposals queued pending. Sends no active traffic.
    Plan {
        hunt_id: i64,
        #[arg(long)]
        seed: Option<String>,
        #[arg(long, default_value_t = 10)]
        max_proposals: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Full hunt round: plan, run only the top N proposals you approve
    /// here, then queue next-round proposals. --approve-top 0 sends
    /// zero active traffic.
    Run {
        hunt_id: i64,
        #[arg(long)]
        seed: Option<String>,
        #[arg(long, default_value_t = 10)]
        max_proposals: usize,
        #[arg(long, default_value_t = 0)]
        approve_top: usize,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Kill switch: no proposal from this hunt can run after this.
    Kill {
        hunt_id: i64,
    },
    Status {
        hunt_id: i64,
    },
    List,
    Audit {
        #[arg(long)]
        hunt_id: Option<i64>,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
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
    /// Auto-detect local AI servers (Ollama, LM Studio) and list models.
    Detect,
    /// Use a local AI model: --provider ollama|lmstudio --model NAME.
    /// No key needed, no data leaves this machine.
    UseLocal {
        #[arg(long, default_value = "ollama")]
        provider: String,
        #[arg(long)]
        model: String,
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

#[derive(Subcommand)]
enum BrowserAction {
    /// Detect Chrome/Chromium/Edge on this machine.
    Detect,
    /// Launch isolated browser profile preconfigured with Fumbo proxy.
    Launch {
        #[arg(long, default_value = "about:blank")]
        url: String,
        #[arg(long, default_value = "127.0.0.1:8080")]
        proxy_addr: String,
        /// LAB ONLY: ignore certificate errors in the isolated profile.
        #[arg(long)]
        insecure_lab: bool,
    },
}

#[derive(Subcommand)]
enum H2Action {
    /// Parse raw HTTP/2 frames from a file (preface skipped).
    Frames { file: PathBuf },
    /// Build one raw HTTP/2 frame, hex output or --out file.
    Build {
        #[arg(long, default_value = "PING")]
        frame_type: String,
        #[arg(long, default_value_t = 0)]
        flags: u8,
        #[arg(long, default_value_t = 0)]
        stream_id: u32,
        #[arg(long, default_value = "")]
        payload_hex: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Inject a raw HEADERS frame into a live h2c connection (scope-gated).
    Inject {
        host: String,
        #[arg(long, default_value_t = 80)]
        port: u16,
        #[arg(long, default_value = "/")]
        path: String,
        #[arg(long = "scope")]
        scope: Vec<String>,
    },
}

#[derive(Subcommand)]
enum TlsAction {
    Show,
    /// Set versions (tls12|tls13|both), ALPN list, upstream proxy
    /// (http://host:port or socks5://host:port), client cert/key files.
    Set {
        #[arg(long)]
        versions: Option<String>,
        /// Comma list, e.g. h2,http/1.1
        #[arg(long)]
        alpn: Option<String>,
        #[arg(long)]
        upstream_proxy: Option<String>,
        #[arg(long)]
        client_cert: Option<PathBuf>,
        #[arg(long)]
        client_key: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ProfileAction {
    List,
    Show {
        name: String,
    },
    /// Save a custom profile from a JSON file.
    Save {
        file: PathBuf,
    },
    /// Crawl seed, passive, then active checks inside profile budget.
    Run {
        name: String,
        seed: String,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
}

#[derive(Subcommand)]
enum ScheduleAction {
    /// Cron: minute hour dom month dow (UTC). Example: "17 3 * * 1"
    Add {
        name: String,
        #[arg(long)]
        cron: String,
        #[arg(long, default_value = "quick")]
        profile: String,
        #[arg(long)]
        seed: String,
    },
    List,
    Remove {
        id: i64,
    },
    /// Run every due schedule now (serve also checks every minute).
    RunDue {
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        insecure_upstream: bool,
    },
}

#[derive(Subcommand)]
enum CiAction {
    Export {
        /// github or gitlab
        platform: String,
        #[arg(long, default_value = "standard")]
        profile: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TeamAction {
    Comment {
        issue_id: i64,
        body: String,
        #[arg(long, default_value = "algorethmpwd")]
        author: String,
        #[arg(long, default_value = "")]
        assignee: String,
    },
    Comments {
        #[arg(long)]
        issue_id: Option<i64>,
    },
    /// Create an API token for the shared hunt queue. Shown once.
    TokenCreate {
        name: String,
    },
    TokenRevoke {
        name: String,
    },
    /// Export project bundle JSON (findings, comments, endpoints).
    Export {
        file: PathBuf,
        #[arg(long)]
        history: bool,
    },
    /// Merge an exported project bundle into this project.
    Import {
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum UpdateAction {
    /// Check for a newer release now (opt-in, never installs).
    Check {
        #[arg(long, default_value = "algorethmpwd/fumbo")]
        repo: String,
        /// Public feed URL (GitHub-release JSON shape). Overrides
        /// FUMBO_UPDATE_FEED and the GitHub API.
        #[arg(long, default_value = "")]
        feed: String,
    },
    /// Download, verify SHA-256 and silently replace this install
    /// in place, then relaunch. No installer wizard. Requires --yes.
    Install {
        #[arg(long, default_value = "algorethmpwd/fumbo")]
        repo: String,
        #[arg(long, default_value = "")]
        feed: String,
        /// Confirm you want to download and silently install.
        #[arg(long)]
        yes: bool,
        /// Download, verify and stage only, do not replace/relaunch.
        #[arg(long)]
        no_launch: bool,
    },
    /// Hidden helper: replace the install from staging, relaunch.
    #[command(hide = true)]
    Apply {
        #[arg(long)]
        staging: PathBuf,
        #[arg(long)]
        install_dir: PathBuf,
        #[arg(long, default_value_t = 0)]
        wait_pid: u32,
        #[arg(long)]
        no_relaunch: bool,
    },
    /// Verify a downloaded file against a SHA-256 checksum.
    Verify {
        file: PathBuf,
        #[arg(long)]
        sha256: String,
    },
}

#[derive(Subcommand)]
enum AcademyAction {
    List,
    Show { lesson_id: String },
}

fn open_state(
    project: &std::path::Path,
    out_of_scope: OutOfScope,
    insecure: bool,
) -> Result<Arc<AppState>> {
    ca::install_crypto_provider();
    let store = Store::open(project)?;
    let ca = Ca::load_or_create(&ca::default_ca_dir())?;
    AppState::new(store, ca, out_of_scope, insecure)
}

fn read_lines(path: &std::path::Path) -> Result<Vec<String>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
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
            let default_port = if resolved_scheme.as_deref() == Some("https") {
                443
            } else {
                80
            };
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
        f.id,
        f.severity,
        f.confidence,
        f.title,
        f.host,
        f.path,
        f.param,
        f.check_id,
        f.history_id,
        f.count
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
            oast_smtp,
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
            if intercept {
                state.set_intercept(true);
            }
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
                state
                    .oast_listeners
                    .write()
                    .unwrap()
                    .push(("http".into(), addr.clone()));
                let listener = tokio::net::TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("binding OAST HTTP {addr}"))?;
                println!(
                    "Fumbo OAST HTTP listening on {addr} (callbacks: http://{addr}/<token>/...)"
                );
                let oast_state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = oast::serve_http(listener, oast_state).await {
                        eprintln!("OAST HTTP error: {e:#}");
                    }
                });
            }
            if let Some(addr) = &oast_dns {
                state
                    .oast_listeners
                    .write()
                    .unwrap()
                    .push(("dns".into(), addr.clone()));
                let socket = tokio::net::UdpSocket::bind(addr)
                    .await
                    .with_context(|| format!("binding OAST DNS {addr}"))?;
                println!("Fumbo OAST DNS listening on {addr} (queries: <token>.<your-domain>)");
                let oast_state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = oast::serve_dns(socket, oast_state).await {
                        eprintln!("OAST DNS error: {e:#}");
                    }
                });
            }
            if let Some(addr) = &oast_smtp {
                state
                    .oast_listeners
                    .write()
                    .unwrap()
                    .push(("smtp".into(), addr.clone()));
                let listener = tokio::net::TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("binding OAST SMTP {addr}"))?;
                println!("Fumbo OAST SMTP listening on {addr} (mail to <token>@your-oast-domain)");
                let oast_state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = oast::serve_smtp(listener, oast_state).await {
                        eprintln!("OAST SMTP error: {e:#}");
                    }
                });
            }
            let api_state = state.clone();
            tokio::spawn(async move {
                if let Err(e) = api::serve_api(api_listener, api_state).await {
                    eprintln!("API server error: {e:#}");
                }
            });
            gaps::spawn_scheduler(state.clone());
            proxy::serve_proxy(proxy_listener, state).await
        }
        Command::Mcp => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            mcp::serve_mcp(state).await
        }
        Command::ScanControl { action } => {
            if action == "recovery" {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&v07::scan_recovery(&state))?
                );
            } else {
                println!("scan {}", v07::scan_control(&action)?);
            }
            Ok(())
        }
        Command::Benchmark { rows } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&v07::history_benchmark(rows)?)?
            );
            Ok(())
        }
        Command::Scoreboard { action } => {
            let (format, out) = match action {
                ScoreboardAction::Show { format } => (format, None),
                ScoreboardAction::Export { format, out } => (format, out),
            };
            let text = v08::scoreboard_export(&format)?;
            match out {
                Some(path) => {
                    std::fs::write(&path, &text)?;
                    println!("scoreboard ({format}) written to {}", path.display());
                }
                None => println!("{text}"),
            }
            Ok(())
        }
        Command::Perf {
            intruder_requests,
            history_rows,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            apply_scope_patterns(&state, &["127.0.0.1".to_string()])?;
            let report = v08::perf_benchmark(&state, intruder_requests, history_rows).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Command::ScopeAudit => {
            println!("{}", serde_json::to_string_pretty(&v08::scope_audit())?);
            Ok(())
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
                        println!(
                            "#{} {} {}://{}:{}{} -> {:?}",
                            e.id, e.method, e.scheme, e.host, e.port, e.path, e.status
                        );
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
                        e.status
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "-".into()),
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
            let outcome =
                tools::send_repeater(&state, &scheme, &host, port, &raw, "repeater").await?;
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
            println!(
                "attack {} sent {} requests",
                outcome.attack_id, outcome.sent
            );
            println!("values\tstatus\tlength\tms\thistory");
            for r in &outcome.results {
                println!(
                    "{}\t{}\t{}\t{}\t#{}",
                    r.position_values,
                    r.status
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "-".into()),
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
                let ea = store
                    .history_one(a)?
                    .ok_or_else(|| anyhow::anyhow!("history {a} not found"))?;
                let eb = store
                    .history_one(b)?
                    .ok_or_else(|| anyhow::anyhow!("history {b} not found"))?;
                (
                    format!("{}{}", ea.resp_head, ea.resp_body),
                    format!("{}{}", eb.resp_head, eb.resp_body),
                )
            } else {
                let l = std::fs::read_to_string(
                    left.ok_or_else(|| anyhow::anyhow!("pass two files or --ids a,b"))?,
                )?;
                let r = std::fs::read_to_string(
                    right.ok_or_else(|| anyhow::anyhow!("pass two files or --ids a,b"))?,
                )?;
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

        Command::Crawl {
            seeds,
            depth,
            max_pages,
            concurrency,
            ignore_robots,
            delay_ms,
            scope,
            insecure_upstream,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner::crawl(
                &state,
                &scanner::CrawlOptions {
                    seeds,
                    max_depth: depth,
                    max_pages,
                    concurrency,
                    ignore_robots,
                    delay_ms,
                },
            )
            .await?;
            println!(
                "crawled {} pages, discovered {} links, skipped {} out of scope",
                outcome.fetched, outcome.discovered, outcome.out_of_scope_skipped
            );
            for url in &outcome.urls {
                println!("  {url}");
            }
            for e in &outcome.errors {
                println!("  error: {e}");
            }
            let passive = scanner::run_passive(&state, 5000)?;
            println!(
                "passive checks: scanned {} exchanges, {} new findings, {} total issues",
                passive.scanned, passive.new_findings, passive.total_findings
            );
            Ok(())
        }
        Command::ScanPassive { limit } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            let outcome = scanner::run_passive(&state, limit)?;
            println!(
                "scanned {} exchanges, {} new findings, {} total issues",
                outcome.scanned, outcome.new_findings, outcome.total_findings
            );
            for f in state.store.lock().unwrap().findings(None, None, 100)? {
                print_finding(&f);
            }
            Ok(())
        }
        Command::ScanActive {
            urls,
            checks,
            budget,
            delay_ms,
            param,
            oast_base,
            scope,
            insecure_upstream,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner::run_active(
                &state,
                &scanner::ActiveOptions {
                    urls,
                    checks,
                    budget,
                    delay_ms,
                    param,
                    oast_base,
                },
            )
            .await?;
            println!(
                "active scan sent {} requests, tested {} check/param pairs",
                outcome.requests_sent,
                outcome.tested.len()
            );
            for t in &outcome.tested {
                println!("  tested: {t}");
            }
            for s in &outcome.skipped {
                println!("  skipped: {s}");
            }
            if outcome.findings.is_empty() {
                println!("no verified findings");
            }
            for f in &outcome.findings {
                print_finding(f);
            }
            Ok(())
        }
        Command::Discover {
            base_url,
            wordlist,
            concurrency,
            delay_ms,
            scope,
            insecure_upstream,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let words: Vec<String> = match &wordlist {
                Some(path) => read_lines(path)?,
                None => scanner::BUILTIN_WORDLIST
                    .iter()
                    .map(|w| w.to_string())
                    .collect(),
            };
            let outcome =
                scanner::discover(&state, &base_url, &words, concurrency, delay_ms).await?;
            println!(
                "tested {} paths, {} interesting",
                outcome.tested,
                outcome.found.len()
            );
            for d in &outcome.found {
                println!(
                    "  {} -> {:?} ({} bytes) {}",
                    d.url, d.status, d.length, d.title
                );
            }
            for e in &outcome.errors {
                println!("  error: {e}");
            }
            Ok(())
        }
        Command::Issues {
            severity,
            host,
            limit,
            id,
        } => {
            let store = Store::open(&cli.project)?;
            if let Some(id) = id {
                match store.finding_one(id)? {
                    Some(f) => print_finding(&f),
                    None => println!("issue {id} not found"),
                }
            } else {
                let findings = store.findings(severity.as_deref(), host.as_deref(), limit)?;
                if findings.is_empty() {
                    println!("no issues. Run crawl or scan-passive first");
                }
                for f in &findings {
                    print_finding(f);
                }
            }
            Ok(())
        }
        Command::Sitemap => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            state
                .store
                .lock()
                .unwrap()
                .sync_endpoints_from_history(&state.scope())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&state.store.lock().unwrap().sitemap_tree()?)?
            );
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
                        println!(
                            "#{} [{}] history #{} {} {}{} -> {:?} color={} tags={} note={}",
                            item.id,
                            item.collection,
                            item.history_id,
                            item.method,
                            item.host,
                            item.path,
                            item.status,
                            item.color,
                            item.tags,
                            item.note
                        );
                    }
                }
                OrganizerAction::Add {
                    collection,
                    history_id,
                    note,
                    color,
                    tags,
                } => {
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
            SessionAction::Set {
                login_ids,
                check_url,
                expect,
            } => {
                let store = Store::open(&cli.project)?;
                let ids: Vec<i64> = login_ids
                    .split(',')
                    .map(|s| s.trim().parse::<i64>())
                    .collect::<std::result::Result<_, _>>()
                    .map_err(|_| anyhow::anyhow!("login ids must be comma-separated numbers"))?;
                store.set_session_config(&fumbo_core::store2::SessionConfig {
                    login_history_ids: ids,
                    check_url,
                    expected_text: expect,
                })?;
                println!("session configured. Note: the login macro replays recorded requests, so credentials in those history entries stay in your project file. Protect it.");
                Ok(())
            }
            SessionAction::Show => {
                let store = Store::open(&cli.project)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&store.session_config()?)?
                );
                Ok(())
            }
            SessionAction::Login {
                scope,
                insecure_upstream,
            } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                apply_scope_patterns(&state, &scope)?;
                let sent = scanner::session_login(&state).await?;
                println!("login macro replayed {sent} requests, cookie jar refreshed");
                Ok(())
            }
            SessionAction::Check {
                scope,
                insecure_upstream,
            } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                apply_scope_patterns(&state, &scope)?;
                let valid = scanner::session_check(&state).await?;
                println!("session valid: {valid}");
                Ok(())
            }
            SessionAction::Cookies => {
                let store = Store::open(&cli.project)?;
                for c in store.cookies()? {
                    println!(
                        "{} @ {}{} secure={} http_only={} host_only={} (value hidden)",
                        c.name, c.domain, c.path, c.secure, c.http_only, c.host_only
                    );
                }
                Ok(())
            }
            SessionAction::ClearCookies => {
                let store = Store::open(&cli.project)?;
                store.clear_cookies()?;
                println!("cookie jar cleared");
                Ok(())
            }
            SessionAction::UserAdd { name, cookie, note } => {
                let store = Store::open(&cli.project)?;
                store.session_user_add(&name, &cookie, &note)?;
                println!("session user {name} saved (cookie value hidden, stored in project file)");
                Ok(())
            }
            SessionAction::UserList => {
                let store = Store::open(&cli.project)?;
                for user in store.session_users()? {
                    println!("{} {}", user.name, user.note);
                }
                Ok(())
            }
            SessionAction::UserRemove { name } => {
                let store = Store::open(&cli.project)?;
                store.session_user_remove(&name)?;
                println!("session user {name} removed");
                Ok(())
            }
            SessionAction::TokenRuleAdd {
                name,
                kind,
                pattern,
                header_name,
                header_template,
            } => {
                let store = Store::open(&cli.project)?;
                store.token_rule_add(&fumbo_core::phase4::TokenRule {
                    name: name.clone(),
                    kind,
                    pattern,
                    header_name,
                    header_template,
                })?;
                println!("token rule {name} saved; extracted tokens auto-apply to later scanner requests");
                Ok(())
            }
            SessionAction::TokenRuleList => {
                let store = Store::open(&cli.project)?;
                for rule in store.token_rules()? {
                    println!(
                        "{} {} {} -> {}: {}",
                        rule.name, rule.kind, rule.pattern, rule.header_name, rule.header_template
                    );
                }
                Ok(())
            }
            SessionAction::RuleAdd {
                name,
                tools,
                action,
                header,
                value,
                order,
            } => {
                let store = Store::open(&cli.project)?;
                let rule = fumbo_core::v06::SessionRule {
                    name: name.clone(),
                    tools: tools.split(',').map(|t| t.trim().to_string()).collect(),
                    action,
                    header,
                    value,
                    order,
                };
                store.session_rule_add(&rule)?;
                println!("session rule {name} added (applies in order per tool)");
                Ok(())
            }
            SessionAction::RuleList => {
                let store = Store::open(&cli.project)?;
                for rule in store.session_rules()? {
                    println!(
                        "{} order={} tools={:?} {} {}={}",
                        rule.name, rule.order, rule.tools, rule.action, rule.header, rule.value
                    );
                }
                Ok(())
            }
            SessionAction::RuleRemove { name } => {
                let store = Store::open(&cli.project)?;
                store.session_rule_remove(&name)?;
                println!("session rule {name} removed");
                Ok(())
            }
        },
        Command::Har { action } => {
            let store = Store::open(&cli.project)?;
            match action {
                HarAction::Export { file, limit } => {
                    let mut entries = store.history(&HistoryFilter {
                        limit: Some(limit),
                        ..Default::default()
                    })?;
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
                        store.add_history(
                            "har-import",
                            &ex.scheme,
                            &ex.host,
                            ex.port,
                            &ex.req,
                            ex.resp.as_ref(),
                            ex.duration_ms,
                            "",
                        )?;
                        count += 1;
                    }
                    println!("imported {count} entries from {}", file.display());
                }
            }
            Ok(())
        }

        Command::Oast { action } => {
            match action {
                OastAction::Serve {
                    http_addr,
                    dns_addr,
                    domain,
                    smtp_addr,
                } => {
                    let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                    let http_listener = tokio::net::TcpListener::bind(&http_addr)
                        .await
                        .with_context(|| format!("binding OAST HTTP {http_addr}"))?;
                    let dns_socket = tokio::net::UdpSocket::bind(&dns_addr)
                        .await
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
                    if let Some(addr) = &smtp_addr {
                        let listener = tokio::net::TcpListener::bind(addr)
                            .await
                            .with_context(|| format!("binding OAST SMTP {addr}"))?;
                        println!("Fumbo OAST SMTP on {addr} (mail to <token>@your-oast-domain)");
                        let smtp_state = state.clone();
                        tokio::spawn(async move {
                            if let Err(e) = oast::serve_smtp(listener, smtp_state).await {
                                eprintln!("OAST SMTP error: {e:#}");
                            }
                        });
                    }
                    oast::serve_http(http_listener, state).await
                }
                OastAction::Token { note } => {
                    let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                    let token = oast::new_token(&state, &note)?;
                    println!("{token}");
                    println!(
                        "HTTP callback path: /{token}/...   DNS label: {token}.<your-oast-domain>"
                    );
                    Ok(())
                }
                OastAction::List { token, limit } => {
                    let store = Store::open(&cli.project)?;
                    for i in store.oast_interactions(token.as_deref(), limit)? {
                        println!(
                            "#{} {} {} token={} from {} {}",
                            i.id,
                            i.ts,
                            i.protocol,
                            i.token,
                            i.source_ip,
                            i.detail.lines().next().unwrap_or("")
                        );
                    }
                    Ok(())
                }
                OastAction::Deploy { out, domain } => {
                    let files = gaps::oast_deploy_write(&out, &domain)?;
                    for file in files {
                        println!("wrote {file}");
                    }
                    println!("You still need a VPS and a domain. Fumbo runs no public Collaborator infra.");
                    println!(
                        "Set FUMBO_OAST_AUTH_TOKEN before running; see {}/README.md",
                        out.display()
                    );
                    Ok(())
                }
                OastAction::Doctor { domain, dns } => {
                    let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                    let out = v07::oast_doctor(&state, domain.as_deref(), dns.as_deref()).await;
                    println!("{}", serde_json::to_string_pretty(&out)?);
                    Ok(())
                }
            }
        }
        Command::Report {
            format,
            out,
            issue,
            platform,
        } => {
            let store = Store::open(&cli.project)?;
            if format == "bounty" {
                let issue_id = issue.ok_or_else(|| {
                    anyhow::anyhow!(
                        "bounty report needs --issue ID --platform hackerone|bugcrowd|intigriti"
                    )
                })?;
                let finding = store
                    .finding_one(issue_id)?
                    .ok_or_else(|| anyhow::anyhow!("issue {issue_id} not found"))?;
                let history = if finding.history_id > 0 {
                    store.history_one(finding.history_id)?
                } else {
                    None
                };
                let text = fumbo_core::v05::bounty_report(&finding, history.as_ref(), &platform)?;
                match out {
                    Some(path) => {
                        std::fs::write(&path, &text)?;
                        println!(
                            "bounty report for issue {issue_id} written to {}",
                            path.display()
                        );
                    }
                    None => println!("{text}"),
                }
                return Ok(());
            }
            if format == "target-analysis" {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                let analysis = gaps::analysis(&state)?;
                let text = fumbo_core::v06::target_analysis_markdown(&analysis);
                match out {
                    Some(path) => {
                        std::fs::write(&path, &text)?;
                        println!("target analysis written to {}", path.display());
                    }
                    None => println!("{text}"),
                }
                return Ok(());
            }
            let findings = store.findings(None, None, 10000)?;
            let data = fumbo_core::phase3::report_data(store.scope()?.patterns, findings);
            let text = match format.as_str() {
                "json" => fumbo_core::phase3::report_json(&data),
                "markdown" | "md" => fumbo_core::phase3::report_markdown(&data),
                "html" => fumbo_core::phase3::report_html(&data),
                other => {
                    return Err(anyhow::anyhow!(
                        "unknown report format {other}. Use html, json or markdown"
                    ))
                }
            };
            match out {
                Some(path) => {
                    std::fs::write(&path, &text)?;
                    println!(
                        "report with {} findings written to {}",
                        data.total,
                        path.display()
                    );
                }
                None => println!("{text}"),
            }
            Ok(())
        }
        Command::ImportApi {
            file,
            kind,
            base,
            send,
            budget,
            scope,
            insecure_upstream,
        } => {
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
                println!(
                    "passive checks: {} new findings, {} total",
                    passive.new_findings, passive.total_findings
                );
            }
            Ok(())
        }
        Command::Graphql {
            url,
            budget,
            scope,
            insecure_upstream,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner3::graphql_check(&state, &url, budget).await?;
            println!(
                "graphql check sent {} requests, introspection={}, suggestions={}, types={:?}",
                outcome.requests_sent, outcome.introspection, outcome.suggestions, outcome.types
            );
            for f in &outcome.findings {
                println!("[{}] {} - {}", f.severity, f.title, f.evidence);
            }
            Ok(())
        }
        Command::ParamMine {
            url,
            budget,
            delay_ms,
            scope,
            insecure_upstream,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner3::param_mine(&state, &url, budget, delay_ms).await?;
            println!(
                "param mining sent {} requests, found {} candidates",
                outcome.requests_sent,
                outcome.found.len()
            );
            for f in &outcome.found {
                println!(
                    "  {} {} status={:?} length={} history #{}",
                    f.kind, f.name, f.status, f.length, f.history_id
                );
            }
            Ok(())
        }
        Command::Idor {
            url,
            cookie_a,
            cookie_b,
            budget,
            scope,
            insecure_upstream,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome =
                scanner3::idor_compare(&state, &url, &cookie_a, &cookie_b, budget).await?;
            println!(
                "idor compare: A={:?} B={:?} anonymous={:?} similar={}",
                outcome.status_a, outcome.status_b, outcome.status_none, outcome.similar
            );
            match &outcome.finding {
                Some(f) => println!(
                    "[{}|{}] {} - {}",
                    f.severity, f.confidence, f.title, f.evidence
                ),
                None => println!("no IDOR hint. Confirm manually with object ids you do not own."),
            }
            Ok(())
        }
        Command::Poc { action } => {
            let (html, out) = match action {
                PocAction::Csrf { history_id, out } => {
                    let store = Store::open(&cli.project)?;
                    let entry = store
                        .history_one(history_id)?
                        .ok_or_else(|| anyhow::anyhow!("history id {history_id} not found"))?;
                    (fumbo_core::phase3::csrf_poc(&entry), out)
                }
                PocAction::Frame { url, out } => (fumbo_core::phase3::frame_poc(&url), out),
                PocAction::Cors { url, out } => (fumbo_core::phase4::cors_poc(&url), out),
                PocAction::ClickjackRecorder { url, out } => {
                    (fumbo_core::v06::clickjack_recorder_poc(&url), out)
                }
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
            ChecksAction::Run {
                file,
                urls,
                budget,
                scope,
                insecure_upstream,
            } => {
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
            let entries = store.history(&HistoryFilter {
                limit: Some(limit),
                ..Default::default()
            })?;
            let mut matched = 0;
            for e in &entries {
                if fumbo_core::phase3::filter_matches(&expr, e)? {
                    matched += 1;
                    println!(
                        "#{}\t{}\t{}://{}:{}{}\t{:?}",
                        e.id, e.method, e.scheme, e.host, e.port, e.path, e.status
                    );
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
                println!(
                    "no JWT issues found by offline checks (alg, expiry, weak secret dictionary)"
                );
            }
            for issue in &issues {
                println!(
                    "[{}] {} ({}) - {}",
                    issue.severity, issue.title, issue.check_id, issue.evidence
                );
            }
            Ok(())
        }
        Command::Ws { action } => match action {
            WsAction::List { history_id, limit } => {
                let store = Store::open(&cli.project)?;
                for f in store.ws_frames(history_id, limit)? {
                    println!(
                        "#{} {} history #{} {} opcode={} len={} {}",
                        f.id,
                        f.ts,
                        f.history_id,
                        f.direction,
                        f.opcode,
                        f.length,
                        f.payload.chars().take(120).collect::<String>()
                    );
                }
                Ok(())
            }
        },
        Command::Dom { action } => match action {
            DomAction::List { limit } => {
                let store = Store::open(&cli.project)?;
                for r in store.dom_reports(limit)? {
                    println!(
                        "#{} {} {} sink={} source={} {}",
                        r.id, r.ts, r.page_url, r.sink, r.source, r.detail
                    );
                }
                Ok(())
            }
            DomAction::Snippet => {
                println!("{}", include_str!("../assets/dom-snippet.js"));
                Ok(())
            }
        },

        Command::BrowserCrawl {
            seeds,
            max_pages,
            wait_ms,
            scope,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = cdp::browser_crawl(
                &state,
                &cdp::BrowserCrawlOptions {
                    seeds,
                    max_pages,
                    wait_ms,
                },
            )
            .await?;
            println!(
                "browser crawl via {}: visited {}, discovered {}, out-of-scope skipped {}",
                outcome.browser, outcome.visited, outcome.discovered, outcome.out_of_scope_skipped
            );
            for url in &outcome.urls {
                println!("  {url}");
            }
            for error in &outcome.errors {
                println!("  error: {error}");
            }
            let passive = scanner::run_passive(&state, 5000)?;
            println!(
                "passive checks: {} new findings, {} total",
                passive.new_findings, passive.total_findings
            );
            Ok(())
        }
        Command::AuthzMatrix {
            url,
            budget,
            scope,
            insecure_upstream,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner4::authz_matrix(&state, &url, budget).await?;
            for row in &outcome.rows {
                println!(
                    "{}\tstatus={:?}\t{} bytes\tsimilar_to_first={}\thistory #{}",
                    row.user, row.status, row.length, row.similar_to_first, row.history_id
                );
            }
            match &outcome.finding {
                Some(f) => println!(
                    "[{}|{}] {} - {}",
                    f.severity, f.confidence, f.title, f.evidence
                ),
                None => println!("no authorization matrix hint"),
            }
            Ok(())
        }
        Command::DefaultCreds {
            url,
            user_field,
            pass_field,
            budget,
            i_have_permission,
            scope,
            insecure_upstream,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let outcome = scanner4::default_creds_check(
                &state,
                &url,
                &user_field,
                &pass_field,
                budget,
                i_have_permission,
            )
            .await?;
            println!(
                "default creds: sent {}, tried {:?}",
                outcome.requests_sent, outcome.tried
            );
            match &outcome.finding {
                Some(f) => println!(
                    "[{}|{}] {} - {}",
                    f.severity, f.confidence, f.title, f.evidence
                ),
                None => println!("no default credentials accepted"),
            }
            Ok(())
        }
        Command::ResetTokens {
            url,
            samples,
            budget,
            token_regex,
            scope,
            insecure_upstream,
        } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let verdict =
                scanner4::reset_token_sample(&state, &url, samples, budget, &token_regex).await?;
            println!("{}", serde_json::to_string_pretty(&verdict)?);
            Ok(())
        }
        Command::Import { kind, file } => {
            let store = Store::open(&cli.project)?;
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let exchanges = match kind.as_str() {
                "burp-xml" | "burp" => fumbo_core::phase4::burp_xml_import(&text)?,
                "zap" => fumbo_core::phase4::zap_json_import(&text)?,
                "caido" => fumbo_core::phase4::caido_import(&text)?,
                "har" => {
                    let value: serde_json::Value = serde_json::from_str(&text)?;
                    fumbo_core::findings::har_import(&value)?
                }
                other => {
                    return Err(anyhow::anyhow!(
                        "unknown import kind {other}. Use burp-xml, zap, caido or har"
                    ))
                }
            };
            let mut count = 0;
            for ex in &exchanges {
                store.add_history(
                    &format!("{kind}-import"),
                    &ex.scheme,
                    &ex.host,
                    ex.port,
                    &ex.req,
                    ex.resp.as_ref(),
                    ex.duration_ms,
                    "",
                )?;
                count += 1;
            }
            println!("imported {count} entries from {}", file.display());
            Ok(())
        }
        Command::ExportBurpXml { file, limit } => {
            let store = Store::open(&cli.project)?;
            let mut entries = store.history(&HistoryFilter {
                limit: Some(limit),
                ..Default::default()
            })?;
            entries.reverse();
            std::fs::write(&file, fumbo_core::phase4::burp_xml_export(&entries))?;
            println!(
                "exported {} entries as Burp XML to {}",
                entries.len(),
                file.display()
            );
            Ok(())
        }
        Command::Search { query, limit, save } => {
            let store = Store::open(&cli.project)?;
            if let Some(name) = &save {
                store.saved_search_add(name, &query)?;
                println!("saved search {name}");
            }
            let history = store.history(&HistoryFilter {
                limit: Some(5000),
                ..Default::default()
            })?;
            let findings = store.findings(None, None, 10000)?;
            let endpoints = store.endpoints(None)?;
            let hits =
                fumbo_core::phase4::locator_search(&query, &history, &findings, &endpoints, limit);
            println!("{}", serde_json::to_string_pretty(&hits)?);
            Ok(())
        }
        Command::Searches => {
            let store = Store::open(&cli.project)?;
            for search in store.saved_searches()? {
                println!("{}\t{}", search.name, search.query);
            }
            Ok(())
        }
        Command::Inspect { history_id } => {
            let store = Store::open(&cli.project)?;
            let entry = store
                .history_one(history_id)?
                .ok_or_else(|| anyhow::anyhow!("history id {history_id} not found"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&fumbo_core::phase4::inspect_entry(&entry))?
            );
            Ok(())
        }
        Command::Logger { source, limit } => {
            let store = Store::open(&cli.project)?;
            let entries = store.history(&HistoryFilter {
                limit: Some(limit),
                ..Default::default()
            })?;
            for e in entries
                .iter()
                .filter(|e| source.as_deref().map(|s| e.source == s).unwrap_or(true))
            {
                println!(
                    "#{}\t{}\t{}\t{}://{}:{}{}\t{:?}\t{}ms",
                    e.id, e.ts, e.source, e.scheme, e.host, e.port, e.path, e.status, e.duration_ms
                );
            }
            Ok(())
        }
        Command::Plugin { action } => match action {
            PluginAction::List { dir } => {
                let found = plugins::discover_plugins(&dir)?;
                if found.is_empty() {
                    println!(
                        "no plugins in {} (expected <name>/plugin.json)",
                        dir.display()
                    );
                }
                for (manifest, path) in found {
                    println!(
                        "{} {} hooks={:?} {} ({})",
                        manifest.name,
                        manifest.version,
                        manifest.hooks,
                        manifest.description,
                        path.display()
                    );
                }
                Ok(())
            }
            PluginAction::Registry { file } => {
                let text = std::fs::read_to_string(&file)?;
                for entry in fumbo_core::phase4::parse_registry(&text)? {
                    println!(
                        "{} {} hooks={:?} {} - {}",
                        entry.name, entry.version, entry.hooks, entry.source, entry.description
                    );
                }
                Ok(())
            }
            PluginAction::Passive { manifest, limit } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                let (manifest, dir) = plugins::load_manifest(&manifest)?;
                let findings = plugins::run_plugin_passive(&state, &manifest, &dir, limit)?;
                println!(
                    "plugin {} passive: {} findings",
                    manifest.name,
                    findings.len()
                );
                for f in &findings {
                    println!("[{}] {} - {}", f.severity, f.title, f.evidence);
                }
                Ok(())
            }
            PluginAction::Active {
                manifest,
                url,
                param,
                budget,
                scope,
                insecure_upstream,
            } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                apply_scope_patterns(&state, &scope)?;
                let (manifest, dir) = plugins::load_manifest(&manifest)?;
                let options = scanner::ActiveOptions {
                    urls: vec![url.clone()],
                    checks: vec![],
                    budget,
                    delay_ms: 0,
                    param: Some(param.clone()),
                    oast_base: None,
                };
                let (sent, finding) =
                    plugins::run_plugin_active(&state, &manifest, &dir, &url, &param, &options)
                        .await?;
                println!("plugin {} active: sent {sent} requests", manifest.name);
                match &finding {
                    Some(f) => println!(
                        "[{}|{}] {} - {}",
                        f.severity, f.confidence, f.title, f.evidence
                    ),
                    None => println!("no plugin finding"),
                }
                Ok(())
            }
            PluginAction::MatchReplace {
                manifest,
                text,
                target,
                part,
            } => {
                let (manifest, dir) = plugins::load_manifest(&manifest)?;
                println!(
                    "{}",
                    plugins::run_plugin_match_replace(&manifest, &dir, &target, &part, &text)?
                );
                Ok(())
            }
            PluginAction::Install {
                name,
                registry,
                dir,
            }
            | PluginAction::Update {
                name,
                registry,
                dir,
            } => {
                let reg = gaps::load_registry(&registry)?;
                let entry = reg
                    .plugins
                    .iter()
                    .find(|e| e.name == name)
                    .ok_or_else(|| anyhow::anyhow!("plugin {name} not in registry"))?;
                let outcome = gaps::plugin_install(entry, &dir)?;
                println!(
                    "installed {} {} to {} sha256={} checksum_verified={}",
                    outcome.name,
                    outcome.version,
                    outcome.installed_to,
                    outcome.sha256,
                    outcome.checksum_verified
                );
                println!("{}", outcome.warning);
                Ok(())
            }
            PluginAction::Remove { name, dir } => {
                gaps::plugin_remove(&name, &dir)?;
                println!("plugin {name} removed from {}", dir.display());
                Ok(())
            }
            PluginAction::Verify {
                name,
                dir,
                sha256,
                registry,
            } => {
                let expected = match sha256 {
                    Some(value) => value,
                    None => {
                        let reg = gaps::load_registry(&registry)?;
                        reg.plugins
                            .iter()
                            .find(|e| e.name == name)
                            .map(|e| e.sha256.clone())
                            .filter(|v| !v.is_empty())
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "no --sha256 given and registry has no pin for {name}"
                                )
                            })?
                    }
                };
                if gaps::plugin_verify(&name, &dir, &expected)? {
                    println!("plugin {name} checksum OK");
                    Ok(())
                } else {
                    Err(anyhow::anyhow!(
                        "plugin {name} checksum MISMATCH. Do not run it."
                    ))
                }
            }
            PluginAction::Hash { dir } => {
                println!("{}", gaps::bundle_hash_dir(&dir)?);
                Ok(())
            }
        },
        Command::Lab { action } => match action {
            LabAction::List => {
                for def in fumbo_core::v05::lab_defs() {
                    println!(
                        "{} - {} (default port {}, localhost only)\n  {}\n  expected: {}",
                        def.id,
                        def.name,
                        def.default_port,
                        def.description,
                        def.expected.join(", ")
                    );
                }
                Ok(())
            }
            LabAction::Serve { lab, port } => {
                let running = labs::start_lab(&lab, port, labs::LabState::default()).await?;
                println!(
                    "Fumbo lab '{}' serving at {} (127.0.0.1 only, intentionally vulnerable)",
                    running.id, running.url
                );
                println!("Scan it: fumbo serve --scope 127.0.0.1, crawl {}, then Active scan. Score: fumbo lab score {}", running.url, running.id);
                println!("Reset: GET {}__reset - Ctrl-C stops the lab.", running.url);
                tokio::signal::ctrl_c().await?;
                Ok(())
            }
            LabAction::Score { lab, host } => {
                let store = Store::open(&cli.project)?;
                let findings = store.findings(None, None, 5000)?;
                let score = fumbo_core::v05::lab_score(&lab, &findings, Some(&host))?;
                println!(
                    "lab {} score: {}% ({}/{} expected findings)",
                    score.lab,
                    score.score_percent,
                    score.found.len(),
                    score.expected.len()
                );
                println!("  found: {}", score.found.join(", "));
                println!("  missing: {}", score.missing.join(", "));
                Ok(())
            }
            LabAction::External => {
                for lab in v07::external_labs() {
                    println!(
                        "{} - {}\n  source: {}\n  run: {}\n  expected checks: {}",
                        lab.id,
                        lab.name,
                        lab.source,
                        lab.run_hint,
                        lab.expected_checks.join(", ")
                    );
                }
                println!(
                    "Loopback only, synthetic accounts. Synthetic labs never prove beating Burp."
                );
                Ok(())
            }
            LabAction::RunExternal {
                lab,
                url,
                budget,
                scope,
                insecure_upstream,
            } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                if !scope.is_empty() {
                    state.set_scope(Scope::new(scope))?;
                }
                let score = v07::run_external_lab(&state, &lab, &url, budget).await?;
                println!("{}", serde_json::to_string_pretty(&score)?);
                Ok(())
            }
            LabAction::Deep {
                url,
                budget,
                oast_base,
                scope,
                insecure_upstream,
            } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                if !scope.is_empty() {
                    state.set_scope(Scope::new(scope))?;
                }
                let out = v07::run_deep_checks(&state, &url, budget, oast_base.as_deref()).await?;
                println!("{}", serde_json::to_string_pretty(&out)?);
                Ok(())
            }
        },
        Command::Graph { out, format } => {
            let store = Store::open(&cli.project)?;
            let scope = store.scope()?;
            let _ = store.sync_endpoints_from_history(&scope);
            let graph = fumbo_core::v05::build_graph(
                &store.endpoints(None)?,
                &store.findings(None, None, 5000)?,
                &store.history(&HistoryFilter {
                    limit: Some(1000),
                    ..Default::default()
                })?,
            );
            let text = if format == "svg" {
                v08::graph_svg(&graph)
            } else {
                serde_json::to_string_pretty(&graph)?
            };
            match out {
                Some(path) => {
                    std::fs::write(&path, &text)?;
                    println!(
                        "attack graph: {} nodes, {} edges written to {}",
                        graph.nodes.len(),
                        graph.edges.len(),
                        path.display()
                    );
                }
                None => println!("{text}"),
            }
            Ok(())
        }
        Command::Phone {
            api_port,
            proxy_port,
            host,
            qr_out,
        } => {
            let setup = phone::phone_setup(api_port, proxy_port, host.as_deref())?;
            println!("Phone setup page: {}", setup.setup_url);
            println!(
                "Proxy for the phone: {}:{}",
                setup.proxy_host, setup.proxy_port
            );
            for warning in &setup.warnings {
                println!("- {warning}");
            }
            match qr_out {
                Some(path) => {
                    std::fs::write(&path, &setup.qr_svg)?;
                    println!(
                        "QR code SVG written to {} (open it and scan with the phone camera)",
                        path.display()
                    );
                }
                None => {
                    println!("QR code is in the UI Phone tab, or rerun with --qr-out phone-qr.svg")
                }
            }
            Ok(())
        }
        Command::Brain { action } => match action {
            BrainAction::Stats => {
                let store = Store::open(&cli.project)?;
                let stats = store.brain_stats()?;
                if stats.is_empty() {
                    println!("no brain outcomes yet. Run active scans and mark false positives; stats appear here.");
                }
                for stat in stats {
                    println!(
                        "{} on {} [{}]: confirmed={} false_positives={} no_finding={} precision={:.2} score={:.2}",
                        stat.check_id, stat.host, stat.fingerprint, stat.confirmed,
                        stat.false_positives, stat.no_finding, stat.precision, stat.score
                    );
                }
                Ok(())
            }
            BrainAction::MarkFp { issue_id, note } => {
                let store = Store::open(&cli.project)?;
                store.brain_mark_finding(issue_id, true, &note)?;
                println!("finding {issue_id} marked false positive. It stays visible; the brain demotes its check in future plans.");
                Ok(())
            }
            BrainAction::Unmark { issue_id } => {
                let store = Store::open(&cli.project)?;
                store.brain_mark_finding(issue_id, false, "")?;
                println!("finding {issue_id} false-positive mark cleared");
                Ok(())
            }
            BrainAction::Rank { host, checks } => {
                let store = Store::open(&cli.project)?;
                let checks = if checks.is_empty() {
                    vec![
                        "xss".into(),
                        "sqli".into(),
                        "redirect".into(),
                        "traversal".into(),
                        "cors".into(),
                        "ssti".into(),
                    ]
                } else {
                    checks
                };
                for ranked in store.brain_rank(&checks, &host, "unknown")? {
                    println!("{:.2} {} - {}", ranked.score, ranked.check, ranked.note);
                }
                Ok(())
            }
        },
        Command::Hunt { action } => match action {
            HuntAction::Start { goal, budget } => {
                let store = Store::open(&cli.project)?;
                let id = store.hunt_create(&goal, budget)?;
                println!("hunt {id} started: {goal} (budget {budget} requests). Proposals need your approval before anything is sent.");
                Ok(())
            }
            HuntAction::ProposeAi { hunt_id } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                let ids = hunt::hunt_propose_ai(&state, hunt_id).await?;
                println!("AI queued {} pending proposals: {:?}. Review with: fumbo hunt status {hunt_id}", ids.len(), ids);
                Ok(())
            }
            HuntAction::Propose {
                hunt_id,
                title,
                url,
                checks,
                budget,
                rationale,
            } => {
                let store = Store::open(&cli.project)?;
                let id = store
                    .hunt_propose(hunt_id, &title, &url, &checks, budget, &rationale, "human")?;
                println!("proposal {id} pending approval");
                Ok(())
            }
            HuntAction::Approve { proposal_id } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                let result = hunt::hunt_approve(&state, proposal_id, "human").await?;
                println!("{}", serde_json::to_string_pretty(&result)?);
                Ok(())
            }
            HuntAction::Reject { proposal_id } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                hunt::hunt_reject(&state, proposal_id, "human")?;
                println!("proposal {proposal_id} rejected; nothing was sent");
                Ok(())
            }
            HuntAction::Plan {
                hunt_id,
                seed,
                max_proposals,
                scope,
                insecure_upstream,
            } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                apply_scope_patterns(&state, &scope)?;
                let outcome =
                    hunt::hunt_plan(&state, hunt_id, seed.as_deref(), max_proposals, "planner")
                        .await?;
                println!("{}", serde_json::to_string_pretty(&outcome)?);
                println!("proposals are pending; approve with: fumbo hunt approve <proposal_id>");
                Ok(())
            }
            HuntAction::Run {
                hunt_id,
                seed,
                max_proposals,
                approve_top,
                scope,
                insecure_upstream,
            } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                apply_scope_patterns(&state, &scope)?;
                let outcome = hunt::hunt_run(
                    &state,
                    hunt_id,
                    seed.as_deref(),
                    max_proposals,
                    approve_top,
                    "human",
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&outcome)?);
                Ok(())
            }
            HuntAction::Kill { hunt_id } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                hunt::hunt_kill(&state, hunt_id, "human")?;
                println!("hunt {hunt_id} killed; no further proposals can run");
                Ok(())
            }
            HuntAction::Status { hunt_id } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&hunt::hunt_status(&state, hunt_id)?)?
                );
                Ok(())
            }
            HuntAction::List => {
                let store = Store::open(&cli.project)?;
                for hunt in store.hunts(50)? {
                    println!(
                        "#{} [{}] spent {}/{} {}",
                        hunt.id, hunt.status, hunt.spent, hunt.budget, hunt.goal
                    );
                }
                Ok(())
            }
            HuntAction::Audit { hunt_id, limit } => {
                let store = Store::open(&cli.project)?;
                for entry in store.audit_log(hunt_id, limit)? {
                    println!(
                        "#{} {} hunt={} {} {} {}",
                        entry.id, entry.ts, entry.hunt_id, entry.actor, entry.action, entry.detail
                    );
                }
                Ok(())
            }
        },
        Command::Browser { action } => match action {
            BrowserAction::Detect => {
                match gaps::find_browser() {
                    Some(path) => println!("browser: {}", path.display()),
                    None => println!(
                        "no Chrome/Chromium/Edge found. Install Chromium (free) or set FUMBO_CHROME."
                    ),
                }
                Ok(())
            }
            BrowserAction::Launch {
                url,
                proxy_addr,
                insecure_lab,
            } => {
                let launch = gaps::launch_browser(&url, &proxy_addr, insecure_lab)?;
                println!("launched {} profile {}", launch.browser, launch.profile_dir);
                println!("args: {:?}", launch.args);
                println!("{}", launch.note);
                Ok(())
            }
        },
        Command::H2 { action } => {
            match action {
                H2Action::Frames { file } => {
                    let data = std::fs::read(&file)?;
                    for frame in fumbo_core::v06::parse_h2_frames(&data) {
                        println!(
                            "{} stream={} flags={} len={} payload={}",
                            frame.frame_type,
                            frame.stream_id,
                            frame.flags,
                            frame.length,
                            frame.payload_hex
                        );
                    }
                    Ok(())
                }
                H2Action::Build {
                    frame_type,
                    flags,
                    stream_id,
                    payload_hex,
                    out,
                } => {
                    let payload: Vec<u8> = (0..payload_hex.len())
                        .step_by(2)
                        .filter_map(|i| u8::from_str_radix(payload_hex.get(i..i + 2)?, 16).ok())
                        .collect();
                    let frame =
                        fumbo_core::v06::build_h2_frame(&frame_type, flags, stream_id, &payload)?;
                    match out {
                        Some(path) => {
                            std::fs::write(&path, &frame)?;
                            println!("frame written to {}", path.display());
                        }
                        None => println!(
                            "{}",
                            frame.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        ),
                    }
                    println!("note: use fumbo h2 inject for live frame injection into an h2c connection.");
                    Ok(())
                }
                H2Action::Inject {
                    host,
                    port,
                    path,
                    scope,
                } => {
                    let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                    if !scope.is_empty() {
                        state.set_scope(Scope::new(scope))?;
                    }
                    let out = v07::h2_inject(&state, &host, port, &path).await?;
                    println!("{}", serde_json::to_string_pretty(&out)?);
                    Ok(())
                }
            }
        }
        Command::Tls { action } => {
            match action {
                TlsAction::Show => {
                    let store = Store::open(&cli.project)?;
                    let settings = store.tls_settings()?;
                    println!("versions: {}", settings.versions);
                    println!("alpn: {:?}", settings.alpn);
                    println!(
                        "upstream_proxy: {}",
                        if settings.upstream_proxy.is_empty() {
                            "(none)"
                        } else {
                            &settings.upstream_proxy
                        }
                    );
                    println!(
                        "client_cert: {}",
                        if settings.client_cert_pem.is_empty() {
                            "(none)"
                        } else {
                            "(set)"
                        }
                    );
                    println!(
                        "client_key: {}",
                        if settings.client_key_pem.is_empty() {
                            "(none)"
                        } else {
                            "(set, hidden; stored in project file, treat it as a secret)"
                        }
                    );
                    Ok(())
                }
                TlsAction::Set {
                    versions,
                    alpn,
                    upstream_proxy,
                    client_cert,
                    client_key,
                } => {
                    let store = Store::open(&cli.project)?;
                    let mut settings = store.tls_settings()?;
                    if let Some(v) = versions {
                        settings.versions = v;
                    }
                    if let Some(a) = alpn {
                        settings.alpn = a.split(',').map(|s| s.trim().to_string()).collect();
                    }
                    if let Some(u) = upstream_proxy {
                        settings.upstream_proxy = u;
                    }
                    if let Some(path) = client_cert {
                        settings.client_cert_pem = std::fs::read_to_string(&path)?;
                    }
                    if let Some(path) = client_key {
                        settings.client_key_pem = std::fs::read_to_string(&path)?;
                    }
                    // Validate config builds before saving.
                    let _ = fumbo::client::tls_client_config_settings(false, &settings)?;
                    store.tls_settings_save(&settings)?;
                    println!("TLS settings saved. They apply to new connections in serve/repeater/scanner.");
                    Ok(())
                }
            }
        }
        Command::Profile { action } => match action {
            ProfileAction::List => {
                let store = Store::open(&cli.project)?;
                for profile in store.profiles()? {
                    println!(
                        "{} budget={} depth={} max_pages={} checks={:?} - {}",
                        profile.name,
                        profile.budget,
                        profile.depth,
                        profile.max_pages,
                        profile.checks,
                        profile.description
                    );
                }
                Ok(())
            }
            ProfileAction::Show { name } => {
                let store = Store::open(&cli.project)?;
                println!("{}", serde_json::to_string_pretty(&store.profile(&name)?)?);
                Ok(())
            }
            ProfileAction::Save { file } => {
                let store = Store::open(&cli.project)?;
                let profile: fumbo_core::v06::ScanProfile =
                    serde_json::from_str(&std::fs::read_to_string(&file)?)?;
                store.profile_save(&profile)?;
                println!("profile {} saved", profile.name);
                Ok(())
            }
            ProfileAction::Run {
                name,
                seed,
                scope,
                insecure_upstream,
            } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                apply_scope_patterns(&state, &scope)?;
                let outcome = gaps::run_profile(&state, &name, &seed).await?;
                println!("{}", serde_json::to_string_pretty(&outcome)?);
                Ok(())
            }
        },
        Command::Schedule { action } => match action {
            ScheduleAction::Add {
                name,
                cron,
                profile,
                seed,
            } => {
                let store = Store::open(&cli.project)?;
                let id = store.schedule_add(&name, &cron, &profile, &seed)?;
                println!(
                    "schedule {id} added. It runs inside fumbo serve (checked every minute) or via schedule run-due."
                );
                Ok(())
            }
            ScheduleAction::List => {
                let store = Store::open(&cli.project)?;
                for schedule in store.schedules()? {
                    println!(
                        "#{} {} cron={} profile={} seed={} enabled={} last={} next={}",
                        schedule.id,
                        schedule.name,
                        schedule.cron,
                        schedule.profile,
                        schedule.seed,
                        schedule.enabled,
                        schedule.last_run,
                        schedule.next_run
                    );
                }
                Ok(())
            }
            ScheduleAction::Remove { id } => {
                let store = Store::open(&cli.project)?;
                store.schedule_remove(id)?;
                println!("schedule {id} removed");
                Ok(())
            }
            ScheduleAction::RunDue {
                scope,
                insecure_upstream,
            } => {
                let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
                apply_scope_patterns(&state, &scope)?;
                let outcomes = gaps::run_due_schedules(&state).await?;
                println!("ran {} due schedule(s)", outcomes.len());
                for outcome in outcomes {
                    println!("{}", serde_json::to_string_pretty(&outcome)?);
                }
                Ok(())
            }
        },
        Command::Ci { action } => match action {
            CiAction::Export {
                platform,
                profile,
                out,
            } => {
                let store = Store::open(&cli.project)?;
                let yaml = fumbo_core::v06::ci_yaml(&platform, &store.profile(&profile)?)?;
                match out {
                    Some(path) => {
                        std::fs::write(&path, &yaml)?;
                        println!("CI YAML written to {}", path.display());
                    }
                    None => println!("{yaml}"),
                }
                Ok(())
            }
        },
        Command::Team { action } => match action {
            TeamAction::Comment {
                issue_id,
                body,
                author,
                assignee,
            } => {
                let store = Store::open(&cli.project)?;
                let id = store.comment_add(issue_id, &author, &body, &assignee)?;
                println!("comment {id} added to issue {issue_id}");
                Ok(())
            }
            TeamAction::Comments { issue_id } => {
                let store = Store::open(&cli.project)?;
                for comment in store.comments(issue_id)? {
                    println!(
                        "#{} issue={} {} assignee={} {}",
                        comment.id,
                        comment.finding_id,
                        comment.author,
                        comment.assignee,
                        comment.body
                    );
                }
                Ok(())
            }
            TeamAction::TokenCreate { name } => {
                let store = Store::open(&cli.project)?;
                let token = store.api_token_create(&name)?;
                println!("token for {name} (shown once, only hash stored): {token}");
                println!("Shared hunt queue: set FUMBO_API_REQUIRE_TOKEN=1 on serve, send Authorization: Bearer <redacted>");
                Ok(())
            }
            TeamAction::TokenRevoke { name } => {
                let store = Store::open(&cli.project)?;
                store.api_token_revoke(&name)?;
                println!("tokens for {name} revoked");
                Ok(())
            }
            TeamAction::Export { file, history } => {
                let store = Store::open(&cli.project)?;
                let bundle = gaps::project_export(&store, history)?;
                std::fs::write(&file, serde_json::to_string_pretty(&bundle)?)?;
                println!("project exported to {}", file.display());
                if history {
                    println!("warning: history may contain cookies and tokens. Share only with your team.");
                }
                Ok(())
            }
            TeamAction::Import { file } => {
                let store = Store::open(&cli.project)?;
                let bundle: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(&file)?)?;
                let outcome = gaps::project_import_merge(&store, &bundle)?;
                println!(
                    "merged: findings added {}, merged {}, comments {}, endpoints {}",
                    outcome.findings_added,
                    outcome.findings_merged,
                    outcome.comments_added,
                    outcome.endpoints_added
                );
                Ok(())
            }
        },
        Command::InspectEdit {
            history_id,
            params,
            headers,
            send,
            scope,
            insecure_upstream,
        } => {
            let parse_pairs = |items: &[String]| -> Vec<(String, String)> {
                items
                    .iter()
                    .filter_map(|item| {
                        item.split_once('=')
                            .map(|(k, v)| (k.to_string(), v.to_string()))
                    })
                    .collect()
            };
            let state = open_state(&cli.project, OutOfScope::Refuse, insecure_upstream)?;
            apply_scope_patterns(&state, &scope)?;
            let entry = state
                .store
                .lock()
                .unwrap()
                .history_one(history_id)?
                .ok_or_else(|| anyhow::anyhow!("history id {history_id} not found"))?;
            let raw =
                gaps::inspect_edit_raw(&entry, &parse_pairs(&params), &parse_pairs(&headers))?;
            println!("{raw}");
            if send {
                let outcome = tools::send_repeater(
                    &state,
                    &entry.scheme,
                    &entry.host,
                    entry.port,
                    &raw,
                    "inspector",
                )
                .await?;
                println!(
                    "sent: status {:?} history #{} {}ms",
                    outcome.status, outcome.history_id, outcome.duration_ms
                );
                println!("{}\n{}", outcome.response_head, outcome.response_body);
            }
            Ok(())
        }
        Command::Analyze { out, format } => {
            let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
            let analysis = gaps::analysis(&state)?;
            let text = if format == "json" {
                serde_json::to_string_pretty(&analysis)?
            } else {
                fumbo_core::v06::target_analysis_markdown(&analysis)
            };
            match out {
                Some(path) => {
                    std::fs::write(&path, &text)?;
                    println!("target analysis written to {}", path.display());
                }
                None => println!("{text}"),
            }
            Ok(())
        }
        Command::Update { action } => match action {
            UpdateAction::Check { repo, feed } => {
                let info = gaps::update_check_feed(&repo, &feed).await?;
                println!(
                    "current {} latest {} update_available={} {}",
                    info.current, info.latest, info.update_available, info.download_url
                );
                if !info.installer_name.is_empty() {
                    println!(
                        "update asset {} {}",
                        info.installer_name, info.installer_url
                    );
                }
                println!("Run: fumbo update install --yes  (downloads, verifies SHA-256, silently replaces this install and relaunches. No wizard.)");
                Ok(())
            }
            UpdateAction::Install {
                repo,
                feed,
                yes,
                no_launch,
            } => {
                if !yes {
                    return Err(anyhow::anyhow!(
                        "refusing: pass --yes to confirm downloading and silently installing the update."
                    ));
                }
                let outcome = gaps::update_install(&repo, &feed, !no_launch).await?;
                println!(
                    "latest {} asset {} sha256 {} launched={}",
                    outcome.latest, outcome.installer_name, outcome.sha256, outcome.launched
                );
                println!("{}", outcome.note);
                Ok(())
            }
            UpdateAction::Apply {
                staging,
                install_dir,
                wait_pid,
                no_relaunch,
            } => {
                fumbo::updater::apply_update(&staging, &install_dir, wait_pid, !no_relaunch)?;
                println!("silent update applied into {}", install_dir.display());
                Ok(())
            }
            UpdateAction::Verify { file, sha256 } => {
                let data = std::fs::read(&file)?;
                if fumbo_core::v06::verify_checksum(&data, &sha256) {
                    println!("checksum OK for {}", file.display());
                    Ok(())
                } else {
                    Err(anyhow::anyhow!(
                        "checksum MISMATCH for {}. Do not run it.",
                        file.display()
                    ))
                }
            }
        },
        Command::Academy { action } => match action {
            AcademyAction::List => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                let progress = gaps::academy_progress(&state)?;
                if let Some(lessons) = progress["lessons"].as_array() {
                    for lesson in lessons {
                        println!(
                            "{} [{}] lab={} done={} - {}",
                            lesson["id"].as_str().unwrap_or(""),
                            lesson["expected_check"].as_str().unwrap_or(""),
                            lesson["lab"].as_str().unwrap_or(""),
                            lesson["done"],
                            lesson["title"].as_str().unwrap_or("")
                        );
                    }
                }
                Ok(())
            }
            AcademyAction::Show { lesson_id } => {
                let lesson = fumbo_core::v06::academy_lessons()
                    .into_iter()
                    .find(|l| l.id == lesson_id)
                    .ok_or_else(|| anyhow::anyhow!("unknown lesson {lesson_id}"))?;
                println!("{} (lab: {})", lesson.title, lesson.lab);
                println!("Goal: {}", lesson.goal);
                for (i, step) in lesson.steps.iter().enumerate() {
                    println!("{}. {step}", i + 1);
                }
                println!("Expected finding: {}", lesson.expected_check);
                println!("{}", lesson.explain);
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
                    let key = std::env::var("FUMBO_AI_API_KEY")
                        .context("FUMBO_AI_API_KEY is not set in the environment")?;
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
            AiAction::Detect => {
                let endpoints = v08::detect_local_ai().await;
                for e in &endpoints {
                    println!(
                        "{} {} reachable={} models={:?} - {}",
                        e.name, e.base_url, e.reachable, e.models, e.note
                    );
                }
                println!("Use one: fumbo ai use-local --provider ollama --model <name>");
                Ok(())
            }
            AiAction::UseLocal { provider, model } => {
                let mut config = ai::load_config();
                config.provider = "openai-compatible".to_string();
                config.model = model;
                config.base_url = match provider.as_str() {
                    "ollama" => {
                        std::env::var("FUMBO_OLLAMA_URL")
                            .unwrap_or_else(|_| "http://127.0.0.1:11434".into())
                            + "/v1"
                    }
                    "lmstudio" | "lm-studio" => std::env::var("FUMBO_LMSTUDIO_URL")
                        .unwrap_or_else(|_| "http://127.0.0.1:1234/v1".into()),
                    other => {
                        return Err(anyhow::anyhow!(
                            "unknown local provider {other} (ollama|lmstudio)"
                        ))
                    }
                };
                let path = ai::save_config(&config)?;
                println!(
                    "local AI configured: {} model {} via {}",
                    provider, config.model, config.base_url
                );
                println!("config: {} (no key stored, none needed)", path.display());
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
                let finding = store
                    .finding_one(issue_id)?
                    .ok_or_else(|| anyhow::anyhow!("issue {issue_id} not found"))?;
                let prompt = ai::triage_prompt(&finding);
                println!("--- redacted prompt that will be sent ---\n{prompt}\n--- AI reply ---");
                let reply = ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await?;
                println!("{reply}");
                Ok(())
            }
            AiAction::SuggestSitemap => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                state
                    .store
                    .lock()
                    .unwrap()
                    .sync_endpoints_from_history(&state.scope())?;
                let tree = state.store.lock().unwrap().sitemap_tree()?;
                let prompt = ai::sitemap_prompt(&tree.to_string());
                println!("--- redacted prompt that will be sent ---\n{prompt}\n--- AI reply ---");
                let reply = ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await?;
                println!("{reply}");
                Ok(())
            }
            AiAction::HuntSuggest => {
                let state = open_state(&cli.project, OutOfScope::Refuse, false)?;
                state
                    .store
                    .lock()
                    .unwrap()
                    .sync_endpoints_from_history(&state.scope())?;
                let issues = state.store.lock().unwrap().findings(None, None, 200)?;
                let tree = state.store.lock().unwrap().sitemap_tree()?;
                let prompt = ai::hunt_prompt(&serde_json::to_string(&issues)?, &tree.to_string());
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
