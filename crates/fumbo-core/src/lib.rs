//! Fumbo core: scope, HTTP message model, project store, and the manual
//! tools that do not need a socket (decoder, comparer, sequencer, intruder
//! planning, match and replace). Clean room implementation.

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub mod apispec;
pub mod findings;
pub mod phase3;
pub mod phase4;
pub mod store2;
pub mod store3;
pub mod store4;
pub mod v05;
pub mod v06;
pub mod web;

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------- scope

/// Scope is an allowlist of host patterns: exact hosts, `*.example.com`
/// wildcards (matches subdomains and the apex), or `*` for everything.
/// An empty scope means no active tool may send traffic. The proxy treats
/// an empty scope as intercept-all for learning, and warns about it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Scope {
    pub patterns: Vec<String>,
}

impl Scope {
    pub fn new(patterns: Vec<String>) -> Self {
        Scope {
            patterns: patterns
                .into_iter()
                .map(|p| p.trim().to_lowercase())
                .filter(|p| !p.is_empty())
                .collect(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
    pub fn allows(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.').to_lowercase();
        // Strip a port if present.
        let host = match host.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => {
                h.to_string()
            }
            _ => host,
        };
        self.patterns.iter().any(|pat| {
            if pat == "*" {
                return true;
            }
            if let Some(suffix) = pat.strip_prefix("*.") {
                host == suffix || host.ends_with(&format!(".{suffix}"))
            } else {
                host == *pat
            }
        })
    }
    /// Gate for active tools (repeater, intruder, scanner later).
    /// Default deny: empty scope refuses everything.
    pub fn check_active(&self, host: &str) -> Result<()> {
        if self.is_empty() {
            return Err(anyhow!(
                "scope is empty: active tools refuse to send. Add a scope entry first (for example --scope example.com)"
            ));
        }
        if !self.allows(host) {
            return Err(anyhow!("host {host} is out of scope, refusing to send"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- HTTP model

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpMessage {
    /// Request line ("GET /path HTTP/1.1") or status line ("HTTP/1.1 200 OK").
    pub start_line: String,
    pub headers: Vec<(String, String)>,
    #[serde(skip)]
    pub body: Vec<u8>,
}

impl HttpMessage {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn set_header(&mut self, name: &str, value: &str) {
        if let Some(h) = self
            .headers
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
        {
            h.1 = value.to_string();
        } else {
            self.headers.push((name.to_string(), value.to_string()));
        }
    }
    pub fn remove_header(&mut self, name: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }
    pub fn method(&self) -> &str {
        self.start_line.split_whitespace().next().unwrap_or("")
    }
    pub fn target(&self) -> &str {
        self.start_line.split_whitespace().nth(1).unwrap_or("/")
    }
    pub fn status(&self) -> Option<u16> {
        let mut parts = self.start_line.split_whitespace();
        let first = parts.next()?;
        if first.starts_with("HTTP/") {
            parts.next()?.parse().ok()
        } else {
            None
        }
    }
    /// Serialize with a correct Content-Length. Chunked encoding is decoded
    /// on the way in and normalized away on the way out.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.start_line.as_bytes());
        out.extend_from_slice(b"\r\n");
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        // Responses that must not carry a body still get length 0, which
        // clients accept; requests always carry an explicit length.
        out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
    pub fn head_text(&self) -> String {
        let mut s = self.start_line.clone();
        s.push('\n');
        for (k, v) in &self.headers {
            s.push_str(&format!("{k}: {v}\n"));
        }
        s
    }
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn raw_text(&self) -> String {
        format!("{}\n{}", self.head_text(), self.body_text())
    }
}

/// Parse a complete raw message (head plus body) from bytes, as typed in
/// Repeater or read from a file. Accepts LF or CRLF line endings.
pub fn parse_raw_message(raw: &[u8]) -> Result<HttpMessage> {
    let text = String::from_utf8_lossy(raw).into_owned();
    let (head, body) = match text.find("\r\n\r\n") {
        Some(i) => (&text[..i], &text[i + 4..]),
        None => match text.find("\n\n") {
            Some(i) => (&text[..i], &text[i + 2..]),
            None => (text.as_str(), ""),
        },
    };
    let mut lines = head.lines();
    let start_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty message"))?
        .trim()
        .to_string();
    if start_line.is_empty() {
        return Err(anyhow!("empty start line"));
    }
    // Reject garbage instead of treating it as a request: a start line is
    // either "HTTP/x.y STATUS ..." or "METHOD target HTTP/x.y".
    {
        let parts: Vec<&str> = start_line.split_whitespace().collect();
        let looks_http = parts.len() >= 2
            && (parts[0].starts_with("HTTP/")
                || (parts[0].chars().all(|c| c.is_ascii_uppercase() || c == '-')
                    && parts[0].len() >= 2
                    && parts[0].len() <= 20));
        if !looks_http {
            return Err(anyhow!(
                "malformed HTTP start line: {:?}",
                start_line.chars().take(80).collect::<String>()
            ));
        }
    }
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(HttpMessage {
        start_line,
        headers,
        body: body.as_bytes().to_vec(),
    })
}

/// Split a host[:port] authority. Handles IPv6 literals in brackets.
pub fn split_authority(authority: &str, default_port: u16) -> (String, u16) {
    let a = authority.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse().unwrap_or(default_port))
        }
        _ => (a.to_string(), default_port),
    }
}

/// Parse an absolute-form target like http://host:port/path?q=1.
/// Returns (scheme, host, port, path).
pub fn parse_absolute_target(target: &str) -> Option<(String, String, u16, String)> {
    let (scheme, rest) = target.split_once("://")?;
    let scheme = scheme.to_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = split_authority(authority, default_port);
    Some((scheme, host, port, path.to_string()))
}

// ---------------------------------------------------------------- store

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: i64,
    pub ts: i64,
    pub source: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub status: Option<u16>,
    pub req_head: String,
    pub req_body: String,
    pub resp_head: String,
    pub resp_body: String,
    pub duration_ms: i64,
    pub note: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct HistoryFilter {
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub text: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MatchReplaceRule {
    pub id: i64,
    pub enabled: bool,
    /// "request" or "response"
    pub target: String,
    /// "head", "body" or "all"
    pub part: String,
    pub pattern: String,
    pub replacement: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntruderResult {
    pub id: i64,
    pub attack_id: String,
    pub position_values: String,
    pub status: Option<u16>,
    pub length: i64,
    pub duration_ms: i64,
    pub history_id: i64,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening project {}", path.display()))?;
        let store = Store { conn };
        store.init()?;
        Ok(store)
    }
    pub fn open_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Store { conn };
        store.init()?;
        Ok(store)
    }
    fn init(&self) -> Result<()> {
        self.conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS history (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               ts INTEGER NOT NULL, source TEXT NOT NULL, method TEXT NOT NULL,
               scheme TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
               path TEXT NOT NULL, status INTEGER,
               req_head TEXT NOT NULL, req_body BLOB NOT NULL,
               resp_head TEXT NOT NULL, resp_body BLOB NOT NULL,
               duration_ms INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS idx_history_host ON history(host);
             CREATE TABLE IF NOT EXISTS scope (pattern TEXT PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS rules (
               id INTEGER PRIMARY KEY AUTOINCREMENT, enabled INTEGER NOT NULL DEFAULT 1,
               target TEXT NOT NULL, part TEXT NOT NULL,
               pattern TEXT NOT NULL, replacement TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS findings (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               check_id TEXT NOT NULL, title TEXT NOT NULL,
               severity TEXT NOT NULL, confidence TEXT NOT NULL,
               host TEXT NOT NULL, path TEXT NOT NULL, param TEXT NOT NULL DEFAULT '',
               evidence TEXT NOT NULL DEFAULT '', cwe TEXT NOT NULL DEFAULT '',
               remediation TEXT NOT NULL DEFAULT '', history_id INTEGER NOT NULL DEFAULT 0,
               source TEXT NOT NULL DEFAULT 'passive',
               dedup_key TEXT NOT NULL UNIQUE,
               first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
               count INTEGER NOT NULL DEFAULT 1
             );
             CREATE TABLE IF NOT EXISTS endpoints (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               scheme TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
               path TEXT NOT NULL, method TEXT NOT NULL DEFAULT 'GET',
               params TEXT NOT NULL DEFAULT '[]', status INTEGER,
               in_scope INTEGER NOT NULL DEFAULT 1, source TEXT NOT NULL DEFAULT '',
               last_seen INTEGER NOT NULL,
               UNIQUE(scheme,host,port,path,method)
             );
             CREATE TABLE IF NOT EXISTS organizer_collections (
               id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
               created INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS organizer_items (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               collection_id INTEGER NOT NULL, history_id INTEGER NOT NULL,
               note TEXT NOT NULL DEFAULT '', color TEXT NOT NULL DEFAULT '',
               tags TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL,
               UNIQUE(collection_id,history_id)
             );
             CREATE TABLE IF NOT EXISTS cookies (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               name TEXT NOT NULL, value TEXT NOT NULL, domain TEXT NOT NULL,
               path TEXT NOT NULL DEFAULT '/', secure INTEGER NOT NULL DEFAULT 0,
               http_only INTEGER NOT NULL DEFAULT 0, host_only INTEGER NOT NULL DEFAULT 1, updated INTEGER NOT NULL,
               UNIQUE(name,domain,path)
             );
             CREATE TABLE IF NOT EXISTS session_config (
               id INTEGER PRIMARY KEY CHECK (id = 1),
               login_history_ids TEXT NOT NULL DEFAULT '[]',
               check_url TEXT NOT NULL DEFAULT '', expected_text TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE IF NOT EXISTS oast_tokens (
               token TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS oast_interactions (
               id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
               token TEXT NOT NULL, protocol TEXT NOT NULL,
               source_ip TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE IF NOT EXISTS ws_frames (
               id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
               history_id INTEGER NOT NULL DEFAULT 0, direction TEXT NOT NULL,
               opcode INTEGER NOT NULL DEFAULT 1, payload TEXT NOT NULL DEFAULT '',
               length INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS dom_reports (
               id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
               page_url TEXT NOT NULL DEFAULT '', sink TEXT NOT NULL DEFAULT '',
               source TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE IF NOT EXISTS hunts (
               id INTEGER PRIMARY KEY AUTOINCREMENT, goal TEXT NOT NULL,
               budget INTEGER NOT NULL, spent INTEGER NOT NULL DEFAULT 0,
               status TEXT NOT NULL DEFAULT 'running', created INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS hunt_proposals (
               id INTEGER PRIMARY KEY AUTOINCREMENT, hunt_id INTEGER NOT NULL,
               title TEXT NOT NULL, url TEXT NOT NULL, checks TEXT NOT NULL DEFAULT '[]',
               budget INTEGER NOT NULL DEFAULT 30, rationale TEXT NOT NULL DEFAULT '',
               status TEXT NOT NULL DEFAULT 'pending', result TEXT NOT NULL DEFAULT '',
               created INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_log (
               id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
               hunt_id INTEGER NOT NULL DEFAULT 0, actor TEXT NOT NULL,
               action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE IF NOT EXISTS session_users (
               id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
               cookie TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
               created INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS token_rules (
               id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
               kind TEXT NOT NULL DEFAULT 'jsonpath', pattern TEXT NOT NULL,
               header_name TEXT NOT NULL DEFAULT 'Authorization',
               header_template TEXT NOT NULL DEFAULT 'Bearer {token}',
               created INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS token_values (
               name TEXT PRIMARY KEY, value TEXT NOT NULL, updated INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS saved_searches (
               id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
               query TEXT NOT NULL, created INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS brain_outcomes (
               id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
               check_id TEXT NOT NULL, host TEXT NOT NULL,
               fingerprint TEXT NOT NULL DEFAULT 'unknown',
               outcome TEXT NOT NULL, finding_id INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS finding_marks (
               finding_id INTEGER PRIMARY KEY, mark TEXT NOT NULL,
               note TEXT NOT NULL DEFAULT '', ts INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS scan_profiles (
               name TEXT PRIMARY KEY, json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS schedules (
               id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
               cron TEXT NOT NULL, profile TEXT NOT NULL, seed TEXT NOT NULL,
               enabled INTEGER NOT NULL DEFAULT 1,
               last_run INTEGER NOT NULL DEFAULT 0, next_run INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS session_rules (
               id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
               tools TEXT NOT NULL DEFAULT '[]', action TEXT NOT NULL,
               header TEXT NOT NULL DEFAULT '', value TEXT NOT NULL DEFAULT '',
               ord INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS issue_comments (
               id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER NOT NULL,
               author TEXT NOT NULL, body TEXT NOT NULL,
               assignee TEXT NOT NULL DEFAULT '', ts INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS api_tokens (
               token_hash TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS settings (
               key TEXT PRIMARY KEY, value TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_history_ts ON history(ts);
             CREATE INDEX IF NOT EXISTS idx_history_status ON history(status);
             CREATE INDEX IF NOT EXISTS idx_history_method_host ON history(method,host);
             CREATE INDEX IF NOT EXISTS idx_history_source ON history(source);
             CREATE INDEX IF NOT EXISTS idx_findings_host_sev ON findings(host,severity);
             CREATE INDEX IF NOT EXISTS idx_findings_check ON findings(check_id);
             CREATE INDEX IF NOT EXISTS idx_endpoints_host ON endpoints(host);
             CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
             CREATE TABLE IF NOT EXISTS intruder_results (
               id INTEGER PRIMARY KEY AUTOINCREMENT, attack_id TEXT NOT NULL,
               position_values TEXT NOT NULL, status INTEGER,
               length INTEGER NOT NULL, duration_ms INTEGER NOT NULL,
               history_id INTEGER NOT NULL
             );",
        )?;
        Ok(())
    }

    pub fn setting_get(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM settings WHERE key=?1")?;
        let mut rows = stmt.query(params![key])?;
        Ok(match rows.next()? {
            Some(r) => Some(r.get(0)?),
            None => None,
        })
    }
    pub fn setting_set(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
            params![key, value],
        )?;
        Ok(())
    }
    pub fn history_count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM history", [], |r| r.get(0))?)
    }
    /// Bulk-insert synthetic/imported history rows in one transaction.
    /// Used by importers and the 100k benchmark; returns rows inserted.
    pub fn add_history_bulk(
        &self,
        rows: &[(String, String, String, String, u16, String, u16)],
    ) -> Result<usize> {
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare("INSERT INTO history (ts,source,method,scheme,host,port,path,status,req_head,req_body,resp_head,resp_body,duration_ms,note) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,X'','HTTP/1.1 200 OK\r\n\r\n',X'6f6b',1,'bulk')")?;
            for (source, method, scheme, host, port, path, status) in rows {
                let head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
                stmt.execute(params![
                    now_secs(),
                    source,
                    method,
                    scheme,
                    host,
                    port,
                    path,
                    status,
                    head
                ])?;
            }
        }
        tx.commit()?;
        Ok(rows.len())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_history(
        &self,
        source: &str,
        scheme: &str,
        host: &str,
        port: u16,
        req: &HttpMessage,
        resp: Option<&HttpMessage>,
        duration_ms: i64,
        note: &str,
    ) -> Result<i64> {
        let path = req.target().to_string();
        self.conn.execute(
            "INSERT INTO history (ts,source,method,scheme,host,port,path,status,req_head,req_body,resp_head,resp_body,duration_ms,note)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                now_secs(),
                source,
                req.method(),
                scheme,
                host,
                port,
                path,
                resp.and_then(|r| r.status()),
                req.head_text(),
                req.body,
                resp.map(|r| r.head_text()).unwrap_or_default(),
                resp.map(|r| r.body.clone()).unwrap_or_default(),
                duration_ms,
                note,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn history(&self, filter: &HistoryFilter) -> Result<Vec<HistoryEntry>> {
        let limit = filter.limit.unwrap_or(200).clamp(1, 5000);
        let mut sql = String::from(
            "SELECT id,ts,source,method,scheme,host,port,path,status,req_head,req_body,resp_head,resp_body,duration_ms,note FROM history WHERE 1=1",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(h) = &filter.host {
            sql.push_str(" AND host LIKE ?");
            args.push(format!("%{h}%").into());
        }
        if let Some(m) = &filter.method {
            sql.push_str(" AND method = ?");
            args.push(m.to_uppercase().into());
        }
        if let Some(s) = filter.status {
            sql.push_str(" AND status = ?");
            args.push((s as i64).into());
        }
        if let Some(t) = &filter.text {
            sql.push_str(" AND (path LIKE ? OR req_head LIKE ? OR CAST(req_body AS TEXT) LIKE ? OR CAST(resp_body AS TEXT) LIKE ?)");
            for _ in 0..4 {
                args.push(format!("%{t}%").into());
            }
        }
        sql.push_str(" ORDER BY id DESC LIMIT ?");
        args.push(limit.into());
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |row| {
            let req_body: Vec<u8> = row.get(10)?;
            let resp_body: Vec<u8> = row.get(12)?;
            Ok(HistoryEntry {
                id: row.get(0)?,
                ts: row.get(1)?,
                source: row.get(2)?,
                method: row.get(3)?,
                scheme: row.get(4)?,
                host: row.get(5)?,
                port: row.get::<_, i64>(6)? as u16,
                path: row.get(7)?,
                status: row.get::<_, Option<i64>>(8)?.map(|s| s as u16),
                req_head: row.get(9)?,
                req_body: String::from_utf8_lossy(&req_body).into_owned(),
                resp_head: row.get(11)?,
                resp_body: String::from_utf8_lossy(&resp_body).into_owned(),
                duration_ms: row.get(13)?,
                note: row.get(14)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn history_one(&self, id: i64) -> Result<Option<HistoryEntry>> {
        let all = self.history(&HistoryFilter {
            limit: Some(5000),
            ..Default::default()
        })?;
        // Direct lookup is cheaper and exact; fall back to scan result only
        // if the row is older than the window.
        let mut stmt = self.conn.prepare(
            "SELECT id,ts,source,method,scheme,host,port,path,status,req_head,req_body,resp_head,resp_body,duration_ms,note FROM history WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            let req_body: Vec<u8> = row.get(10)?;
            let resp_body: Vec<u8> = row.get(12)?;
            return Ok(Some(HistoryEntry {
                id: row.get(0)?,
                ts: row.get(1)?,
                source: row.get(2)?,
                method: row.get(3)?,
                scheme: row.get(4)?,
                host: row.get(5)?,
                port: row.get::<_, i64>(6)? as u16,
                path: row.get(7)?,
                status: row.get::<_, Option<i64>>(8)?.map(|s| s as u16),
                req_head: row.get(9)?,
                req_body: String::from_utf8_lossy(&req_body).into_owned(),
                resp_head: row.get(11)?,
                resp_body: String::from_utf8_lossy(&resp_body).into_owned(),
                duration_ms: row.get(13)?,
                note: row.get(14)?,
            }));
        }
        Ok(all.into_iter().find(|e| e.id == id))
    }

    pub fn scope(&self) -> Result<Scope> {
        let mut stmt = self
            .conn
            .prepare("SELECT pattern FROM scope ORDER BY pattern")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut patterns = Vec::new();
        for r in rows {
            patterns.push(r?);
        }
        Ok(Scope::new(patterns))
    }
    pub fn set_scope(&self, scope: &Scope) -> Result<()> {
        self.conn.execute("DELETE FROM scope", [])?;
        for p in &scope.patterns {
            self.conn.execute(
                "INSERT OR IGNORE INTO scope (pattern) VALUES (?1)",
                params![p],
            )?;
        }
        Ok(())
    }
    pub fn add_scope(&self, pattern: &str) -> Result<Scope> {
        self.conn.execute(
            "INSERT OR IGNORE INTO scope (pattern) VALUES (?1)",
            params![pattern.trim().to_lowercase()],
        )?;
        self.scope()
    }

    pub fn rules(&self) -> Result<Vec<MatchReplaceRule>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id,enabled,target,part,pattern,replacement FROM rules ORDER BY id")?;
        let rows = stmt.query_map([], |row| {
            Ok(MatchReplaceRule {
                id: row.get(0)?,
                enabled: row.get::<_, i64>(1)? != 0,
                target: row.get(2)?,
                part: row.get(3)?,
                pattern: row.get(4)?,
                replacement: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
    pub fn add_rule(
        &self,
        target: &str,
        part: &str,
        pattern: &str,
        replacement: &str,
    ) -> Result<i64> {
        Regex::new(pattern).with_context(|| format!("invalid regex: {pattern}"))?;
        self.conn.execute(
            "INSERT INTO rules (target,part,pattern,replacement) VALUES (?1,?2,?3,?4)",
            params![target, part, pattern, replacement],
        )?;
        Ok(self.conn.last_insert_rowid())
    }
    pub fn delete_rule(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM rules WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn add_intruder_result(
        &self,
        attack_id: &str,
        values: &[String],
        status: Option<u16>,
        length: i64,
        duration_ms: i64,
        history_id: i64,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO intruder_results (attack_id,position_values,status,length,duration_ms,history_id) VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                attack_id,
                serde_json::to_string(values)?,
                status.map(|s| s as i64),
                length,
                duration_ms,
                history_id
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }
    pub fn intruder_results(&self, attack_id: &str) -> Result<Vec<IntruderResult>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,attack_id,position_values,status,length,duration_ms,history_id FROM intruder_results WHERE attack_id = ?1 ORDER BY id",
        )?;
        let rows = stmt.query_map(params![attack_id], |row| {
            Ok(IntruderResult {
                id: row.get(0)?,
                attack_id: row.get(1)?,
                position_values: row.get(2)?,
                status: row.get::<_, Option<i64>>(3)?.map(|s| s as u16),
                length: row.get(4)?,
                duration_ms: row.get(5)?,
                history_id: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- decoder

pub fn decoder(op: &str, input: &str) -> Result<String> {
    use sha1::Digest as _;
    let bytes = input.as_bytes();
    Ok(match op {
        "base64-encode" | "b64e" => B64.encode(bytes),
        "base64-decode" | "b64d" => {
            let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
            String::from_utf8_lossy(&B64.decode(cleaned).context("invalid base64")?).into_owned()
        }
        "url-encode" | "urle" => percent_encode(input),
        "url-decode" | "urld" => percent_decode(input),
        "hex-encode" | "hexe" => bytes.iter().map(|b| format!("{b:02x}")).collect(),
        "hex-decode" | "hexd" => {
            let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
            if !clean.len().is_multiple_of(2) {
                return Err(anyhow!("hex input must have even length"));
            }
            let mut out = Vec::new();
            for i in (0..clean.len()).step_by(2) {
                out.push(u8::from_str_radix(&clean[i..i + 2], 16).context("invalid hex")?);
            }
            String::from_utf8_lossy(&out).into_owned()
        }
        "html-encode" | "htmle" => input
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;"),
        "html-decode" | "htmld" => html_decode(input),
        "md5" => format!("{:x}", md5::Md5::digest(bytes)),
        "sha1" => format!("{:x}", sha1::Sha1::digest(bytes)),
        "sha256" => format!("{:x}", sha2::Sha256::digest(bytes)),
        "jwt" => jwt_decode(input)?,
        other => {
            return Err(anyhow!(
                "unknown decoder op {other}. Ops: base64-encode, base64-decode, url-encode, url-decode, hex-encode, hex-decode, html-encode, html-decode, md5, sha1, sha256, jwt"
            ))
        }
    })
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn html_decode(s: &str) -> String {
    let mut out = s
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'");
    // Numeric entities like &#x3c; and &#60;
    let re = Regex::new(r"&#(x[0-9a-fA-F]+|\d+);").unwrap();
    out = re
        .replace_all(&out, |caps: &regex::Captures| {
            let raw = &caps[1];
            let code = if let Some(hex) = raw.strip_prefix('x') {
                u32::from_str_radix(hex, 16).unwrap_or(0)
            } else {
                raw.parse().unwrap_or(0)
            };
            char::from_u32(code)
                .map(|c| c.to_string())
                .unwrap_or_default()
        })
        .into_owned();
    out.replace("&amp;", "&")
}

fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    let mut t = s.replace('-', "+").replace('_', "/");
    while !t.len().is_multiple_of(4) {
        t.push('=');
    }
    B64.decode(t).context("invalid base64url in JWT")
}

pub fn jwt_decode(token: &str) -> Result<String> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err(anyhow!("JWT must have 3 dot-separated parts"));
    }
    let header = String::from_utf8_lossy(&b64url_decode(parts[0])?).into_owned();
    let payload = String::from_utf8_lossy(&b64url_decode(parts[1])?).into_owned();
    let pretty = |s: &str| {
        serde_json::from_str::<serde_json::Value>(s)
            .map(|v| serde_json::to_string_pretty(&v).unwrap_or_else(|_| s.to_string()))
            .unwrap_or_else(|_| s.to_string())
    };
    Ok(format!(
        "header:\n{}\npayload:\n{}\nsignature: {} (not verified)",
        pretty(&header),
        pretty(&payload),
        parts[2]
    ))
}

// ---------------------------------------------------------------- comparer

/// Line diff using longest common subsequence. Output lines are prefixed
/// with "  " (same), "- " (only in left) or "+ " (only in right).
pub fn compare(left: &str, right: &str) -> String {
    let a: Vec<&str> = left.lines().collect();
    let b: Vec<&str> = right.lines().collect();
    let (n, m) = (a.len(), b.len());
    // Cap the DP table for very large inputs; fall back to a simple report.
    if n.saturating_mul(m) > 4_000_000 {
        return format!(
            "inputs too large for line diff (left {n} lines, right {m} lines)\nleft bytes: {}\nright bytes: {}",
            left.len(),
            right.len()
        );
    }
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut out = String::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push_str(&format!("  {}\n", a[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push_str(&format!("- {}\n", a[i]));
            i += 1;
        } else {
            out.push_str(&format!("+ {}\n", b[j]));
            j += 1;
        }
    }
    while i < n {
        out.push_str(&format!("- {}\n", a[i]));
        i += 1;
    }
    while j < m {
        out.push_str(&format!("+ {}\n", b[j]));
        j += 1;
    }
    out
}

// ---------------------------------------------------------------- sequencer

#[derive(Clone, Debug, Serialize)]
pub struct SequencerReport {
    pub count: usize,
    pub min_len: usize,
    pub max_len: usize,
    pub mean_len: f64,
    pub charset_size: usize,
    pub charset: String,
    pub entropy_bits_per_char: f64,
    pub estimated_total_entropy_bits: f64,
    pub duplicates: usize,
    pub verdict: String,
    pub fips_tests: Vec<crate::phase4::FipsTest>,
}

pub fn sequencer(tokens: &[String]) -> SequencerReport {
    let count = tokens.len();
    if count == 0 {
        return SequencerReport {
            count: 0,
            min_len: 0,
            max_len: 0,
            mean_len: 0.0,
            charset_size: 0,
            charset: String::new(),
            entropy_bits_per_char: 0.0,
            estimated_total_entropy_bits: 0.0,
            duplicates: 0,
            verdict: "no tokens".to_string(),
            fips_tests: Vec::new(),
        };
    }
    let lens: Vec<usize> = tokens.iter().map(|t| t.chars().count()).collect();
    let min_len = *lens.iter().min().unwrap();
    let max_len = *lens.iter().max().unwrap();
    let mean_len = lens.iter().sum::<usize>() as f64 / count as f64;
    let mut freq: HashMap<char, usize> = HashMap::new();
    let mut total_chars = 0usize;
    for t in tokens {
        for c in t.chars() {
            *freq.entry(c).or_insert(0) += 1;
            total_chars += 1;
        }
    }
    let mut charset: Vec<char> = freq.keys().copied().collect();
    charset.sort();
    let entropy: f64 = freq
        .values()
        .map(|&n| {
            let p = n as f64 / total_chars as f64;
            -p * p.log2()
        })
        .sum();
    let mut seen = std::collections::HashSet::new();
    let duplicates = tokens.iter().filter(|t| !seen.insert(t.as_str())).count();
    let total_entropy = entropy * mean_len;
    let verdict = if duplicates > 0 {
        "weak: duplicate tokens seen".to_string()
    } else if total_entropy < 64.0 {
        "weak: estimated entropy under 64 bits".to_string()
    } else if total_entropy < 128.0 {
        "moderate: estimated entropy 64 to 128 bits".to_string()
    } else {
        "strong: estimated entropy over 128 bits (statistical estimate only)".to_string()
    };
    let fips_tests = crate::phase4::fips_tests(tokens);
    SequencerReport {
        count,
        min_len,
        max_len,
        mean_len,
        charset_size: charset.len(),
        charset: charset.into_iter().collect(),
        entropy_bits_per_char: entropy,
        estimated_total_entropy_bits: total_entropy,
        duplicates,
        verdict,
        fips_tests,
    }
}

// ---------------------------------------------------------------- intruder planning

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntruderMode {
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

impl IntruderMode {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.to_lowercase().replace('_', "-").as_str() {
            "sniper" => IntruderMode::Sniper,
            "battering-ram" | "batteringram" => IntruderMode::BatteringRam,
            "pitchfork" => IntruderMode::Pitchfork,
            "cluster-bomb" | "clusterbomb" => IntruderMode::ClusterBomb,
            other => return Err(anyhow!("unknown intruder mode {other}")),
        })
    }
}

pub const POSITION_MARKER: char = '\u{00a7}'; // section sign, like the classic marker

/// Extract payload positions marked as section-sign pairs in a raw request.
/// Returns the template with markers kept, and the original values.
pub fn extract_positions(raw: &str) -> Result<Vec<String>> {
    let mut values = Vec::new();
    let mut rest = raw;
    while let Some(start) = rest.find(POSITION_MARKER) {
        let after = &rest[start + POSITION_MARKER.len_utf8()..];
        let end = after
            .find(POSITION_MARKER)
            .ok_or_else(|| anyhow!("unclosed payload position marker"))?;
        values.push(after[..end].to_string());
        rest = &after[end + POSITION_MARKER.len_utf8()..];
    }
    if values.is_empty() {
        return Err(anyhow!(
            "no payload positions found. Mark positions with {0}value{0}",
            POSITION_MARKER
        ));
    }
    Ok(values)
}

/// Fill positions in order with the given values, removing markers.
pub fn fill_positions(raw: &str, values: &[String]) -> String {
    let mut out = String::new();
    let mut rest = raw;
    let mut idx = 0;
    while let Some(start) = rest.find(POSITION_MARKER) {
        out.push_str(&rest[..start]);
        let after = &rest[start + POSITION_MARKER.len_utf8()..];
        match after.find(POSITION_MARKER) {
            Some(end) => {
                let original = &after[..end];
                out.push_str(values.get(idx).map(|s| s.as_str()).unwrap_or(original));
                idx += 1;
                rest = &after[end + POSITION_MARKER.len_utf8()..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Build the list of value-sets to send for an attack. `payload_sets` holds
/// one list per position (or a single shared list).
pub fn plan_attack(
    mode: IntruderMode,
    originals: &[String],
    payload_sets: &[Vec<String>],
    cap: usize,
) -> Result<Vec<Vec<String>>> {
    let positions = originals.len();
    if payload_sets.is_empty() || payload_sets.iter().any(|s| s.is_empty()) {
        return Err(anyhow!("payload lists must not be empty"));
    }
    let set_for = |i: usize| -> &Vec<String> {
        if payload_sets.len() == 1 {
            &payload_sets[0]
        } else {
            &payload_sets[i.min(payload_sets.len() - 1)]
        }
    };
    let mut plan: Vec<Vec<String>> = Vec::new();
    match mode {
        IntruderMode::Sniper => {
            for i in 0..positions {
                for payload in set_for(i) {
                    let mut values = originals.to_vec();
                    values[i] = payload.clone();
                    plan.push(values);
                }
            }
        }
        IntruderMode::BatteringRam => {
            for payload in set_for(0) {
                plan.push(vec![payload.clone(); positions]);
            }
        }
        IntruderMode::Pitchfork => {
            let n = (0..positions).map(|i| set_for(i).len()).min().unwrap_or(0);
            for row in 0..n {
                plan.push((0..positions).map(|i| set_for(i)[row].clone()).collect());
            }
        }
        IntruderMode::ClusterBomb => {
            fn rec(
                idx: usize,
                positions: usize,
                sets: &[Vec<String>],
                current: &mut Vec<String>,
                plan: &mut Vec<Vec<String>>,
                cap: usize,
            ) {
                if plan.len() >= cap {
                    return;
                }
                if idx == positions {
                    plan.push(current.clone());
                    return;
                }
                let set = if sets.len() == 1 {
                    &sets[0]
                } else {
                    &sets[idx.min(sets.len() - 1)]
                };
                for payload in set {
                    current.push(payload.clone());
                    rec(idx + 1, positions, sets, current, plan, cap);
                    current.pop();
                    if plan.len() >= cap {
                        return;
                    }
                }
            }
            rec(0, positions, payload_sets, &mut Vec::new(), &mut plan, cap);
        }
    }
    if plan.len() > cap {
        plan.truncate(cap);
    }
    Ok(plan)
}

// ---------------------------------------------------------------- match and replace

pub fn apply_rules(msg: &mut HttpMessage, rules: &[MatchReplaceRule], target: &str) {
    for rule in rules {
        if !rule.enabled || rule.target != target {
            continue;
        }
        let Ok(re) = Regex::new(&rule.pattern) else {
            continue;
        };
        if rule.part == "head" || rule.part == "all" {
            msg.start_line = re
                .replace_all(&msg.start_line, rule.replacement.as_str())
                .into_owned();
            for (_, v) in msg.headers.iter_mut() {
                *v = re.replace_all(v, rule.replacement.as_str()).into_owned();
            }
        }
        if rule.part == "body" || rule.part == "all" {
            let body = msg.body_text();
            msg.body = re
                .replace_all(&body, rule.replacement.as_str())
                .into_owned()
                .into_bytes();
        }
    }
}

// ---------------------------------------------------------------- AI redaction

/// Redact secrets before anything is sent to an AI provider. Removes auth
/// and cookie header values, bearer tokens, and common secret fields.
pub fn redact_for_ai(text: &str) -> String {
    let mut out = text.to_string();
    let patterns: Vec<(&str, &str)> = vec![
        (
            r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key)\s*:.*$",
            "$1: [REDACTED]",
        ),
        (r"(?i)bearer\s+[A-Za-z0-9._\-]+", "Bearer [REDACTED]"),
        (
            r#"(?i)("(?:password|passwd|token|secret|api_key|apikey|access_token|refresh_token|session)"\s*:\s*")[^"]*(")"#,
            "$1[REDACTED]$2",
        ),
        (
            r"(?i)\b(password|passwd|token|secret|api_key|access_token)=([^&\s]+)",
            "$1=[REDACTED]",
        ),
        (
            r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b",
            "[REDACTED-JWT]",
        ),
    ];
    for (pat, rep) in patterns {
        if let Ok(re) = Regex::new(pat) {
            out = re.replace_all(&out, rep).into_owned();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_wildcards() {
        let s = Scope::new(vec!["*.example.com".into(), "api.test.dev".into()]);
        assert!(s.allows("example.com"));
        assert!(s.allows("www.example.com"));
        assert!(s.allows("a.b.example.com"));
        assert!(s.allows("api.test.dev:8443"));
        assert!(!s.allows("evil-example.com"));
        assert!(!s.allows("example.com.evil.com"));
        assert!(Scope::default().check_active("example.com").is_err());
        assert!(s.check_active("other.com").is_err());
    }

    #[test]
    fn decoder_ops() {
        assert_eq!(decoder("base64-encode", "hello").unwrap(), "aGVsbG8=");
        assert_eq!(decoder("base64-decode", "aGVsbG8=").unwrap(), "hello");
        assert_eq!(decoder("url-encode", "a b&c").unwrap(), "a%20b%26c");
        assert_eq!(decoder("url-decode", "a%20b%26c").unwrap(), "a b&c");
        assert_eq!(decoder("hex-encode", "AB").unwrap(), "4142");
        assert_eq!(decoder("hex-decode", "4142").unwrap(), "AB");
        assert_eq!(decoder("html-encode", "<a>").unwrap(), "&lt;a&gt;");
        assert_eq!(decoder("html-decode", "&lt;a&gt;&#x21;").unwrap(), "<a>!");
        assert_eq!(
            decoder("md5", "hello").unwrap(),
            "5d41402abc4b2a76b9719d911017c592"
        );
        assert_eq!(
            decoder("sha256", "hello").unwrap(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig";
        let out = decoder("jwt", jwt).unwrap();
        assert!(out.contains("\"sub\""));
    }

    #[test]
    fn intruder_modes() {
        let originals = vec!["a".to_string(), "b".to_string()];
        let sets = vec![vec!["1".into(), "2".into()], vec!["x".into(), "y".into()]];
        assert_eq!(
            plan_attack(IntruderMode::Sniper, &originals, &sets, 100)
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            plan_attack(IntruderMode::BatteringRam, &originals, &sets, 100).unwrap(),
            vec![
                vec!["1".to_string(), "1".to_string()],
                vec!["2".to_string(), "2".to_string()]
            ]
        );
        assert_eq!(
            plan_attack(IntruderMode::Pitchfork, &originals, &sets, 100).unwrap(),
            vec![
                vec!["1".to_string(), "x".to_string()],
                vec!["2".to_string(), "y".to_string()]
            ]
        );
        assert_eq!(
            plan_attack(IntruderMode::ClusterBomb, &originals, &sets, 100)
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            plan_attack(IntruderMode::ClusterBomb, &originals, &sets, 3)
                .unwrap()
                .len(),
            3
        );
    }

    #[test]
    fn positions_roundtrip() {
        let raw = "GET /?id=\u{00a7}1\u{00a7}&q=\u{00a7}test\u{00a7} HTTP/1.1";
        let values = extract_positions(raw).unwrap();
        assert_eq!(values, vec!["1".to_string(), "test".to_string()]);
        let filled = fill_positions(raw, &["42".into(), "x".into()]);
        assert_eq!(filled, "GET /?id=42&q=x HTTP/1.1");
    }

    #[test]
    fn sequencer_and_comparer() {
        let tokens: Vec<String> = (0..50).map(|i| format!("{i:032x}")).collect();
        let report = sequencer(&tokens);
        assert_eq!(report.count, 50);
        assert_eq!(report.duplicates, 0);
        let diff = compare("a\nb\nc", "a\nx\nc");
        assert!(diff.contains("- b"));
        assert!(diff.contains("+ x"));
    }

    #[test]
    fn redaction() {
        let text = "GET / HTTP/1.1\nAuthorization: Bearer abc.def\nCookie: session=xyz\n{\"password\":\"hunter2\"}";
        let out = redact_for_ai(text);
        assert!(!out.contains("hunter2"));
        assert!(!out.contains("session=xyz"));
        assert!(!out.contains("abc.def"));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn store_roundtrip() {
        let store = Store::open_memory().unwrap();
        let req = parse_raw_message(b"GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
        let resp =
            parse_raw_message(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello").unwrap();
        let id = store
            .add_history("proxy", "http", "example.com", 80, &req, Some(&resp), 5, "")
            .unwrap();
        let found = store
            .history(&HistoryFilter {
                text: Some("hello".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, id);
        assert_eq!(found[0].status, Some(200));
        store.add_scope("*.example.com").unwrap();
        assert!(store.scope().unwrap().allows("www.example.com"));
    }
}
