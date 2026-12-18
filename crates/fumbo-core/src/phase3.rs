//! Phase 3 core helpers that need no socket: JWT checks, reporting,
//! CSRF/frame PoC generation, custom check rules, filter expressions
//! (Bambdas-like), and DOM sink/source scanning. Clean room.

use crate::findings::{Finding, NewFinding};
use crate::{now_secs, HistoryEntry};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};

// ---------------------------------------------------------------- JWT

#[derive(Clone, Debug, Serialize)]
pub struct JwtIssue {
    pub check_id: String,
    pub title: String,
    pub severity: String,
    pub evidence: String,
}

fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    let mut t = s.replace('-', "+").replace('_', "/");
    while !t.len().is_multiple_of(4) {
        t.push('=');
    }
    Ok(B64.decode(t)?)
}

fn hmac(key: &[u8], msg: &[u8], alg: &str) -> Vec<u8> {
    // HMAC built on sha2 directly, no extra dependency.
    type HashFn = fn(&[u8]) -> Vec<u8>;
    let (block, hash): (usize, HashFn) = match alg {
        "HS384" => (128, |d| Sha384::digest(d).to_vec()),
        "HS512" => (128, |d| Sha512::digest(d).to_vec()),
        _ => (64, |d| Sha256::digest(d).to_vec()),
    };
    let mut k = if key.len() > block {
        hash(key)
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = ipad;
    inner.extend_from_slice(msg);
    let inner_hash = hash(&inner);
    let mut outer = opad;
    outer.extend_from_slice(&inner_hash);
    hash(&outer)
}

pub const JWT_WEAK_SECRETS: &[&str] = &[
    "secret",
    "password",
    "123456",
    "12345678",
    "changeme",
    "default",
    "key",
    "jwt",
    "token",
    "supersecret",
    "mysecret",
    "secretkey",
    "your-256-bit-secret",
    "shhhh",
    "test",
    "admin",
    "letmein",
    "qwerty",
    "abc123",
    "fumbo",
    "motoblue",
    "nairobi",
    "kenya",
];

/// Offline JWT checks: alg none, missing/long expiry, weak HMAC secret
/// from a small built-in dictionary (plus caller words). No sending.
pub fn jwt_checks(token: &str, extra_words: &[String]) -> Result<Vec<JwtIssue>> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err(anyhow!("JWT must have 3 dot-separated parts"));
    }
    let header: serde_json::Value =
        serde_json::from_slice(&b64url_decode(parts[0])?).unwrap_or(serde_json::json!({}));
    let payload: serde_json::Value =
        serde_json::from_slice(&b64url_decode(parts[1])?).unwrap_or(serde_json::json!({}));
    let alg = header["alg"].as_str().unwrap_or("").to_string();
    let mut out = Vec::new();
    if alg.eq_ignore_ascii_case("none") || parts[2].is_empty() {
        out.push(JwtIssue {
            check_id: "jwt-alg-none".into(),
            title: "JWT uses alg none or empty signature".into(),
            severity: "high".into(),
            evidence: format!(
                "header alg is {alg:?}; signature part length {}",
                parts[2].len()
            ),
        });
    }
    match payload["exp"].as_i64() {
        None => out.push(JwtIssue {
            check_id: "jwt-no-expiry".into(),
            title: "JWT has no expiry (exp claim)".into(),
            severity: "medium".into(),
            evidence: "payload has no numeric exp claim, token may never expire".into(),
        }),
        Some(exp) => {
            let now = now_secs();
            if exp < now {
                out.push(JwtIssue {
                    check_id: "jwt-expired".into(),
                    title: "JWT is expired".into(),
                    severity: "info".into(),
                    evidence: format!("exp {exp} is before now {now}"),
                });
            } else if exp - now > 30 * 24 * 3600 {
                out.push(JwtIssue {
                    check_id: "jwt-long-expiry".into(),
                    title: "JWT expiry is more than 30 days away".into(),
                    severity: "low".into(),
                    evidence: format!("exp {exp}, about {} days from now", (exp - now) / 86400),
                });
            }
        }
    }
    if matches!(alg.as_str(), "HS256" | "HS384" | "HS512") {
        if let Ok(sig) = b64url_decode(parts[2]) {
            let signing_input = format!("{}.{}", parts[0], parts[1]);
            let mut words: Vec<String> = JWT_WEAK_SECRETS.iter().map(|s| s.to_string()).collect();
            words.extend(extra_words.iter().cloned());
            for word in words {
                if hmac(word.as_bytes(), signing_input.as_bytes(), &alg) == sig {
                    out.push(JwtIssue {
                        check_id: "jwt-weak-secret".into(),
                        title: "JWT signed with a weak/guessable secret".into(),
                        severity: "critical".into(),
                        evidence: format!(
                            "HMAC {alg} signature verifies with dictionary word {word:?}. Rotate the secret and use a long random key."
                        ),
                    });
                    break;
                }
            }
        }
    }
    if header
        .get("kid")
        .and_then(|v| v.as_str())
        .map(|k| k.contains("..") || k.contains('\''))
        .unwrap_or(false)
    {
        out.push(JwtIssue {
            check_id: "jwt-kid-suspicious".into(),
            title: "JWT kid header looks injectable".into(),
            severity: "medium".into(),
            evidence: format!("kid is {:?}", header["kid"]),
        });
    }
    Ok(out)
}

/// Find JWT-looking tokens in text.
pub fn find_jwts(text: &str) -> Vec<String> {
    let re = Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*").unwrap();
    let mut out: Vec<String> = re.find_iter(text).map(|m| m.as_str().to_string()).collect();
    out.sort();
    out.dedup();
    out
}

// ---------------------------------------------------------------- DOM scan

#[derive(Clone, Debug, Serialize)]
pub struct DomHit {
    pub kind: String, // sink or source
    pub name: String,
    pub snippet: String,
}

const DOM_SINKS: &[&str] = &[
    "innerHTML",
    "outerHTML",
    "document.write",
    "document.writeln",
    "insertAdjacentHTML",
    "eval(",
    "setTimeout(",
    "setInterval(",
    "new Function",
    "Function(",
    ".src =",
    "location.href =",
    ".html(",
    "document.domain",
    "location.assign",
    "location.replace",
    "jQuery.html",
    "$(",
    "dangerouslySetInnerHTML",
    "srcdoc",
    "insertAdjacentElement",
    "createContextualFragment",
    "DOMParser",
    "parseFromString",
    ".append(",
    "bypassSecurityTrustHtml",
    "v-html",
    "document.location",
    "window.location =",
    "form.action",
    "setAttribute(\"href\"",
    "setAttribute('href'",
    "Object.assign",
    "__proto__",
    "constructor.prototype",
    "merge(",
    "defaultsDeep",
];
const DOM_SOURCES: &[&str] = &[
    "location.hash",
    "location.search",
    "location.href",
    "document.referrer",
    "document.cookie",
    "window.name",
    "postMessage",
    "localStorage",
    "sessionStorage",
    "URLSearchParams",
    "document.URL",
    "location.pathname",
    "addEventListener(\"message\"",
    "history.state",
    "document.baseURI",
    "location.origin",
    "event.data",
    "JSON.parse(location",
    "decodeURIComponent(location",
];

/// Static DOM sink/source scan of a JS/HTML body. A hint, not proof of
/// flow: the browser extension reports runtime flows.
pub fn dom_scan(body: &str) -> Vec<DomHit> {
    let mut out = Vec::new();
    for (kind, names) in [("sink", DOM_SINKS), ("source", DOM_SOURCES)] {
        for name in names {
            if let Some(pos) = body.find(name) {
                let mut start = pos.saturating_sub(40);
                while start > 0 && !body.is_char_boundary(start) {
                    start -= 1;
                }
                let mut end = (pos + name.len() + 60).min(body.len());
                while end < body.len() && !body.is_char_boundary(end) {
                    end += 1;
                }
                out.push(DomHit {
                    kind: kind.to_string(),
                    name: name.to_string(),
                    snippet: body[start..end].replace('\n', " "),
                });
            }
        }
    }
    // DOM clobbering: named elements/forms/anchors shadowing globals.
    for needle in [
        "id=\"config\"",
        "name=\"config\"",
        "id='config'",
        "name='config'",
        "id=\"settings\"",
        "name=\"settings\"",
        "id=\"user\"",
        "name=\"user\"",
        "id=\"admin\"",
        "name=\"admin\"",
        "id=\"token\"",
        "name=\"token\"",
    ] {
        if body.contains(needle) {
            out.push(DomHit {
                kind: "clobbering".to_string(),
                name: needle.to_string(),
                snippet:
                    "named element may shadow a window/document property (DOM clobbering candidate)"
                        .to_string(),
            });
            break;
        }
    }
    if (body.contains("__proto__") || body.contains("constructor.prototype"))
        && (body.contains("Object.assign") || body.contains("merge") || body.contains("JSON.parse"))
    {
        out.push(DomHit {
            kind: "prototype-pollution".to_string(),
            name: "__proto__ merge".to_string(),
            snippet: "proto keys reach a merge/assign sink (DOM prototype pollution candidate)"
                .to_string(),
        });
    }
    out
}

pub fn dom_finding(entry: &HistoryEntry) -> Option<NewFinding> {
    let hits = dom_scan(&entry.resp_body);
    let sinks: Vec<&DomHit> = hits.iter().filter(|h| h.kind == "sink").collect();
    let sources: Vec<&DomHit> = hits.iter().filter(|h| h.kind == "source").collect();
    let special: Vec<&DomHit> = hits
        .iter()
        .filter(|h| h.kind == "clobbering" || h.kind == "prototype-pollution")
        .collect();
    if (sinks.is_empty() || sources.is_empty()) && special.is_empty() {
        return None;
    }
    if sinks.is_empty() || sources.is_empty() {
        return Some(NewFinding {
            check_id: if special[0].kind == "clobbering" {
                "dom-clobbering-hint".into()
            } else {
                "dom-prototype-pollution-hint".into()
            },
            title: format!("Possible {} in page", special[0].kind.replace('-', " ")),
            severity: "medium".into(),
            confidence: "tentative".into(),
            host: entry.host.clone(),
            path: entry.path.clone(),
            param: String::new(),
            evidence: special[0].snippet.clone(),
            cwe: "CWE-79".into(),
            remediation: "Use explicit variables, Object.create(null) maps, and reject __proto__/constructor keys in merges.".into(),
            history_id: entry.id,
            source: "passive".into(),
        });
    }
    Some(NewFinding {
        check_id: "dom-xss-hint".into(),
        title: "Possible DOM XSS: source and sink in same script".into(),
        severity: "medium".into(),
        confidence: "tentative".into(),
        host: entry.host.clone(),
        path: entry.path.clone(),
        param: String::new(),
        evidence: format!(
            "sources [{}] and sinks [{}] in one response. Confirm flow with the Fumbo DOM extension. Example sink: {}",
            sources.iter().map(|h| h.name.as_str()).collect::<Vec<_>>().join(", "),
            sinks.iter().map(|h| h.name.as_str()).collect::<Vec<_>>().join(", "),
            sinks[0].snippet.chars().take(160).collect::<String>()
        ),
        cwe: "CWE-79".into(),
        remediation: "Avoid HTML sinks with untrusted data; use textContent and Trusted Types.".into(),
        history_id: entry.id,
        source: "passive".into(),
    })
}

// ---------------------------------------------------------------- PoC

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Clickbandit-style CSRF PoC: auto-submitting HTML form replaying a
/// captured request. Form-encoded and query params become fields.
pub fn csrf_poc(entry: &HistoryEntry) -> String {
    let scheme = &entry.scheme;
    let authority =
        if (scheme == "https" && entry.port == 443) || (scheme == "http" && entry.port == 80) {
            entry.host.clone()
        } else {
            format!("{}:{}", entry.host, entry.port)
        };
    let (path, query) = match entry.path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (entry.path.clone(), String::new()),
    };
    let mut fields: Vec<(String, String)> = Vec::new();
    let parse_pairs = |s: &str, fields: &mut Vec<(String, String)>| {
        for pair in s.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            fields.push((
                crate::decoder("url-decode", k).unwrap_or_else(|_| k.to_string()),
                crate::decoder("url-decode", v).unwrap_or_else(|_| v.to_string()),
            ));
        }
    };
    let method = entry.method.to_uppercase();
    let action = if method == "GET" {
        parse_pairs(&query, &mut fields);
        format!("{scheme}://{authority}{path}")
    } else {
        parse_pairs(&entry.req_body, &mut fields);
        format!("{scheme}://{authority}{}", entry.path)
    };
    let inputs: String = fields
        .iter()
        .map(|(k, v)| {
            format!(
                "    <input type=\"hidden\" name=\"{}\" value=\"{}\" />\n",
                html_escape(k),
                html_escape(v)
            )
        })
        .collect();
    format!(
        "<!DOCTYPE html>\n<html><head><title>Fumbo CSRF PoC</title></head><body>\n\
         <p>Fumbo CSRF proof of concept for history #{}. It auto-submits when opened in a logged-in browser. Only use on systems you are authorized to test.</p>\n\
         <form id=\"fumbo-poc\" method=\"{}\" action=\"{}\">\n{}</form>\n\
         <script>document.getElementById('fumbo-poc').submit();</script>\n</body></html>\n",
        entry.id, method.to_lowercase(), html_escape(&action), inputs
    )
}

/// Clickjacking frame test page.
pub fn frame_poc(url: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html><head><title>Fumbo clickjacking test</title></head><body>\n\
         <p>If the target renders inside the frame below, it can be framed (clickjacking risk). Generated by Fumbo.</p>\n\
         <iframe src=\"{}\" width=\"1000\" height=\"700\"></iframe>\n</body></html>\n",
        html_escape(url)
    )
}

// ---------------------------------------------------------------- custom checks

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CustomCheck {
    pub name: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub confidence: String,
    /// Regex matched against the response (passive) or probe response (active).
    pub match_regex: String,
    /// response (default), request, headers
    #[serde(default)]
    pub location: String,
    /// Active payload appended/replacing the parameter value. Empty = passive only.
    #[serde(default)]
    pub payload: String,
    #[serde(default)]
    pub cwe: String,
    #[serde(default)]
    pub remediation: String,
}
fn default_severity() -> String {
    "medium".to_string()
}

/// Parse custom checks from JSON (array or {checks:[...]}) or a small
/// TOML subset: repeated [[check]] tables with string values.
pub fn parse_custom_checks(text: &str) -> Result<Vec<CustomCheck>> {
    let trimmed = text.trim();
    if trimmed.starts_with("[{") || trimmed.starts_with('{') {
        if let Ok(list) = serde_json::from_str::<Vec<CustomCheck>>(trimmed) {
            return Ok(list);
        }
        let value: serde_json::Value = serde_json::from_str(trimmed)?;
        let arr = value["checks"].clone();
        return Ok(serde_json::from_value(arr)?);
    }
    // TOML subset.
    let mut checks = Vec::new();
    let mut current: Option<serde_json::Map<String, serde_json::Value>> = None;
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[check]]" || line == "[[checks]]" {
            if let Some(map) = current.take() {
                checks.push(serde_json::from_value(serde_json::Value::Object(map))?);
            }
            current = Some(serde_json::Map::new());
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let map = current.get_or_insert_with(serde_json::Map::new);
            let v = v.trim().trim_matches('"').trim_matches('\'');
            map.insert(
                k.trim().to_string(),
                serde_json::Value::String(v.to_string()),
            );
        }
    }
    if let Some(map) = current.take() {
        checks.push(serde_json::from_value(serde_json::Value::Object(map))?);
    }
    if checks.is_empty() {
        return Err(anyhow!(
            "no custom checks found. Use JSON array or TOML [[check]] tables"
        ));
    }
    Ok(checks)
}

pub fn custom_passive(check: &CustomCheck, entry: &HistoryEntry) -> Option<NewFinding> {
    let haystack = match check.location.as_str() {
        "request" => format!("{}\n{}", entry.req_head, entry.req_body),
        "headers" => entry.resp_head.clone(),
        _ => format!("{}\n{}", entry.resp_head, entry.resp_body),
    };
    let re = Regex::new(&check.match_regex).ok()?;
    let m = re.find(&haystack)?;
    let start = m.start().saturating_sub(40);
    let end = (m.end() + 80).min(haystack.len());
    Some(NewFinding {
        check_id: format!("custom-{}", check.name.to_lowercase().replace(' ', "-")),
        title: format!("Custom check: {}", check.name),
        severity: check.severity.clone(),
        confidence: if check.confidence.is_empty() {
            "firm".into()
        } else {
            check.confidence.clone()
        },
        host: entry.host.clone(),
        path: entry.path.clone(),
        param: String::new(),
        evidence: haystack[start..end]
            .replace('\n', " ")
            .chars()
            .take(300)
            .collect(),
        cwe: check.cwe.clone(),
        remediation: check.remediation.clone(),
        history_id: entry.id,
        source: "custom".into(),
    })
}

// ---------------------------------------------------------------- filter expressions

/// Bambdas-like filter over history. Grammar:
///   expr := or ; or := and ("||" and)* ; and := atom ("&&" atom)*
///   atom := "(" expr ")" | field op value
///   field := status|method|host|path|length|duration|body|req|resp|header:<name>
///   op := ==|!=|>=|<=|>|<|contains|matches ; value := number or "string" or bareword
pub fn filter_matches(expr: &str, entry: &HistoryEntry) -> Result<bool> {
    let tokens = tokenize_filter(expr)?;
    let mut parser = FilterParser {
        tokens,
        pos: 0,
        entry,
    };
    let value = parser.parse_or()?;
    if parser.pos != parser.tokens.len() {
        return Err(anyhow!("trailing tokens in filter expression"));
    }
    Ok(value)
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Word(String),
    Str(String),
    Num(i64),
    Op(String),
    And,
    Or,
    LParen,
    RParen,
}

fn tokenize_filter(expr: &str) -> Result<Vec<Tok>> {
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            '&' if chars.get(i + 1) == Some(&'&') => {
                out.push(Tok::And);
                i += 2;
            }
            '|' if chars.get(i + 1) == Some(&'|') => {
                out.push(Tok::Or);
                i += 2;
            }
            '"' | '\'' => {
                let quote = c;
                i += 1;
                let mut s = String::new();
                while i < chars.len() && chars[i] != quote {
                    s.push(chars[i]);
                    i += 1;
                }
                i += 1;
                out.push(Tok::Str(s));
            }
            '=' | '!' | '>' | '<' => {
                let mut op = c.to_string();
                i += 1;
                if chars.get(i) == Some(&'=') {
                    op.push('=');
                    i += 1;
                }
                out.push(Tok::Op(op));
            }
            _ => {
                let mut s = String::new();
                while i < chars.len() && (chars[i].is_alphanumeric() || "_:.-/".contains(chars[i]))
                {
                    s.push(chars[i]);
                    i += 1;
                }
                if s.is_empty() {
                    return Err(anyhow!("unexpected character {c:?} in filter"));
                }
                if let Ok(n) = s.parse::<i64>() {
                    out.push(Tok::Num(n));
                } else if s == "contains" || s == "matches" {
                    out.push(Tok::Op(s));
                } else {
                    out.push(Tok::Word(s));
                }
            }
        }
    }
    Ok(out)
}

struct FilterParser<'a> {
    tokens: Vec<Tok>,
    pos: usize,
    entry: &'a HistoryEntry,
}

impl FilterParser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }
    fn parse_or(&mut self) -> Result<bool> {
        let mut value = self.parse_and()?;
        while self.peek() == Some(&Tok::Or) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            value = value || rhs;
        }
        Ok(value)
    }
    fn parse_and(&mut self) -> Result<bool> {
        let mut value = self.parse_atom()?;
        while self.peek() == Some(&Tok::And) {
            self.pos += 1;
            let rhs = self.parse_atom()?;
            value = value && rhs;
        }
        Ok(value)
    }
    fn parse_atom(&mut self) -> Result<bool> {
        if self.peek() == Some(&Tok::LParen) {
            self.pos += 1;
            let value = self.parse_or()?;
            if self.peek() != Some(&Tok::RParen) {
                return Err(anyhow!("missing ) in filter"));
            }
            self.pos += 1;
            return Ok(value);
        }
        let field = match self.tokens.get(self.pos) {
            Some(Tok::Word(w)) => {
                let w = w.clone();
                self.pos += 1;
                w
            }
            other => return Err(anyhow!("expected field in filter, got {other:?}")),
        };
        let op = match self.tokens.get(self.pos) {
            Some(Tok::Op(o)) => {
                let o = o.clone();
                self.pos += 1;
                o
            }
            other => return Err(anyhow!("expected operator in filter, got {other:?}")),
        };
        let (text_value, num_value) = match self.tokens.get(self.pos) {
            Some(Tok::Str(s)) | Some(Tok::Word(s)) => {
                let s = s.clone();
                self.pos += 1;
                (s, None)
            }
            Some(Tok::Num(n)) => {
                let n = *n;
                self.pos += 1;
                (n.to_string(), Some(n))
            }
            other => return Err(anyhow!("expected value in filter, got {other:?}")),
        };
        let e = self.entry;
        let (field_text, field_num): (String, Option<i64>) = if let Some(name) =
            field.strip_prefix("header:")
        {
            let value = crate::findings::headers_of(&e.resp_head)
                .into_iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
                .unwrap_or_default();
            (value, None)
        } else {
            match field.as_str() {
                "status" => (e.status.map(|s| s.to_string()).unwrap_or_default(), e.status.map(|s| s as i64)),
                "method" => (e.method.clone(), None),
                "host" => (e.host.clone(), None),
                "path" => (e.path.clone(), None),
                "length" => (e.resp_body.len().to_string(), Some(e.resp_body.len() as i64)),
                "duration" => (e.duration_ms.to_string(), Some(e.duration_ms)),
                "body" | "resp" => (e.resp_body.clone(), None),
                "req" => (format!("{}\n{}", e.req_head, e.req_body), None),
                other => return Err(anyhow!("unknown filter field {other}. Use status, method, host, path, length, duration, body, req, resp, header:<name>")),
            }
        };
        Ok(match op.as_str() {
            "==" => field_text == text_value,
            "!=" => field_text != text_value,
            "contains" => field_text
                .to_lowercase()
                .contains(&text_value.to_lowercase()),
            "matches" => Regex::new(&text_value)
                .map(|re| re.is_match(&field_text))
                .unwrap_or(false),
            ">" | "<" | ">=" | "<=" => {
                let (Some(a), Some(b)) = (field_num, num_value) else {
                    return Err(anyhow!("operator {op} needs numeric field and value"));
                };
                match op.as_str() {
                    ">" => a > b,
                    "<" => a < b,
                    ">=" => a >= b,
                    _ => a <= b,
                }
            }
            other => return Err(anyhow!("unknown filter operator {other}")),
        })
    }
}

// ---------------------------------------------------------------- reporting

#[derive(Clone, Debug, Serialize)]
pub struct ReportData {
    pub generated_at: i64,
    pub scope: Vec<String>,
    pub total: usize,
    pub by_severity: std::collections::BTreeMap<String, usize>,
    pub findings: Vec<Finding>,
}

pub fn report_data(scope: Vec<String>, findings: Vec<Finding>) -> ReportData {
    let mut by_severity = std::collections::BTreeMap::new();
    for f in &findings {
        *by_severity.entry(f.severity.clone()).or_insert(0) += 1;
    }
    ReportData {
        generated_at: now_secs(),
        scope,
        total: findings.len(),
        by_severity,
        findings,
    }
}

pub fn report_json(data: &ReportData) -> String {
    serde_json::to_string_pretty(data).unwrap_or_default()
}

pub fn report_markdown(data: &ReportData) -> String {
    let mut out = format!(
        "# Fumbo security report\n\nGenerated (unix time): {}\nScope: {}\nTotal findings: {}\n\n## Severity summary\n\n",
        data.generated_at,
        if data.scope.is_empty() { "(none recorded)".into() } else { data.scope.join(", ") },
        data.total
    );
    for sev in ["critical", "high", "medium", "low", "info"] {
        out.push_str(&format!(
            "- {sev}: {}\n",
            data.by_severity.get(sev).unwrap_or(&0)
        ));
    }
    out.push_str("\n## Findings\n");
    for f in &data.findings {
        out.push_str(&format!(
            "\n### [{}] {} ({})\n\n- Host: {} {}\n- Parameter: {}\n- Confidence: {} | CWE: {} | Source: {} | Evidence history id: {}\n- Evidence: {}\n- Remediation: {}\n",
            f.severity, f.title, f.check_id, f.host, f.path,
            if f.param.is_empty() { "-" } else { &f.param },
            f.confidence, f.cwe, f.source, f.history_id, f.evidence, f.remediation
        ));
    }
    out.push_str("\nGenerated by Fumbo. Only test systems you own or are authorized to test.\n");
    out
}

pub fn report_html(data: &ReportData) -> String {
    let summary: String = ["critical", "high", "medium", "low", "info"]
        .iter()
        .map(|sev| {
            format!(
                "<li>{sev}: {}</li>",
                data.by_severity.get(*sev).unwrap_or(&0)
            )
        })
        .collect();
    let rows: String = data.findings.iter().map(|f| {
        format!(
            "<tr><td class=\"sev-{}\">{}</td><td>{}<br><small>{}</small></td><td>{}{}</td><td>{}</td><td>{}</td><td>#{}</td></tr>",
            html_escape(&f.severity), html_escape(&f.severity), html_escape(&f.title),
            html_escape(&f.check_id), html_escape(&f.host), html_escape(&f.path),
            html_escape(&f.param), html_escape(&f.evidence), f.history_id
        )
    }).collect();
    format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Fumbo security report</title>\n\
         <link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23101418'/%3E%3Ctext x='14' y='46' font-family='monospace' font-size='40' font-weight='bold' fill='%237fd4ff'%3EF%3C/text%3E%3C/svg%3E\">\n\
         <style>body{{background:#101418;color:#d7dee8;font-family:ui-monospace,Menlo,Consolas,monospace;margin:24px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #2a333f;padding:6px;text-align:left;vertical-align:top;font-size:13px}}.sev-critical{{color:#ff5c5c;font-weight:bold}}.sev-high{{color:#ff8c42;font-weight:bold}}.sev-medium{{color:#ffd166}}.sev-low{{color:#8ecae6}}</style></head><body>\n\
         <h1>Fumbo security report</h1><p>Generated (unix time): {}<br>Scope: {}<br>Total findings: {}</p>\n\
         <h2>Severity summary</h2><ul>{}</ul>\n\
         <h2>Findings</h2><table><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Param</th><th>Evidence</th><th>History</th></tr>{}</table>\n\
         <p>Generated by Fumbo. Only test systems you own or are authorized to test.</p></body></html>\n",
        data.generated_at,
        html_escape(&if data.scope.is_empty() { "(none recorded)".into() } else { data.scope.join(", ") }),
        data.total, summary, rows
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> HistoryEntry {
        HistoryEntry {
            id: 7,
            ts: 0,
            source: "test".into(),
            method: "POST".into(),
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: 8080,
            path: "/transfer?x=1".into(),
            status: Some(200),
            req_head: "POST /transfer?x=1 HTTP/1.1\r\nHost: 127.0.0.1".into(),
            req_body: "amount=100&to=alice".into(),
            resp_head: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Test: yes".into(),
            resp_body: "<script>el.innerHTML = location.hash;</script> done".into(),
            duration_ms: 12,
            note: String::new(),
        }
    }

    fn b64url(data: &[u8]) -> String {
        B64.encode(data)
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_string()
    }

    #[test]
    fn jwt_weak_secret_and_none() {
        let header = b64url(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = b64url(br#"{"sub":"1"}"#);
        let input = format!("{header}.{payload}");
        let sig = b64url(&hmac(b"secret", input.as_bytes(), "HS256"));
        let issues = jwt_checks(&format!("{input}.{sig}"), &[]).unwrap();
        assert!(issues.iter().any(|i| i.check_id == "jwt-weak-secret"));
        assert!(issues.iter().any(|i| i.check_id == "jwt-no-expiry"));
        let none_header = b64url(br#"{"alg":"none"}"#);
        let issues = jwt_checks(&format!("{none_header}.{payload}."), &[]).unwrap();
        assert!(issues.iter().any(|i| i.check_id == "jwt-alg-none"));
    }

    #[test]
    fn poc_report_custom_filter_dom() {
        let e = entry();
        let poc = csrf_poc(&e);
        assert!(poc.contains("name=\"amount\" value=\"100\""));
        assert!(poc.contains("127.0.0.1:8080/transfer?x=1"));
        assert!(frame_poc("http://x.test/").contains("<iframe"));
        assert!(dom_finding(&e).is_some());
        let checks = parse_custom_checks(
            "[[check]]\nname = \"done marker\"\nseverity = \"low\"\nmatch_regex = \"done\"\n",
        )
        .unwrap();
        assert_eq!(checks.len(), 1);
        assert!(custom_passive(&checks[0], &e).is_some());
        assert!(filter_matches("status == 200 && body contains \"done\"", &e).unwrap());
        assert!(filter_matches("method == GET || header:x-test == yes", &e).unwrap());
        assert!(!filter_matches("length > 10000", &e).unwrap());
        let finding = Finding {
            id: 1,
            check_id: "x".into(),
            title: "T <b>".into(),
            severity: "high".into(),
            confidence: "firm".into(),
            host: "h".into(),
            path: "/p".into(),
            param: "q".into(),
            evidence: "ev".into(),
            cwe: "CWE-79".into(),
            remediation: "fix".into(),
            history_id: 7,
            source: "active".into(),
            first_seen: 0,
            last_seen: 0,
            count: 1,
        };
        let data = report_data(vec!["h".into()], vec![finding]);
        assert!(report_html(&data).contains("T &lt;b&gt;"));
        assert!(report_markdown(&data).contains("high: 1"));
        assert!(report_json(&data).contains("\"total\": 1"));
    }
}
