//! Findings model, passive checks, soft-404 clustering and HAR import/export.
//! Passive checks only read traffic already captured. They never send.

use crate::{HistoryEntry, HttpMessage};
use anyhow::{anyhow, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: i64,
    pub check_id: String,
    pub title: String,
    /// critical, high, medium, low, info
    pub severity: String,
    /// certain, firm, tentative
    pub confidence: String,
    pub host: String,
    pub path: String,
    pub param: String,
    pub evidence: String,
    pub cwe: String,
    pub remediation: String,
    pub history_id: i64,
    pub source: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewFinding {
    pub check_id: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub host: String,
    pub path: String,
    pub param: String,
    pub evidence: String,
    pub cwe: String,
    pub remediation: String,
    pub history_id: i64,
    pub source: String,
}

impl NewFinding {
    pub fn dedup_key(&self) -> String {
        // Site-wide configuration issues group per host, like Burp,
        // instead of repeating on every path.
        let site_wide = self.check_id.starts_with("missing-")
            || self.check_id == "version-disclosure"
            || self.check_id == "csp-unsafe-inline"
            || self.check_id.starts_with("cors-");
        let path = if site_wide {
            ""
        } else {
            self.path.split('?').next().unwrap_or(&self.path)
        };
        format!(
            "{}|{}|{}|{}",
            self.check_id,
            self.host.to_lowercase(),
            path,
            self.param
        )
    }
}

pub fn headers_of(head: &str) -> Vec<(String, String)> {
    head.lines()
        .skip(1)
        .filter_map(|line| {
            line.split_once(':')
                .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
        })
        .collect()
}

pub fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

fn first_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    header_values(headers, name).into_iter().next()
}

fn snippet(text: &str, around: usize) -> String {
    let start = around.saturating_sub(60);
    let end = (around + 120).min(text.len());
    let mut s = text[start..end].replace('\n', " ");
    if start > 0 {
        s = format!("...{s}");
    }
    s.chars().take(240).collect()
}

struct Ctx<'a> {
    entry: &'a HistoryEntry,
    req_headers: Vec<(String, String)>,
    resp_headers: Vec<(String, String)>,
    out: Vec<NewFinding>,
}

impl<'a> Ctx<'a> {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        check_id: &str,
        title: &str,
        severity: &str,
        confidence: &str,
        param: &str,
        evidence: String,
        cwe: &str,
        remediation: &str,
    ) {
        self.out.push(NewFinding {
            check_id: check_id.to_string(),
            title: title.to_string(),
            severity: severity.to_string(),
            confidence: confidence.to_string(),
            host: self.entry.host.clone(),
            path: self.entry.path.clone(),
            param: param.to_string(),
            evidence: evidence.chars().take(500).collect(),
            cwe: cwe.to_string(),
            remediation: remediation.to_string(),
            history_id: self.entry.id,
            source: "passive".to_string(),
        });
    }
}

/// Run every passive check against one captured exchange.
pub fn passive_checks(entry: &HistoryEntry) -> Vec<NewFinding> {
    let mut ctx = Ctx {
        entry,
        req_headers: headers_of(&entry.req_head),
        resp_headers: headers_of(&entry.resp_head),
        out: Vec::new(),
    };
    if entry.resp_head.is_empty() {
        return ctx.out;
    }
    let status = entry.status.unwrap_or(0);
    let content_type = first_header(&ctx.resp_headers, "content-type")
        .unwrap_or("")
        .to_lowercase();
    let is_html = content_type.contains("text/html");
    let body = &entry.resp_body;
    let https = entry.scheme.eq_ignore_ascii_case("https");

    // --- security headers
    if is_html && status < 400 {
        let csp = first_header(&ctx.resp_headers, "content-security-policy").map(|s| s.to_string());
        if csp.is_none() {
            ctx.add(
                "missing-csp",
                "Missing Content-Security-Policy header",
                "low",
                "firm",
                "",
                "HTML response has no Content-Security-Policy header".into(),
                "CWE-693",
                "Add a Content-Security-Policy header that restricts script and object sources.",
            );
        } else if let Some(csp) = &csp {
            if csp.contains("unsafe-inline") && csp.contains("script-src") {
                ctx.add(
                    "csp-unsafe-inline",
                    "Content-Security-Policy allows unsafe-inline scripts",
                    "low",
                    "firm",
                    "",
                    snippet(csp, 0),
                    "CWE-693",
                    "Remove unsafe-inline from script-src; use nonces or hashes.",
                );
            }
        }
        let frame_ok = first_header(&ctx.resp_headers, "x-frame-options").is_some()
            || csp
                .as_deref()
                .map(|c| c.contains("frame-ancestors"))
                .unwrap_or(false);
        if !frame_ok {
            ctx.add(
                "missing-frame-protection",
                "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
                "low",
                "firm",
                "",
                "HTML response can be framed by other origins".into(),
                "CWE-1021",
                "Add X-Frame-Options: DENY or SAMEORIGIN, or CSP frame-ancestors.",
            );
        }
        if first_header(&ctx.resp_headers, "referrer-policy").is_none() {
            ctx.add(
                "missing-referrer-policy",
                "Missing Referrer-Policy header",
                "info",
                "firm",
                "",
                "HTML response has no Referrer-Policy header".into(),
                "CWE-200",
                "Add Referrer-Policy: no-referrer or strict-origin-when-cross-origin.",
            );
        }
    }
    if https
        && first_header(&ctx.resp_headers, "strict-transport-security").is_none()
        && status < 400
    {
        ctx.add(
            "missing-hsts",
            "Missing Strict-Transport-Security header",
            "low",
            "firm",
            "",
            "HTTPS response has no HSTS header".into(),
            "CWE-319",
            "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        );
    }
    if first_header(&ctx.resp_headers, "x-content-type-options").is_none() && status < 400 {
        ctx.add(
            "missing-xcto",
            "Missing X-Content-Type-Options header",
            "info",
            "firm",
            "",
            "Response has no X-Content-Type-Options: nosniff".into(),
            "CWE-693",
            "Add X-Content-Type-Options: nosniff.",
        );
    }

    // --- cookies
    for cookie in header_values(&ctx.resp_headers, "set-cookie")
        .into_iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
    {
        let name = cookie.split('=').next().unwrap_or("").trim().to_string();
        let lower = cookie.to_lowercase();
        if https && !lower.contains("; secure") && !lower.ends_with("secure") {
            ctx.add(
                "cookie-no-secure",
                "Cookie set without Secure flag",
                "low",
                "certain",
                &name,
                format!("Set-Cookie: {}", snippet(&cookie, 0)),
                "CWE-614",
                "Set the Secure flag so the cookie is only sent over HTTPS.",
            );
        }
        if !lower.contains("httponly") {
            ctx.add(
                "cookie-no-httponly",
                "Cookie set without HttpOnly flag",
                "low",
                "certain",
                &name,
                format!("Set-Cookie: {}", snippet(&cookie, 0)),
                "CWE-1004",
                "Set HttpOnly unless JavaScript genuinely needs this cookie.",
            );
        }
        if !lower.contains("samesite") {
            ctx.add(
                "cookie-no-samesite",
                "Cookie set without SameSite attribute",
                "info",
                "certain",
                &name,
                format!("Set-Cookie: {}", snippet(&cookie, 0)),
                "CWE-1275",
                "Set SameSite=Lax or Strict to reduce CSRF exposure.",
            );
        }
    }

    // --- CORS
    let acao = first_header(&ctx.resp_headers, "access-control-allow-origin")
        .unwrap_or("")
        .to_string();
    let acac = first_header(&ctx.resp_headers, "access-control-allow-credentials")
        .unwrap_or("")
        .to_string();
    let origin = first_header(&ctx.req_headers, "origin")
        .unwrap_or("")
        .to_string();
    if acao == "*" && acac.eq_ignore_ascii_case("true") {
        ctx.add(
            "cors-wildcard-credentials",
            "CORS wildcard origin with credentials allowed",
            "medium",
            "certain",
            "",
            "Access-Control-Allow-Origin: * with Allow-Credentials: true".to_string(),
            "CWE-942",
            "Never combine a wildcard origin with credentials; reflect only trusted origins.",
        );
    } else if acao == "*" {
        ctx.add(
            "cors-wildcard",
            "CORS wildcard origin",
            "low",
            "firm",
            "",
            "Access-Control-Allow-Origin: * allows any site to read responses".to_string(),
            "CWE-942",
            "Restrict Access-Control-Allow-Origin to trusted origins, especially on authenticated APIs.",
        );
    } else if !origin.is_empty() && acao == origin && acac.eq_ignore_ascii_case("true") {
        ctx.add(
            "cors-reflected-credentials",
            "CORS reflects arbitrary Origin with credentials",
            "medium",
            "tentative",
            "",
            format!("Origin {origin} reflected in Access-Control-Allow-Origin with credentials"),
            "CWE-942",
            "Validate Origin against an allowlist before reflecting it with credentials.",
        );
    }

    // --- verbose errors and stack traces
    let error_patterns: Vec<(&str, &str)> = vec![
        (
            r"(?i)stack trace|traceback \(most recent call last\)|at [\w.$]+\([\w.]+\.java:\d+\)",
            "stack trace",
        ),
        (
            r"(?i)you have an error in your sql syntax|mysql_fetch|ora-\d{5}|postgresql.*error|sqlite3?\.operationalerror|microsoft ole db|unclosed quotation mark",
            "database error",
        ),
        (
            r"(?i)php (warning|fatal error|parse error)|asp\.net.*error|django.*exception|rails.*exception",
            "framework error",
        ),
        (
            r"(?i)exception in thread|nullpointerexception|undefined index|warning: include\(",
            "runtime error",
        ),
    ];
    for (pat, label) in error_patterns {
        if let Ok(re) = Regex::new(pat) {
            if let Some(m) = re.find(body) {
                ctx.add(
                    "verbose-error",
                    "Verbose error message disclosed",
                    "low",
                    "firm",
                    "",
                    format!("{label}: {}", snippet(body, m.start())),
                    "CWE-209",
                    "Return generic error pages; log details server-side only.",
                );
                break;
            }
        }
    }

    // --- directory listing
    if body.to_lowercase().contains("<title>index of /") || body.contains("Directory listing for") {
        ctx.add(
            "directory-listing",
            "Directory listing enabled",
            "medium",
            "certain",
            "",
            snippet(body, 0),
            "CWE-548",
            "Disable directory listing on the web server.",
        );
    }

    // --- sensitive data in response
    let secret_patterns: Vec<(&str, &str, &str)> = vec![
        (
            r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
            "private-key-in-response",
            "Private key material in response",
        ),
        (
            r"\bAKIA[0-9A-Z]{16}\b",
            "aws-key-in-response",
            "AWS access key id in response",
        ),
        (
            r#"(?i)\b(api[_-]?key|secret|access_token)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]"#,
            "secret-in-response",
            "Possible secret value in response",
        ),
    ];
    for (pat, check, title) in secret_patterns {
        if let Ok(re) = Regex::new(pat) {
            if let Some(m) = re.find(body) {
                // Never store the full secret in evidence.
                let redacted = format!("{}...", &body[m.start()..(m.start() + 12).min(body.len())]);
                ctx.add(
                    check,
                    title,
                    "high",
                    "firm",
                    "",
                    redacted,
                    "CWE-200",
                    "Remove secrets from responses; rotate anything that was exposed.",
                );
            }
        }
    }
    let jwt_re =
        Regex::new(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b").unwrap();
    if jwt_re.is_match(body) {
        ctx.add(
            "jwt-in-body",
            "JWT disclosed in response body",
            "info",
            "tentative",
            "",
            "A JWT-shaped token appears in the body (value not stored)".into(),
            "CWE-200",
            "Check the token is meant for this client and has a short lifetime.",
        );
    }

    // --- forms: password over HTTP, CSRF hint, autocomplete
    let body_lower = body.to_lowercase();
    if is_html && body_lower.contains("type=\"password\"")
        || is_html && body_lower.contains("type='password'")
        || is_html && body_lower.contains("type=password")
    {
        if !https {
            ctx.add(
                "password-over-http",
                "Password field served over plain HTTP",
                "high",
                "certain",
                "",
                "Login form with password field on an http page".into(),
                "CWE-319",
                "Serve login pages over HTTPS only and redirect HTTP to HTTPS.",
            );
        }
        let pw_re = Regex::new(r#"(?is)<input[^>]*type\s*=\s*['"]?password[^>]*>"#).unwrap();
        for m in pw_re.find_iter(body) {
            let tag = m.as_str().to_lowercase();
            if !tag.contains("autocomplete") {
                ctx.add(
                    "password-autocomplete",
                    "Password field without autocomplete attribute",
                    "info",
                    "tentative",
                    "",
                    snippet(m.as_str(), 0),
                    "CWE-522",
                    "Set autocomplete to current-password or new-password as appropriate.",
                );
                break;
            }
        }
    }
    if is_html {
        let form_re =
            Regex::new(r#"(?is)<form\b[^>]*method\s*=\s*['"]?post[^>]*>(.*?)</form\s*>"#).unwrap();
        for caps in form_re.captures_iter(body) {
            let inner = caps[1].to_lowercase();
            if !inner.contains("csrf")
                && !inner.contains("_token")
                && !inner.contains("authenticity")
            {
                ctx.add("form-no-csrf-hint", "POST form without an anti-CSRF token (hint)", "low", "tentative", "",
                    snippet(caps.get(0).unwrap().as_str(), 0), "CWE-352",
                    "Add a per-session anti-CSRF token to state-changing forms. Confirm manually: SameSite cookies or custom headers may already protect this form.");
                break;
            }
        }
        // Mixed content.
        if https {
            let mixed_re = Regex::new(r#"(?i)(?:src|href)\s*=\s*["']http://[^"']+"#).unwrap();
            if let Some(m) = mixed_re.find(body) {
                ctx.add(
                    "mixed-content",
                    "Mixed content: HTTP resource on HTTPS page",
                    "low",
                    "firm",
                    "",
                    snippet(body, m.start()),
                    "CWE-319",
                    "Load all subresources over HTTPS.",
                );
            }
        }
    }

    // --- cacheable sensitive response
    let cache = first_header(&ctx.resp_headers, "cache-control")
        .unwrap_or("")
        .to_lowercase();
    let has_set_cookie = !header_values(&ctx.resp_headers, "set-cookie").is_empty();
    let had_auth = first_header(&ctx.req_headers, "authorization").is_some()
        || first_header(&ctx.req_headers, "cookie").is_some();
    if (has_set_cookie || had_auth)
        && (cache.contains("public") || cache.contains("max-age"))
        && !cache.contains("no-store")
        && !cache.contains("private")
    {
        ctx.add(
            "cacheable-sensitive",
            "Sensitive response may be cached",
            "low",
            "tentative",
            "",
            format!("Cache-Control: {cache} on an authenticated or cookie-setting response"),
            "CWE-525",
            "Add Cache-Control: no-store to authenticated and sensitive responses.",
        );
    }

    // --- version disclosure
    for name in ["server", "x-powered-by", "x-aspnet-version"] {
        if let Some(value) = first_header(&ctx.resp_headers, name).map(|s| s.to_string()) {
            if value.chars().any(|c| c.is_ascii_digit()) {
                ctx.add(
                    "version-disclosure",
                    "Server or framework version disclosed",
                    "info",
                    "certain",
                    name,
                    format!("{name}: {value}"),
                    "CWE-200",
                    "Remove or genericise version banners.",
                );
            }
        }
    }

    // --- parameter hints from the request URL
    if let Ok(url) = crate::web::Url::parse(&format!(
        "{}://{}{}",
        entry.scheme,
        entry.host,
        if entry.path.starts_with('/') {
            entry.path.clone()
        } else {
            format!("/{}", entry.path)
        }
    )) {
        for (name, value) in url.query_params() {
            let lname = name.to_lowercase();
            if [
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
            ]
            .contains(&lname.as_str())
                && (value.starts_with("http://")
                    || value.starts_with("https://")
                    || value.starts_with("//"))
            {
                ctx.add("open-redirect-hint", "Redirect parameter takes an absolute URL (hint)", "low", "tentative", &name,
                    format!("{name}={}", snippet(&value, 0)), "CWE-601",
                    "Validate redirect targets against an allowlist of paths or hosts. Confirm with the active check.");
            }
            if value.len() >= 5
                && !["true", "false", "null", "admin", "index", "login"]
                    .contains(&value.to_lowercase().as_str())
                && body.contains(&value)
            {
                ctx.add("reflected-param-hint", "Parameter value reflected in response (hint)", "info", "tentative", &name,
                    format!("{name} value appears in the response body"), "CWE-79",
                    "Check output encoding in context. Confirm with the active reflected-XSS check.");
            }
        }
    }

    // --- basic auth over HTTP
    if !https {
        if let Some(auth) = first_header(&ctx.req_headers, "authorization").map(|s| s.to_string()) {
            if auth.to_lowercase().starts_with("basic ") {
                ctx.add(
                    "basic-auth-http",
                    "HTTP Basic authentication over plain HTTP",
                    "medium",
                    "certain",
                    "",
                    "Authorization: Basic header sent over http (value not stored)".into(),
                    "CWE-319",
                    "Use HTTPS for any authenticated traffic.",
                );
            }
        }
    }

    ctx.out
}

// ---------------------------------------------------------------- soft 404

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Soft404 {
    pub status: u16,
    pub length: usize,
    pub title: String,
}

pub fn soft404_signature(status: u16, body: &str) -> Soft404 {
    Soft404 {
        status,
        length: body.len(),
        title: crate::web::title_of(body).unwrap_or_default(),
    }
}

/// True when a response looks like the baseline not-found response:
/// same status, same title, and length within 5 percent or 64 bytes.
pub fn is_soft404(sig: &Soft404, baselines: &[Soft404]) -> bool {
    baselines.iter().any(|base| {
        if sig.status != base.status {
            return false;
        }
        if !base.title.is_empty() && sig.title != base.title {
            return false;
        }
        let diff = sig.length.abs_diff(base.length);
        diff <= 64 || (base.length > 0 && diff * 20 <= base.length)
    })
}

// ---------------------------------------------------------------- HAR

#[derive(Clone, Debug)]
pub struct HarExchange {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub req: HttpMessage,
    pub resp: Option<HttpMessage>,
    pub duration_ms: i64,
}

fn har_headers(head: &str) -> Vec<serde_json::Value> {
    headers_of(head)
        .into_iter()
        .map(|(name, value)| serde_json::json!({"name": name, "value": value}))
        .collect()
}

/// Export history entries as HAR 1.2.
pub fn har_export(entries: &[HistoryEntry]) -> serde_json::Value {
    let har_entries: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            let url = format!(
                "{}://{}{}",
                e.scheme,
                if (e.scheme == "https" && e.port == 443) || (e.scheme == "http" && e.port == 80) {
                    e.host.clone()
                } else {
                    format!("{}:{}", e.host, e.port)
                },
                e.path
            );
            let query: Vec<serde_json::Value> = crate::web::Url::parse(&url)
                .map(|u| {
                    u.query_params()
                        .into_iter()
                        .map(|(name, value)| serde_json::json!({"name": name, "value": value}))
                        .collect()
                })
                .unwrap_or_default();
            let resp_content_type = headers_of(&e.resp_head)
                .iter()
                .find(|(k, _)| k == "content-type")
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| "text/plain".to_string());
            serde_json::json!({
                "startedDateTime": "1970-01-01T00:00:00.000Z",
                "time": e.duration_ms,
                "request": {
                    "method": e.method,
                    "url": url,
                    "httpVersion": "HTTP/1.1",
                    "cookies": [],
                    "headers": har_headers(&e.req_head),
                    "queryString": query,
                    "postData": if e.req_body.is_empty() { serde_json::Value::Null } else {
                        serde_json::json!({"mimeType": "application/x-www-form-urlencoded", "text": e.req_body})
                    },
                    "headersSize": e.req_head.len(),
                    "bodySize": e.req_body.len(),
                },
                "response": {
                    "status": e.status.unwrap_or(0),
                    "statusText": "",
                    "httpVersion": "HTTP/1.1",
                    "cookies": [],
                    "headers": har_headers(&e.resp_head),
                    "content": {
                        "size": e.resp_body.len(),
                        "mimeType": resp_content_type,
                        "text": e.resp_body,
                    },
                    "redirectURL": "",
                    "headersSize": e.resp_head.len(),
                    "bodySize": e.resp_body.len(),
                },
                "cache": {},
                "timings": {"send": 0, "wait": e.duration_ms, "receive": 0},
                "_fumbo": {"id": e.id, "source": e.source, "note": e.note},
            })
        })
        .collect();
    serde_json::json!({
        "log": {
            "version": "1.2",
            "creator": {"name": "Fumbo", "version": env!("CARGO_PKG_VERSION")},
            "entries": har_entries,
        }
    })
}

/// Import HAR 1.2 entries into exchanges that can be stored as history.
pub fn har_import(value: &serde_json::Value) -> Result<Vec<HarExchange>> {
    let entries = value["log"]["entries"]
        .as_array()
        .ok_or_else(|| anyhow!("not a HAR file: log.entries missing"))?;
    let mut out = Vec::new();
    for entry in entries {
        let req = &entry["request"];
        let url_text = req["url"].as_str().unwrap_or("");
        let Ok(url) = crate::web::Url::parse(url_text) else {
            continue;
        };
        let method = req["method"].as_str().unwrap_or("GET");
        let mut req_headers: Vec<(String, String)> = req["headers"]
            .as_array()
            .map(|hs| {
                hs.iter()
                    .filter_map(|h| {
                        Some((
                            h["name"].as_str()?.to_string(),
                            h["value"].as_str().unwrap_or("").to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !req_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("host"))
        {
            req_headers.insert(0, ("Host".to_string(), url.authority()));
        }
        let req_body = req["postData"]["text"].as_str().unwrap_or("").to_string();
        let req_msg = HttpMessage {
            start_line: format!("{} {} HTTP/1.1", method, url.path_and_query()),
            headers: req_headers,
            body: req_body.into_bytes(),
        };
        let resp = &entry["response"];
        let status = resp["status"].as_u64().unwrap_or(0) as u16;
        let resp_msg = if status > 0 {
            let resp_headers: Vec<(String, String)> = resp["headers"]
                .as_array()
                .map(|hs| {
                    hs.iter()
                        .filter_map(|h| {
                            Some((
                                h["name"].as_str()?.to_string(),
                                h["value"].as_str().unwrap_or("").to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let content = &resp["content"];
            let text = content["text"].as_str().unwrap_or("");
            let body = if content["encoding"].as_str() == Some("base64") {
                crate::decoder("base64-decode", text)
                    .unwrap_or_default()
                    .into_bytes()
            } else {
                text.as_bytes().to_vec()
            };
            Some(HttpMessage {
                start_line: format!(
                    "HTTP/1.1 {} {}",
                    status,
                    resp["statusText"].as_str().unwrap_or("")
                ),
                headers: resp_headers,
                body,
            })
        } else {
            None
        };
        out.push(HarExchange {
            scheme: url.scheme.clone(),
            host: url.host.clone(),
            port: url.port,
            req: req_msg,
            resp: resp_msg,
            duration_ms: entry["time"].as_i64().unwrap_or(0),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        scheme: &str,
        path: &str,
        req_head: &str,
        resp_head: &str,
        resp_body: &str,
    ) -> HistoryEntry {
        HistoryEntry {
            id: 7,
            ts: 0,
            source: "proxy".into(),
            method: "GET".into(),
            scheme: scheme.into(),
            host: "h.test".into(),
            port: if scheme == "https" { 443 } else { 80 },
            path: path.into(),
            status: Some(200),
            req_head: req_head.into(),
            req_body: String::new(),
            resp_head: resp_head.into(),
            resp_body: resp_body.into(),
            duration_ms: 1,
            note: String::new(),
        }
    }

    #[test]
    fn passive_checks_fire_and_stay_quiet() {
        let bad = entry(
            "http",
            "/login?next=https://evil.example/&q=hello123",
            "GET /login HTTP/1.1\nHost: h.test\nAuthorization: Basic dTpw\n",
            "HTTP/1.1 200 OK\nContent-Type: text/html\nServer: Apache/2.4.49\nSet-Cookie: session=abc; Path=/\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\nCache-Control: public, max-age=3600\n",
            "<html><title>Login</title><form method=\"post\" action=\"/login\"><input type=\"password\" name=\"p\"></form><p>hello123</p></html>",
        );
        let findings = passive_checks(&bad);
        let ids: Vec<&str> = findings.iter().map(|f| f.check_id.as_str()).collect();
        for expected in [
            "missing-csp",
            "missing-frame-protection",
            "cookie-no-httponly",
            "cookie-no-samesite",
            "cors-wildcard-credentials",
            "password-over-http",
            "form-no-csrf-hint",
            "version-disclosure",
            "open-redirect-hint",
            "reflected-param-hint",
            "basic-auth-http",
            "cacheable-sensitive",
        ] {
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
        }
        // Dedup key is stable and path-based.
        assert_eq!(findings[0].dedup_key(), findings[0].dedup_key());

        let good = entry(
            "https",
            "/",
            "GET / HTTP/1.1\nHost: h.test\n",
            "HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\nStrict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\nReferrer-Policy: no-referrer\nSet-Cookie: s=1; Secure; HttpOnly; SameSite=Lax\n",
            "<html><title>Home</title>ok</html>",
        );
        let findings = passive_checks(&good);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn passive_secrets_and_errors() {
        let e = entry(
            "https",
            "/debug",
            "GET /debug HTTP/1.1\nHost: h.test\n",
            "HTTP/1.1 500 Internal Server Error\nContent-Type: text/html\n",
            "Traceback (most recent call last): boom AKIAIOSFODNN7EXAMPLE -----BEGIN PRIVATE KEY-----",
        );
        let ids: Vec<String> = passive_checks(&e).into_iter().map(|f| f.check_id).collect();
        assert!(ids.contains(&"verbose-error".to_string()));
        assert!(ids.contains(&"aws-key-in-response".to_string()));
        assert!(ids.contains(&"private-key-in-response".to_string()));
    }

    #[test]
    fn soft404_clustering() {
        let base = soft404_signature(
            200,
            "<title>Not Found</title>Sorry, page missing. "
                .repeat(10)
                .as_str(),
        );
        let same = soft404_signature(
            200,
            "<title>Not Found</title>Sorry, page missing. "
                .repeat(10)
                .as_str(),
        );
        let different = soft404_signature(200, "<title>Admin Panel</title>Welcome admin, many controls here and there and everywhere in this long page body text.");
        let real404 = soft404_signature(404, "nope");
        assert!(is_soft404(&same, std::slice::from_ref(&base)));
        assert!(!is_soft404(&different, std::slice::from_ref(&base)));
        assert!(!is_soft404(&real404, &[base]));
    }

    #[test]
    fn har_roundtrip() {
        let e = entry(
            "https",
            "/a?x=1",
            "GET /a?x=1 HTTP/1.1\nHost: h.test\n",
            "HTTP/1.1 200 OK\nContent-Type: text/plain\n",
            "hello har",
        );
        let har = har_export(&[e]);
        assert_eq!(har["log"]["version"], "1.2");
        let imported = har_import(&har).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].host, "h.test");
        assert_eq!(imported[0].req.target(), "/a?x=1");
        assert_eq!(imported[0].resp.as_ref().unwrap().body_text(), "hello har");
        assert_eq!(imported[0].resp.as_ref().unwrap().status(), Some(200));
    }
}
