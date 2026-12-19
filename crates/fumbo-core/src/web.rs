//! URL handling and content extraction for the crawler and scanner.
//! No sockets here: pure functions over strings, unit tested.

use crate::{parse_absolute_target, percent_decode, percent_encode};
use anyhow::{anyhow, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: Option<String>,
}

impl Url {
    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        let (scheme, host, port, path_query) =
            parse_absolute_target(raw).ok_or_else(|| anyhow!("not an absolute URL: {raw}"))?;
        if scheme != "http" && scheme != "https" {
            return Err(anyhow!("unsupported URL scheme: {scheme}"));
        }
        let path_query = path_query.split('#').next().unwrap_or("/").to_string();
        let (path, query) = match path_query.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (path_query, None),
        };
        Ok(Url {
            scheme,
            host: host.to_lowercase(),
            port,
            path: normalize_path(&path),
            query: query.filter(|q| !q.is_empty()),
        })
    }

    /// Resolve a possibly-relative reference against this base URL.
    /// Returns None for non-http(s) references (mailto:, javascript:, data:).
    pub fn resolve(&self, reference: &str) -> Option<Url> {
        let reference = reference.trim();
        if reference.is_empty() || reference.starts_with('#') {
            return None;
        }
        let lower = reference.to_lowercase();
        for bad in ["mailto:", "javascript:", "data:", "tel:", "blob:", "about:"] {
            if lower.starts_with(bad) {
                return None;
            }
        }
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return Url::parse(reference).ok();
        }
        if let Some(rest) = reference.strip_prefix("//") {
            return Url::parse(&format!("{}://{}", self.scheme, rest)).ok();
        }
        let reference = reference.split('#').next().unwrap_or("");
        if reference.is_empty() {
            return None;
        }
        let (ref_path, ref_query) = match reference.split_once('?') {
            Some((p, q)) => (p, Some(q.to_string())),
            None => (reference, None),
        };
        let path = if let Some(abs) = ref_path.strip_prefix('/') {
            normalize_path(&format!("/{abs}"))
        } else if ref_path.is_empty() {
            self.path.clone()
        } else {
            let dir = match self.path.rfind('/') {
                Some(i) => &self.path[..=i],
                None => "/",
            };
            normalize_path(&format!("{dir}{ref_path}"))
        };
        Some(Url {
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            port: self.port,
            path,
            query: ref_query.filter(|q| !q.is_empty()),
        })
    }

    pub fn default_port(&self) -> u16 {
        if self.scheme == "https" {
            443
        } else {
            80
        }
    }
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
    pub fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.authority())
    }
    pub fn path_and_query(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{}", self.path, q),
            None => self.path.clone(),
        }
    }
    pub fn to_url_string(&self) -> String {
        format!("{}{}", self.origin(), self.path_and_query())
    }
    /// Deduplication key: query parameters sorted, so ?a=1&b=2 == ?b=2&a=1.
    pub fn normalized_key(&self) -> String {
        let mut params = self.query_params();
        params.sort();
        let query = params
            .iter()
            .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        if query.is_empty() {
            format!("{}{}", self.origin(), self.path)
        } else {
            format!("{}{}?{}", self.origin(), self.path, query)
        }
    }
    pub fn query_params(&self) -> Vec<(String, String)> {
        let Some(query) = &self.query else {
            return Vec::new();
        };
        query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|pair| match pair.split_once('=') {
                Some((k, v)) => (percent_decode(k), percent_decode(v)),
                None => (percent_decode(pair), String::new()),
            })
            .collect()
    }
    pub fn with_query_param(&self, name: &str, value: &str) -> Url {
        let mut params = self.query_params();
        let mut replaced = false;
        for p in params.iter_mut() {
            if p.0 == name {
                p.1 = value.to_string();
                replaced = true;
            }
        }
        if !replaced {
            params.push((name.to_string(), value.to_string()));
        }
        let query = params
            .iter()
            .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        Url {
            query: Some(query),
            ..self.clone()
        }
    }
    pub fn param_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.query_params().into_iter().map(|(k, _)| k).collect();
        names.sort();
        names.dedup();
        names
    }
}

pub fn normalize_path(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut out = format!("/{}", segments.join("/"));
    if path.ends_with('/') && !out.ends_with('/') {
        out.push('/');
    }
    out
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FormInfo {
    pub action: String,
    pub method: String,
    pub fields: Vec<String>,
    pub has_csrf_token: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Extracted {
    pub links: Vec<Url>,
    pub forms: Vec<FormInfo>,
    pub scripts: Vec<Url>,
    pub js_endpoints: Vec<Url>,
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let re = Regex::new(&format!(
        r#"(?i)\b{}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#,
        regex::escape(name)
    ))
    .ok()?;
    let caps = re.captures(tag)?;
    caps.get(1)
        .or_else(|| caps.get(2))
        .or_else(|| caps.get(3))
        .map(|m| html_unescape(m.as_str()))
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

/// Extract links, forms, scripts and inline-JS endpoints from an HTML page.
pub fn extract_html(html: &str, base: &Url) -> Extracted {
    let mut out = Extracted::default();
    let mut seen_links = BTreeSet::new();
    let mut push_link = |url: Url, out: &mut Extracted| {
        if seen_links.insert(url.normalized_key()) {
            out.links.push(url);
        }
    };

    let tag_re = Regex::new(r"(?is)<(a|link|img|iframe|frame|source|video|audio|embed|form|script|input|button)\b[^>]*>").unwrap();
    for caps in tag_re.captures_iter(html) {
        let tag_text = caps.get(0).unwrap().as_str();
        let tag = caps[1].to_lowercase();
        match tag.as_str() {
            "a" | "link" => {
                if let Some(href) = attr(tag_text, "href") {
                    if let Some(url) = base.resolve(&href) {
                        push_link(url, &mut out);
                    }
                }
            }
            "img" | "iframe" | "frame" | "source" | "video" | "audio" | "embed" => {
                if let Some(src) = attr(tag_text, "src") {
                    if let Some(url) = base.resolve(&src) {
                        push_link(url, &mut out);
                    }
                }
            }
            "script" => {
                if let Some(src) = attr(tag_text, "src") {
                    if let Some(url) = base.resolve(&src) {
                        if !out.scripts.contains(&url) {
                            out.scripts.push(url);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // Forms, with their fields.
    let form_re = Regex::new(r"(?is)<form\b[^>]*>(.*?)</form\s*>").unwrap();
    let open_re = Regex::new(r"(?is)<form\b[^>]*>").unwrap();
    let field_re = Regex::new(r"(?is)<(input|select|textarea)\b[^>]*>").unwrap();
    for caps in form_re.captures_iter(html) {
        let whole = caps.get(0).unwrap().as_str();
        let open = open_re.find(whole).map(|m| m.as_str()).unwrap_or("");
        let action_raw = attr(open, "action").unwrap_or_default();
        // action="#" or "" posts back to the same page (DVWA exec
        // form); dropping it hid the form from the inventory.
        let action = if action_raw.is_empty() || action_raw.starts_with('#') {
            base.to_url_string()
        } else {
            base.resolve(&action_raw)
                .map(|u| u.to_url_string())
                .unwrap_or(action_raw)
        };
        let method = attr(open, "method")
            .unwrap_or_else(|| "GET".to_string())
            .to_uppercase();
        let mut fields = Vec::new();
        let mut has_csrf = false;
        for field in field_re.captures_iter(&caps[1]) {
            let ftag = field.get(0).unwrap().as_str();
            if let Some(name) = attr(ftag, "name") {
                let lname = name.to_lowercase();
                if lname.contains("csrf")
                    || lname.contains("_token")
                    || lname.contains("authenticity")
                {
                    has_csrf = true;
                }
                if !fields.contains(&name) {
                    fields.push(name);
                }
            }
        }
        out.forms.push(FormInfo {
            action,
            method,
            fields,
            has_csrf_token: has_csrf,
        });
    }

    // Inline scripts.
    let inline_re = Regex::new(r"(?is)<script\b[^>]*>(.*?)</script\s*>").unwrap();
    for caps in inline_re.captures_iter(html) {
        for url in extract_js_endpoints(&caps[1], base) {
            if !out.js_endpoints.contains(&url) {
                out.js_endpoints.push(url);
            }
        }
    }
    out
}

/// Extract likely API/page endpoints from JavaScript source: fetch, XHR,
/// axios, jQuery ajax, and string literals that look like paths or URLs.
pub fn extract_js_endpoints(js: &str, base: &Url) -> Vec<Url> {
    let mut out: Vec<Url> = Vec::new();
    let mut seen = BTreeSet::new();
    let patterns = [
        r#"(?i)(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?|\$\.(?:get|post|ajax)|XMLHttpRequest|\.open)\s*\(\s*(?:["'][A-Z]+["']\s*,\s*)?["'`]([^"'`]+)["'`]"#,
        r#"(?i)\burl\s*:\s*["'`]([^"'`]+)["'`]"#,
        r#"["'`](/[A-Za-z0-9_\-./~%]+(?:\?[^"'`\s]*)?)["'`]"#,
        r#"["'`](https?://[^"'`\s]+)["'`]"#,
    ];
    for pat in patterns {
        let Ok(re) = Regex::new(pat) else { continue };
        for caps in re.captures_iter(js) {
            let raw = &caps[1];
            // Skip static assets and template fragments.
            if raw.contains("${") || raw.contains("{{") {
                continue;
            }
            let lower = raw.to_lowercase();
            if [
                ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ico", ".map",
            ]
            .iter()
            .any(|ext| lower.split('?').next().unwrap_or("").ends_with(ext))
            {
                continue;
            }
            if let Some(url) = base.resolve(raw) {
                if seen.insert(url.normalized_key()) {
                    out.push(url);
                }
            }
        }
    }
    out
}

#[derive(Clone, Debug, Default)]
pub struct Robots {
    pub disallow: Vec<String>,
    pub sitemaps: Vec<String>,
}

pub fn parse_robots(text: &str) -> Robots {
    let mut robots = Robots::default();
    let mut applies = true; // before any User-agent line, treat as applying
    let mut seen_agent = false;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_lowercase();
        let value = value.trim().to_string();
        match key.as_str() {
            "user-agent" => {
                seen_agent = true;
                applies = value == "*" || value.to_lowercase().contains("fumbo");
            }
            "disallow" => {
                if (!seen_agent || applies) && !value.is_empty() {
                    robots.disallow.push(value);
                }
            }
            "sitemap" => robots.sitemaps.push(value),
            _ => {}
        }
    }
    robots
}

impl Robots {
    pub fn allows_path(&self, path: &str) -> bool {
        !self
            .disallow
            .iter()
            .any(|d| !d.is_empty() && path.starts_with(d.as_str()))
    }
}

pub fn parse_sitemap(text: &str) -> Vec<String> {
    let re = Regex::new(r"(?is)<loc>\s*([^<\s]+)\s*</loc>").unwrap();
    re.captures_iter(text)
        .map(|c| html_unescape(c[1].trim()))
        .collect()
}

pub fn title_of(html: &str) -> Option<String> {
    let re = Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap();
    re.captures(html)
        .map(|c| c[1].split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|t| !t.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parse_resolve_normalize() {
        let base = Url::parse("http://Example.com:80/a/b/page?x=1&y=2#frag").unwrap();
        assert_eq!(base.host, "example.com");
        assert_eq!(base.path, "/a/b/page");
        assert_eq!(base.authority(), "example.com");
        assert_eq!(
            base.resolve("../c?z=3").unwrap().to_url_string(),
            "http://example.com/a/c?z=3"
        );
        assert_eq!(
            base.resolve("/root").unwrap().to_url_string(),
            "http://example.com/root"
        );
        assert_eq!(
            base.resolve("//other.com:8443/x").unwrap().to_url_string(),
            "http://other.com:8443/x"
        );
        assert!(base.resolve("mailto:a@b.com").is_none());
        assert!(base.resolve("#top").is_none());
        let a = Url::parse("http://h/p?b=2&a=1").unwrap();
        let b = Url::parse("http://h/p?a=1&b=2").unwrap();
        assert_eq!(a.normalized_key(), b.normalized_key());
        assert!(a
            .with_query_param("a", "9")
            .query_params()
            .contains(&("a".to_string(), "9".to_string())));
        assert_eq!(normalize_path("/a/./b/../c/"), "/a/c/");
    }

    #[test]
    fn extract_html_links_forms_scripts() {
        let base = Url::parse("http://h.test/app/").unwrap();
        let html = r#"<html><head><title>T</title><script src="/js/app.js"></script></head>
        <body><a href="/about">About</a><a href="next?id=2">Next</a>
        <img src="/logo.png">
        <form action="/login" method="post"><input name="user"><input type="password" name="pass">
        <input type="hidden" name="csrf_token" value="x"></form>
        <script>fetch('/api/items?sort=asc'); axios.post("/api/save");</script>
        </body></html>"#;
        let ex = extract_html(html, &base);
        let links: Vec<String> = ex.links.iter().map(|u| u.to_url_string()).collect();
        assert!(links.contains(&"http://h.test/about".to_string()));
        assert!(links.contains(&"http://h.test/app/next?id=2".to_string()));
        assert_eq!(ex.scripts.len(), 1);
        assert_eq!(ex.forms.len(), 1);
        assert_eq!(ex.forms[0].method, "POST");
        assert!(ex.forms[0].has_csrf_token);
        assert!(ex.forms[0].fields.contains(&"pass".to_string()));
        let js: Vec<String> = ex.js_endpoints.iter().map(|u| u.path.clone()).collect();
        assert!(js.contains(&"/api/items".to_string()));
        assert!(js.contains(&"/api/save".to_string()));
    }

    #[test]
    fn js_and_robots_and_sitemap() {
        let base = Url::parse("https://h.test/").unwrap();
        let js =
            r#"const u="/api/v1/users"; fetch(`https://h.test/api/x`); var s="/static/app.css";"#;
        let eps = extract_js_endpoints(js, &base);
        let paths: Vec<&str> = eps.iter().map(|u| u.path.as_str()).collect();
        assert!(paths.contains(&"/api/v1/users"));
        assert!(paths.contains(&"/api/x"));
        assert!(!paths.contains(&"/static/app.css"));

        let robots = parse_robots("User-agent: *\nDisallow: /admin\nSitemap: https://h.test/sitemap.xml\nUser-agent: googlebot\nDisallow: /only-google\n");
        assert!(!robots.allows_path("/admin/panel"));
        assert!(robots.allows_path("/public"));
        assert!(robots.allows_path("/only-google"));
        assert_eq!(robots.sitemaps.len(), 1);

        let locs = parse_sitemap("<urlset><url><loc>https://h.test/a</loc></url><url><loc>https://h.test/b?x=1&amp;y=2</loc></url></urlset>");
        assert_eq!(locs.len(), 2);
        assert!(locs[1].contains("x=1&y=2"));
        assert_eq!(
            title_of("<title> Hello   World </title>").unwrap(),
            "Hello World"
        );
    }
}
