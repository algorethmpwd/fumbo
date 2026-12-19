//! Built-in vulnerable lab targets, served by Fumbo itself on
//! localhost only. Practice and scanner proof without any setup or
//! external target. These apps are intentionally vulnerable; they
//! refuse non-loopback binds.

use anyhow::{anyhow, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const WEAK_JWT: &str =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6InVzZXIifQ.kgxYzijs_AGTP66eNgUuO97kgnGVfyosvQPsZQv1ROk";

#[derive(Clone, Default)]
pub struct LabState {
    pub hits: Arc<Mutex<HashMap<String, usize>>>,
    pub comments: Arc<Mutex<Vec<String>>>,
    pub session_counter: Arc<Mutex<u64>>,
}

impl LabState {
    pub fn reset(&self) {
        self.hits.lock().unwrap().clear();
        self.comments.lock().unwrap().clear();
        *self.session_counter.lock().unwrap() = 0;
    }
    pub fn hit_count(&self) -> usize {
        self.hits.lock().unwrap().values().sum()
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RunningLab {
    pub id: String,
    pub url: String,
    pub port: u16,
}

/// Start a lab on 127.0.0.1. Port 0 picks a free port.
pub async fn start_lab(id: &str, port: u16, state: LabState) -> Result<RunningLab> {
    let def = fumbo_core::v05::lab_def(id)
        .ok_or_else(|| anyhow!("unknown lab {id} (shop, api, auth)"))?;
    let bind_port = if port == 0 { def.default_port } else { port };
    // Localhost only, always. A vulnerable app must never face a network.
    let listener = TcpListener::bind(("127.0.0.1", bind_port)).await?;
    let actual = listener.local_addr()?.port();
    let lab_id = def.id.to_string();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state = state.clone();
            let lab_id = lab_id.clone();
            tokio::spawn(async move {
                let _ = handle_conn(stream, &lab_id, &state).await;
            });
        }
    });
    Ok(RunningLab {
        id: def.id.to_string(),
        url: format!("http://127.0.0.1:{actual}/"),
        port: actual,
    })
}

/// Start on an ephemeral port (tests, UI when the default is busy).
pub async fn start_lab_ephemeral(id: &str, state: LabState) -> Result<RunningLab> {
    let def = fumbo_core::v05::lab_def(id)
        .ok_or_else(|| anyhow!("unknown lab {id} (shop, api, auth)"))?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let actual = listener.local_addr()?.port();
    let lab_id = def.id.to_string();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state = state.clone();
            let lab_id = lab_id.clone();
            tokio::spawn(async move {
                let _ = handle_conn(stream, &lab_id, &state).await;
            });
        }
    });
    Ok(RunningLab {
        id: def.id.to_string(),
        url: format!("http://127.0.0.1:{actual}/"),
        port: actual,
    })
}

async fn handle_conn(mut stream: tokio::net::TcpStream, lab: &str, state: &LabState) -> Result<()> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return Ok(()),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() > 1_000_000 {
            return Ok(());
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let content_length: usize = head
        .lines()
        .find_map(|l| {
            l.to_lowercase()
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(0);
    while buf.len() < head_end + content_length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let origin = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("origin") {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();
    let route = target.split('?').next().unwrap_or("/").to_string();
    {
        let mut hits = state.hits.lock().unwrap();
        *hits.entry(route.clone()).or_insert(0) += 1;
    }
    let response = respond_with_head(lab, &method, &target, &body, &origin, &head, state);
    stream.write_all(response.as_bytes()).await?;
    Ok(())
}

fn param(target: &str, name: &str) -> String {
    let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return fumbo_core::decoder("url-decode", v).unwrap_or_else(|_| v.to_string());
            }
        }
    }
    String::new()
}

fn page(status: &str, content_type: &str, extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nServer: FumboLab/0.5\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

pub fn respond(
    lab: &str,
    method: &str,
    target: &str,
    body: &str,
    origin: &str,
    state: &LabState,
) -> String {
    respond_with_head(lab, method, target, body, origin, "", state)
}
pub fn respond_with_head(
    lab: &str,
    method: &str,
    target: &str,
    body: &str,
    origin: &str,
    head: &str,
    state: &LabState,
) -> String {
    let route = target.split('?').next().unwrap_or("/");
    if route == "/__reset" {
        state.reset();
        return page("200 OK", "application/json", "", "{\"reset\":true}");
    }
    if route == "/__hits" {
        return page(
            "200 OK",
            "application/json",
            "",
            &format!("{{\"hits\":{}}}", state.hit_count()),
        );
    }
    match lab {
        "shop" => shop(method, route, target, body, head, state),
        "api" => api_lab(method, route, target, body, origin),
        "auth" => auth_lab(method, route, target, body, state),
        _ => page("404 Not Found", "text/html", "", "<h1>unknown lab</h1>"),
    }
}

fn shop(
    method: &str,
    route: &str,
    target: &str,
    body: &str,
    head: &str,
    state: &LabState,
) -> String {
    match (method, route) {
        ("GET", "/") => page(
            "200 OK",
            "text/html",
            "Set-Cookie: session=shop-session-1; Path=/\r\n",
            "<html><head><title>Fumbo Vuln Shop</title></head><body><h1>Vuln Shop lab</h1>\
             <p>Intentionally vulnerable. Localhost only.</p>\
             <a href=\"/search?q=hello\">Search</a> <a href=\"/item?id=1\">Item</a> \
             <a href=\"/go?next=/home\">Go</a> <a href=\"/file?name=readme.txt\">File</a> \
             <a href=\"/comment?text=hi\">Comment</a> \
             <a href=\"/search2?q=hello\">Search2</a> <a href=\"/item2?id=1\">Item2</a> \
             <a href=\"/file2?name=readme.txt\">File2</a> <a href=\"/go2?next=/home\">Go2</a></body></html>",
        ),
        ("GET", "/search") => {
            let q = param(target, "q");
            // Reflected XSS: q is echoed unencoded on purpose.
            page(
                "200 OK",
                "text/html",
                "",
                &format!("<html><title>Search</title>Results for {q}</html>"),
            )
        }
        ("GET", "/item") => {
            let id = param(target, "id");
            if id.contains('\'') && !id.contains("''") {
                page(
                    "500 Internal Server Error",
                    "text/html",
                    "",
                    "<html><title>Error</title>You have an error in your SQL syntax near '' at line 1</html>",
                )
            } else {
                page(
                    "200 OK",
                    "text/html",
                    "",
                    &format!("<html><title>Item</title>Item {id}: blue widget, price 10</html>"),
                )
            }
        }
        ("GET", "/go") => {
            let next = param(target, "next");
            let location = if next.is_empty() {
                "/home".to_string()
            } else {
                next
            };
            page(
                "302 Found",
                "text/html",
                &format!("Location: {location}\r\n"),
                "<html>redirecting</html>",
            )
        }
        ("GET", "/file") => {
            let name = param(target, "name");
            if name.contains("..") || name.contains("passwd") {
                page(
                    "200 OK",
                    "text/plain",
                    "",
                    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
                )
            } else {
                page(
                    "200 OK",
                    "text/plain",
                    "",
                    "readme: welcome to the vuln shop lab\n",
                )
            }
        }
        ("GET", "/comment") => {
            let text = param(target, "text");
            if !text.is_empty() && text != "hi" {
                state.comments.lock().unwrap().push(text);
            }
            let comments = state.comments.lock().unwrap().join("<br>");
            page(
                "200 OK",
                "text/html",
                "",
                &format!("<html><title>Comments</title>{comments}</html>"),
            )
        }
        ("POST", "/comment") => {
            state.comments.lock().unwrap().push(body.to_string());
            page("200 OK", "text/html", "", "<html>saved</html>")
        }
        ("GET", "/search2") => {
            // WAF-ish filter: strips svg tags, reflects everything else.
            // Only non-svg XSS variants (img onerror) get through.
            let q = param(target, "q").replace("<svg", "").replace("</svg>", "");
            page("200 OK", "text/html", "", &format!("<html><title>Search2</title>Results for {q}</html>"))
        }
        ("GET", "/item2") => {
            // Double-quoted SQL string: only the double-quote variant errors.
            let id = param(target, "id");
            if id.contains('"') && !id.contains("\"\"") {
                page("500 Internal Server Error", "text/html", "",
                    "<html><title>Error</title>You have an error in your SQL syntax near '\"'</html>")
            } else {
                page("200 OK", "text/html", "", &format!("<html><title>Item2</title>Item {id}</html>"))
            }
        }
        ("GET", "/file2") => {
            // Double-decoding file read: plain ../ is blocked, the
            // double-encoded variant decodes twice into a traversal.
            let name = param(target, "name");
            let decoded = fumbo_core::decoder("url-decode", &name).unwrap_or(name.clone());
            if !name.contains("../") && decoded.contains("..") && decoded.contains("passwd") {
                page("200 OK", "text/plain", "", "root:x:0:0:root:/root:/bin/bash\n")
            } else {
                page("200 OK", "text/plain", "", "readme2\n")
            }
        }
        ("GET", "/go2") => {
            // Rejects absolute http(s) redirects, allows protocol-relative.
            let next = param(target, "next");
            if next.starts_with("http://") || next.starts_with("https://") {
                page("400 Bad Request", "text/html", "", "<html>absolute redirects blocked</html>")
            } else {
                let location = if next.is_empty() { "/home".to_string() } else { next };
                page("302 Found", "text/html", &format!("Location: {location}\r\n"), "<html>redirecting</html>")
            }
        }

        ("GET", "/deep/store") => {
            // Second-order: value stored, rendered later on /deep/view.
            let name = param(target, "name");
            if !name.is_empty() { state.comments.lock().unwrap().push(name); }
            page("200 OK", "text/html", "", "<html>stored</html>")
        }
        ("GET", "/deep/view") => {
            let items = state.comments.lock().unwrap().join("<br>");
            page("200 OK", "text/html", "", &format!("<html><title>Deep view</title>{items}</html>"))
        }
        ("GET", "/deep/admin") => {
            // Auth bypass on purpose: trusts forwarding headers.
            let hl = head.to_lowercase();
            if hl.contains("x-original-url:") && hl.contains("x-forwarded-for: 127.0.0.1") {
                page("200 OK", "text/html", "", "<html><title>Admin</title>admin panel, secret settings</html>")
            } else {
                page("401 Unauthorized", "text/html", "", "<html>login required</html>")
            }
        }
        ("POST", "/deep/deser") => {
            // Deserialization gadget on purpose: a serialized canary
            // naming a URL makes the lab fetch it server-side.
            if let Some(start) = body.find("http://") {
                let rest = &body[start..];
                let url: String = rest.chars().take_while(|c| !matches!(c, '"' | ';' | '}' | ' ')).collect();
                std::thread::spawn(move || {
                    if let Some(authority) = url.strip_prefix("http://") {
                        let (hostport, path) = match authority.split_once('/') {
                            Some((h, p)) => (h.to_string(), format!("/{p}")),
                            None => (authority.to_string(), "/".to_string()),
                        };
                        if let Ok(mut sock) = std::net::TcpStream::connect(&hostport) {
                            use std::io::Write;
                            let _ = sock.write_all(format!("GET {path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\n\r\n").as_bytes());
                        }
                    }
                });
            }
            page("200 OK", "text/html", "", "<html>unserialized</html>")
        }
        ("GET", "/robots.txt") => page("200 OK", "text/plain", "", "User-agent: *\nAllow: /\n"),
        _ => page(
            "404 Not Found",
            "text/html",
            "",
            "<html><h1>not found</h1></html>",
        ),
    }
}

fn api_lab(method: &str, route: &str, target: &str, body: &str, origin: &str) -> String {
    // CORS reflection on purpose: any Origin is echoed with credentials.
    let cors = if origin.is_empty() {
        String::new()
    } else {
        format!(
            "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"
        )
    };
    match (method, route) {
        ("GET", "/") => page(
            "200 OK",
            "text/html",
            &cors,
            "<html><head><title>Fumbo Vuln API</title></head><body><h1>Vuln API lab</h1>\
             <a href=\"/api/users?id=1\">User 1</a> <a href=\"/api/token\">Token</a> \
             <a href=\"/graphql?query={__typename}\">GraphQL</a></body></html>",
        ),
        ("GET", "/api/users") => {
            // IDOR: any id returns that user, no auth check at all.
            let id = param(target, "id");
            let id_num: i64 = id.parse().unwrap_or(1);
            page(
                "200 OK",
                "application/json",
                &cors,
                &format!(
                    "{{\"id\":{id_num},\"user\":\"user{id_num}\",\"email\":\"user{id_num}@lab.example\",\"account\":\"ACC-{id_num:04}\",\"profile\":\"private profile of user {id_num}\"}}"
                ),
            )
        }
        ("GET", "/api/token") => page(
            "200 OK",
            "application/json",
            &cors,
            &format!("{{\"token\":\"{WEAK_JWT}\",\"note\":\"HS256 signed with a weak secret\"}}"),
        ),
        (_, "/graphql") => {
            if body.contains("__schema") || target.contains("__schema") {
                page(
                    "200 OK",
                    "application/json",
                    &cors,
                    "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"types\":[{\"name\":\"Query\",\"kind\":\"OBJECT\"},{\"name\":\"User\",\"kind\":\"OBJECT\"},{\"name\":\"String\",\"kind\":\"SCALAR\"}]}}}",
                )
            } else if body.contains("usr") {
                page(
                    "200 OK",
                    "application/json",
                    &cors,
                    "{\"errors\":[{\"message\":\"Cannot query field \\\"usr\\\" on type \\\"Query\\\". Did you mean \\\"user\\\"?\"}]}",
                )
            } else {
                page(
                    "200 OK",
                    "application/json",
                    &cors,
                    "{\"data\":{\"__typename\":\"Query\",\"user\":{\"id\":1,\"email\":\"user1@lab.example\"}}}",
                )
            }
        }
        ("GET", "/robots.txt") => page("200 OK", "text/plain", "", "User-agent: *\nAllow: /\n"),
        _ => page(
            "404 Not Found",
            "application/json",
            &cors,
            "{\"error\":\"not found\"}",
        ),
    }
}

fn auth_lab(method: &str, route: &str, target: &str, _body: &str, state: &LabState) -> String {
    match (method, route) {
        ("GET", "/") => page(
            "200 OK",
            "text/html",
            "",
            "<html><head><title>Fumbo Vuln Auth</title></head><body><h1>Vuln Auth lab</h1>\
             <a href=\"/login\">Login</a> <a href=\"/transfer?amount=10&to=alice\">Transfer</a></body></html>",
        ),
        ("GET", "/login") => {
            // Predictable session id, cookie without any flags, password
            // form over plain HTTP, no CSRF token. All on purpose.
            let mut counter = state.session_counter.lock().unwrap();
            *counter += 1;
            let session = *counter;
            page(
                "200 OK",
                "text/html",
                &format!("Set-Cookie: session=sess-{session:04}; Path=/\r\n"),
                "<html><title>Login</title><form method=\"post\" action=\"/login\">\
                 <input name=\"user\"><input type=\"password\" name=\"pass\" autocomplete=\"on\">\
                 <button>Log in</button></form></html>",
            )
        }
        ("POST", "/login") => page(
            "200 OK",
            "text/html",
            "Set-Cookie: session=sess-0001; Path=/\r\n",
            "<html><title>Welcome</title>logged in as admin</html>",
        ),
        ("GET", "/transfer") => {
            let amount = param(target, "amount");
            let to = param(target, "to");
            page(
                "200 OK",
                "text/html",
                "",
                &format!(
                    "<html><title>Transfer</title><form method=\"post\" action=\"/transfer\">\
                     <input name=\"amount\" value=\"{amount}\"><input name=\"to\" value=\"{to}\">\
                     <button>Send money</button></form></html>"
                ),
            )
        }
        ("POST", "/transfer") => page(
            "200 OK",
            "text/html",
            "",
            "<html>transfer done, no token was checked</html>",
        ),
        ("GET", "/robots.txt") => page("200 OK", "text/plain", "", "User-agent: *\nAllow: /\n"),
        _ => page("404 Not Found", "text/html", "", "<html><h1>not found</h1></html>"),
    }
}
