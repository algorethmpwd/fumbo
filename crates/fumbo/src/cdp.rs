//! Browser-driven crawl over the Chrome DevTools Protocol.
//!
//! Uses a Chromium/Chrome already installed on the machine; Fumbo never
//! downloads a browser. Set FUMBO_CHROME to the binary path, or have
//! chromium / google-chrome on PATH (Program Files locations are also
//! probed on Windows). The browser runs headless with a throwaway
//! profile, JavaScript renders each page, and the rendered DOM feeds
//! the same site map and history as the BFS crawler. Scope is checked
//! before every navigation; out-of-scope links are recorded in the
//! site map but never visited.
//!
//! Honest status: CDP message handling and the WebSocket framing are
//! unit tested. A live browser crawl needs a local Chrome; where none
//! is installed the command fails with a clear message instead of
//! pretending.

use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use fumbo_core::web::{extract_html, Url};
use serde::Serialize;
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone, Debug)]
pub struct BrowserCrawlOptions {
    pub seeds: Vec<String>,
    pub max_pages: usize,
    pub wait_ms: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct BrowserCrawlOutcome {
    pub visited: usize,
    pub discovered: usize,
    pub out_of_scope_skipped: usize,
    pub urls: Vec<String>,
    pub errors: Vec<String>,
    pub browser: String,
}

/// Find a local Chromium/Chrome binary. No downloads, ever.
pub fn find_chrome() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("FUMBO_CHROME") {
        let path = PathBuf::from(path);
        if path.exists() {
            return Some(path);
        }
    }
    let names = [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "chrome",
        "msedge",
    ];
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                for candidate in [dir.join(name), dir.join(format!("{name}.exe"))] {
                    if candidate.exists() {
                        return Some(candidate);
                    }
                }
            }
        }
    }
    // Well-known install locations per OS.
    let mut candidates: Vec<PathBuf> = vec![
        PathBuf::from("/usr/bin/chromium"),
        PathBuf::from("/usr/bin/google-chrome"),
        PathBuf::from("/snap/bin/chromium"),
        PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
    ];
    if let Ok(program_files) = std::env::var("ProgramFiles") {
        candidates.push(PathBuf::from(format!(
            "{program_files}\\Google\\Chrome\\Application\\chrome.exe"
        )));
        candidates.push(PathBuf::from(format!(
            "{program_files}\\Microsoft\\Edge\\Application\\msedge.exe"
        )));
    }
    candidates.into_iter().find(|p| p.exists())
}

struct CdpClient {
    stream: TcpStream,
    buffer: Vec<u8>,
    next_id: u64,
}

impl CdpClient {
    async fn connect(ws_url: &str) -> Result<Self> {
        // ws://127.0.0.1:port/devtools/page/<id>
        let rest = ws_url
            .strip_prefix("ws://")
            .ok_or_else(|| anyhow!("unsupported CDP websocket URL {ws_url}"))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = fumbo_core::split_authority(authority, 80);
        let mut stream = TcpStream::connect((host.as_str(), port))
            .await
            .context("connecting to CDP websocket")?;
        // Fixed key is fine: this is a local socket, not a secret.
        let handshake = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(handshake.as_bytes()).await?;
        let mut buffer: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buffer[..pos]).into_owned();
                if !head.contains("101") {
                    return Err(anyhow!(
                        "CDP websocket upgrade failed: {}",
                        head.lines().next().unwrap_or("")
                    ));
                }
                buffer.drain(..pos + 4);
                break;
            }
            let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk))
                .await
                .map_err(|_| anyhow!("CDP handshake timed out"))??;
            if n == 0 {
                return Err(anyhow!("CDP connection closed during handshake"));
            }
            buffer.extend_from_slice(&chunk[..n]);
        }
        Ok(CdpClient {
            stream,
            buffer,
            next_id: 1,
        })
    }

    async fn call(&mut self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        let id = self.next_id;
        self.next_id += 1;
        let message = fumbo_core::phase4::cdp_request(id, method, params);
        let frame = fumbo_core::phase4::ws_client_frame(message.as_bytes());
        self.stream.write_all(&frame).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            if let Some((opcode, payload, consumed)) =
                fumbo_core::phase4::ws_parse_frame(&self.buffer)
            {
                self.buffer.drain(..consumed);
                if opcode == 8 {
                    return Err(anyhow!("CDP websocket closed"));
                }
                if opcode != 1 {
                    continue;
                }
                let text = String::from_utf8_lossy(&payload).into_owned();
                if let Some(error) = fumbo_core::phase4::cdp_error(&text, id) {
                    return Err(anyhow!("CDP {method} failed: {error}"));
                }
                if let Some(result) = fumbo_core::phase4::cdp_result(&text, id) {
                    return Ok(result);
                }
                continue;
            }
            let mut chunk = [0u8; 65536];
            let read = tokio::time::timeout_at(deadline, self.stream.read(&mut chunk)).await;
            match read {
                Err(_) => return Err(anyhow!("CDP {method} timed out")),
                Ok(Ok(0)) => return Err(anyhow!("CDP connection closed")),
                Ok(Ok(n)) => self.buffer.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => return Err(e.into()),
            }
        }
    }
}

async fn http_get_json(host: &str, port: u16, path: &str) -> Result<serde_json::Value> {
    let mut stream = TcpStream::connect((host, port)).await?;
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => return Err(e.into()),
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    // Chrome may answer chunked; strip chunk framing crudely by finding
    // the first JSON bracket.
    let start = body.find(['[', '{']).unwrap_or(0);
    serde_json::from_str(body[start..].trim())
        .map_err(|e| anyhow!("CDP /json response was not JSON: {e}"))
}

/// Crawl with a real browser engine. JavaScript runs, rendered links
/// are followed breadth-first within scope and the page budget.
pub async fn browser_crawl(
    state: &Arc<AppState>,
    options: &BrowserCrawlOptions,
) -> Result<BrowserCrawlOutcome> {
    if state.scope().is_empty() {
        return Err(anyhow!(
            "scope is empty: browser crawl refuses to navigate. Set scope first"
        ));
    }
    let chrome = find_chrome().ok_or_else(|| {
        anyhow!(
            "no local Chromium/Chrome found. Install Chromium (free) or set FUMBO_CHROME to its path. Fumbo never downloads a browser."
        )
    })?;
    let profile = std::env::temp_dir().join(format!("fumbo-cdp-profile-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&profile);
    let mut child = tokio::process::Command::new(&chrome)
        .args([
            "--headless=new",
            "--disable-gpu",
            // Needed in containers/CI sandboxes without user namespaces.
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--no-first-run",
            "--no-default-browser-check",
            "--remote-debugging-port=0",
            &format!("--user-data-dir={}", profile.display()),
            "about:blank",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .with_context(|| format!("launching {}", chrome.display()))?;

    let result = browser_crawl_inner(state, options, &profile, &chrome).await;
    let _ = child.kill().await;
    let _ = std::fs::remove_dir_all(&profile);
    result
}

async fn browser_crawl_inner(
    state: &Arc<AppState>,
    options: &BrowserCrawlOptions,
    profile: &std::path::Path,
    chrome: &std::path::Path,
) -> Result<BrowserCrawlOutcome> {
    // Chrome writes the chosen debugging port to DevToolsActivePort.
    let port_file = profile.join("DevToolsActivePort");
    let mut port: Option<u16> = None;
    for _ in 0..50 {
        if let Ok(text) = std::fs::read_to_string(&port_file) {
            if let Some(first) = text.lines().next() {
                port = first.trim().parse().ok();
                if port.is_some() {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let port = port.ok_or_else(|| anyhow!("Chrome did not open a debugging port"))?;
    let targets = http_get_json("127.0.0.1", port, "/json/list").await?;
    let ws_url = targets
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find_map(|t| t["webSocketDebuggerUrl"].as_str().map(|s| s.to_string()))
        })
        .ok_or_else(|| anyhow!("no debuggable page target from Chrome"))?;
    let mut cdp = CdpClient::connect(&ws_url).await?;
    cdp.call("Page.enable", serde_json::json!({})).await?;
    cdp.call("Runtime.enable", serde_json::json!({})).await?;

    let mut outcome = BrowserCrawlOutcome {
        browser: chrome.display().to_string(),
        ..Default::default()
    };
    let mut queue: VecDeque<Url> = VecDeque::new();
    let mut seen: HashSet<String> = HashSet::new();
    for seed in &options.seeds {
        let url = Url::parse(seed)?;
        state.scope().check_active(&url.host)?;
        if seen.insert(url.normalized_key()) {
            queue.push_back(url);
        }
    }
    while let Some(url) = queue.pop_front() {
        if outcome.visited >= options.max_pages {
            break;
        }
        if !state.scope().allows(&url.host) {
            outcome.out_of_scope_skipped += 1;
            continue;
        }
        let nav = cdp
            .call(
                "Page.navigate",
                serde_json::json!({"url": url.to_url_string()}),
            )
            .await;
        if let Err(e) = nav {
            outcome
                .errors
                .push(format!("{}: {e:#}", url.to_url_string()));
            continue;
        }
        tokio::time::sleep(Duration::from_millis(options.wait_ms.max(100))).await;
        let evaluated = cdp
            .call(
                "Runtime.evaluate",
                serde_json::json!({
                    "expression": "JSON.stringify({href: location.href, title: document.title, html: document.documentElement ? document.documentElement.outerHTML.slice(0, 200000) : ''})",
                    "returnByValue": true,
                }),
            )
            .await;
        let rendered = match evaluated {
            Ok(result) => result["result"]["value"].as_str().unwrap_or("").to_string(),
            Err(e) => {
                outcome
                    .errors
                    .push(format!("{}: {e:#}", url.to_url_string()));
                continue;
            }
        };
        let parsed: serde_json::Value =
            serde_json::from_str(&rendered).unwrap_or(serde_json::json!({}));
        let html = parsed["html"].as_str().unwrap_or("").to_string();
        let final_url = parsed["href"]
            .as_str()
            .and_then(|h| Url::parse(h).ok())
            .unwrap_or_else(|| url.clone());
        outcome.visited += 1;
        outcome.urls.push(final_url.to_url_string());
        // Record rendered page in history + site map like the BFS crawler.
        {
            let req = fumbo_core::HttpMessage {
                start_line: format!("GET {} HTTP/1.1", final_url.path_and_query()),
                headers: vec![("Host".into(), final_url.authority())],
                body: Vec::new(),
            };
            let resp = fumbo_core::HttpMessage {
                start_line: "HTTP/1.1 200 OK".into(),
                headers: vec![("Content-Type".into(), "text/html".into())],
                body: html.as_bytes().to_vec(),
            };
            let store = state.store.lock().unwrap();
            let _ = store.add_history(
                "browser-crawl",
                &final_url.scheme,
                &final_url.host,
                final_url.port,
                &req,
                Some(&resp),
                0,
                "rendered DOM",
            );
            let _ = store.upsert_endpoint(
                &final_url.scheme,
                &final_url.host,
                final_url.port,
                &final_url.path,
                "GET",
                &final_url.param_names(),
                Some(200),
                state.scope().allows(&final_url.host),
                "browser-crawl",
            );
        }
        let extracted = extract_html(&html, &final_url);
        for link in extracted.links.into_iter().chain(extracted.js_endpoints) {
            outcome.discovered += 1;
            if !state.scope().allows(&link.host) {
                outcome.out_of_scope_skipped += 1;
                let store = state.store.lock().unwrap();
                let _ = store.upsert_endpoint(
                    &link.scheme,
                    &link.host,
                    link.port,
                    &link.path,
                    "GET",
                    &link.param_names(),
                    None,
                    false,
                    "browser-crawl",
                );
                continue;
            }
            if seen.insert(link.normalized_key()) {
                queue.push_back(link);
            }
        }
    }
    Ok(outcome)
}
