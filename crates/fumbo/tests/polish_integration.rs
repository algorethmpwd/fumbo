//! Polish pass proof: AI provider mocks (Anthropic, Gemini), HTTP
//! robustness caps, proxy concurrency, 10k-row history search, DOM
//! report API, and the WASM plugin end to end (feature-gated).

use fumbo::ai::{chat_with_key, explain_prompt, hunt_prompt, triage_prompt, AiConfig};
use fumbo::ca::Ca;
use fumbo::client::Conn;
use fumbo::state::{AppState, OutOfScope};
use fumbo_core::{HistoryEntry, HistoryFilter, Scope, Store};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn test_state(scope: Vec<String>) -> Arc<AppState> {
    fumbo::ca::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("fumbo-polish-ca-{}", std::process::id()));
    let ca = Ca::load_or_create(&dir).unwrap();
    let state =
        AppState::new(Store::open_memory().unwrap(), ca, OutOfScope::Refuse, false).unwrap();
    state.set_scope(Scope::new(scope)).unwrap();
    state
}

/// One-shot mock HTTP server: captures the raw request, replies JSON.
async fn mock_provider(reply_body: &'static str) -> (u16, Arc<Mutex<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(String::new()));
    let cap = captured.clone();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(pos) = text.find("\r\n\r\n") {
                    let len: usize = text[..pos]
                        .lines()
                        .find_map(|l| {
                            l.to_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + len {
                        break;
                    }
                }
            }
            *cap.lock().unwrap() = String::from_utf8_lossy(&buf).into_owned();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply_body.len(),
                reply_body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    (port, captured)
}

fn entry_with_secret() -> HistoryEntry {
    HistoryEntry {
        id: 1,
        ts: 0,
        source: "proxy".into(),
        method: "POST".into(),
        scheme: "https".into(),
        host: "target.test".into(),
        port: 443,
        path: "/login?token=supersecrettoken123".into(),
        status: Some(200),
        req_head: "POST /login HTTP/1.1\r\nHost: target.test\r\nAuthorization: Bearer supersecrettoken123\r\nCookie: session=supersecrettoken123".into(),
        req_body: "{\"password\":\"supersecrettoken123\"}".into(),
        resp_head: "HTTP/1.1 200 OK".into(),
        resp_body: "welcome".into(),
        duration_ms: 5,
        note: String::new(),
    }
}

#[tokio::test]
async fn anthropic_mock_shape_headers_redaction() {
    let (port, captured) =
        mock_provider(r#"{"content":[{"type":"text","text":"anthropic says test the login"}]}"#)
            .await;
    let config = AiConfig {
        provider: "anthropic".into(),
        model: "claude-test".into(),
        base_url: format!("http://127.0.0.1:{port}"),
        key_ref: "test".into(),
    };
    let prompt = explain_prompt(&entry_with_secret());
    assert!(
        !prompt.contains("supersecrettoken123"),
        "prompt leaked secret"
    );
    let out = chat_with_key(&config, "system", &prompt, Some("test-key-123"))
        .await
        .unwrap();
    assert_eq!(out, "anthropic says test the login");
    let raw = captured.lock().unwrap().clone();
    assert!(raw.starts_with("POST /v1/messages "), "raw: {raw}");
    assert!(raw.contains("x-api-key: test-key-123"), "raw: {raw}");
    assert!(raw.contains("anthropic-version: 2023-06-01"));
    assert!(raw.contains("\"model\":\"claude-test\""));
    assert!(raw.contains("\"max_tokens\":2048"));
    assert!(
        !raw.contains("supersecrettoken123"),
        "request leaked secret"
    );
}

#[tokio::test]
async fn gemini_mock_shape_headers_redaction() {
    let (port, captured) = mock_provider(
        r#"{"candidates":[{"content":{"parts":[{"text":"gemini says check idor"}]}}]}"#,
    )
    .await;
    let config = AiConfig {
        provider: "gemini".into(),
        model: "gemini-test".into(),
        base_url: format!("http://127.0.0.1:{port}"),
        key_ref: "test".into(),
    };
    let finding = fumbo_core::findings::Finding {
        id: 7,
        check_id: "idor".into(),
        title: "IDOR".into(),
        severity: "high".into(),
        confidence: "firm".into(),
        host: "target.test".into(),
        path: "/api/users/2".into(),
        param: "id".into(),
        evidence: "token=supersecrettoken123 in response".into(),
        cwe: "CWE-639".into(),
        remediation: "check ownership".into(),
        history_id: 1,
        source: "scanner-active".into(),
        first_seen: 0,
        last_seen: 0,
        count: 1,
    };
    let prompt = triage_prompt(&finding);
    assert!(!prompt.contains("supersecrettoken123"));
    let hunt = hunt_prompt("[{\"evidence\":\"Bearer supersecrettoken123\"}]", "{}");
    assert!(!hunt.contains("supersecrettoken123"));
    let out = chat_with_key(&config, "system", &prompt, Some("gem-key-9"))
        .await
        .unwrap();
    assert_eq!(out, "gemini says check idor");
    let raw = captured.lock().unwrap().clone();
    assert!(
        raw.starts_with("POST /v1beta/models/gemini-test:generateContent "),
        "raw: {raw}"
    );
    assert!(raw.contains("x-goog-api-key: gem-key-9"), "raw: {raw}");
    assert!(raw.contains("system_instruction"));
    assert!(
        !raw.contains("supersecrettoken123"),
        "request leaked secret"
    );
}

async fn conn_from(bytes: Vec<u8>) -> Conn {
    let (mut a, b) = tokio::io::duplex(1024 * 1024);
    tokio::spawn(async move {
        let _ = a.write_all(&bytes).await;
        // Keep the write half open briefly so reads see data then EOF
        // only when the test is done with it.
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    Conn::new(Box::new(b))
}

#[tokio::test]
async fn robustness_malformed_and_caps() {
    // Garbage start line is refused plainly.
    let mut c = conn_from(b"hello there friend\r\n\r\n".to_vec()).await;
    let err = c.read_message(false, "").await.unwrap_err().to_string();
    assert!(err.contains("malformed HTTP start line"), "err: {err}");

    // Huge Content-Length refused before reading the body.
    let mut c =
        conn_from(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999\r\n\r\n".to_vec())
            .await;
    let err = c.read_message(false, "").await.unwrap_err().to_string();
    assert!(err.contains("body too large"), "err: {err}");

    // Huge head refused.
    let mut big = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
    big.extend(std::iter::repeat_n(b'a', 1100 * 1024));
    let mut c = conn_from(big).await;
    let err = c.read_message(false, "").await.unwrap_err().to_string();
    assert!(err.contains("head too large"), "err: {err}");

    // Malformed chunk size refused.
    let mut c = conn_from(
        b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n"
            .to_vec(),
    )
    .await;
    let err = c.read_message(false, "").await.unwrap_err().to_string();
    assert!(err.contains("malformed chunk size"), "err: {err}");

    // Truncated body is an error, not a silent short read.
    let (mut a, b) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let _ = a
            .write_all(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc")
            .await;
        drop(a);
    });
    let mut c = Conn::new(Box::new(b));
    let err = c.read_message(false, "").await.unwrap_err().to_string();
    assert!(err.contains("closed mid-body"), "err: {err}");

    // Slow peer hits the read timeout with a plain message.
    let (_a, b) = tokio::io::duplex(4096);
    let mut c = Conn::new(Box::new(b));
    c.set_read_timeout(Duration::from_millis(200));
    let started = Instant::now();
    let err = c.read_message(true, "GET").await.unwrap_err().to_string();
    assert!(err.contains("read timed out"), "err: {err}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn proxy_fifty_parallel_and_history_search_10k() {
    // Origin that answers every request.
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = origin.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let _ = stream.read(&mut buf).await;
                let body = "parallel ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    let state = test_state(vec!["127.0.0.1".to_string()]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let serve_state = state.clone();
    tokio::spawn(async move {
        let _ = fumbo::proxy::serve_proxy(listener, serve_state).await;
    });

    let started = Instant::now();
    let mut tasks = Vec::new();
    for i in 0..50 {
        tasks.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
            let req = format!(
                "GET http://127.0.0.1:{origin_port}/p{i} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).await.unwrap();
            assert!(resp.contains("parallel ok"), "resp {i}: {resp}");
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert!(started.elapsed() < Duration::from_secs(20));
    let entries = state
        .store
        .lock()
        .unwrap()
        .history(&HistoryFilter {
            limit: Some(100),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(entries.len(), 50);

    // 10k rows: insert directly, then text search must stay snappy.
    {
        let store = state.store.lock().unwrap();
        for i in 0..10_000 {
            let req = fumbo_core::parse_raw_message(
                format!("GET /item/{i} HTTP/1.1\r\nHost: shop.test\r\n\r\n").as_bytes(),
            )
            .unwrap();
            let marker = if i == 9_999 { "needle-xyz" } else { "ordinary" };
            let resp = fumbo_core::parse_raw_message(
                format!("HTTP/1.1 200 OK\r\n\r\n{marker} {i}").as_bytes(),
            )
            .unwrap();
            store
                .add_history("test", "http", "shop.test", 80, &req, Some(&resp), 1, "")
                .unwrap();
        }
        let started = Instant::now();
        let hits = store
            .history(&HistoryFilter {
                text: Some("needle-xyz".into()),
                limit: Some(10),
                ..Default::default()
            })
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].path.contains("9999"));
        assert!(
            elapsed < Duration::from_secs(2),
            "10k search took {elapsed:?}"
        );
    }
}

#[tokio::test]
async fn dom_report_api_creates_finding() {
    let state = test_state(vec!["127.0.0.1".to_string()]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = listener.local_addr().unwrap().port();
    let serve_state = state.clone();
    tokio::spawn(async move {
        let _ = fumbo::api::serve_api(listener, serve_state).await;
    });
    let body = serde_json::json!({
        "page_url": "http://127.0.0.1:18099/dom#<b>canary</b>",
        "sink": "innerHTML",
        "source": "location.hash",
        "detail": "<b>canary</b>"
    })
    .to_string();
    let mut client = TcpStream::connect(("127.0.0.1", api_port)).await.unwrap();
    let req = format!(
        "POST /api/dom-report HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    client.read_to_string(&mut resp).await.unwrap();
    assert!(resp.contains("200"), "resp: {resp}");
    let findings = state
        .store
        .lock()
        .unwrap()
        .findings(None, None, 10)
        .unwrap();
    assert!(
        findings.iter().any(|f| f.check_id == "dom-xss-runtime"),
        "findings: {findings:?}"
    );
    // The shipped snippet hooks the expanded sink set.
    let snippet = include_str!("../assets/dom-snippet.js");
    for sink in [
        "innerHTML",
        "eval",
        "Function",
        "setTimeout",
        "location.assign",
        "jQuery.html",
        "postMessage",
    ] {
        assert!(snippet.contains(sink), "snippet missing {sink}");
    }
}

#[cfg(feature = "wasm-plugins")]
#[tokio::test]
async fn wasm_plugin_end_to_end() {
    let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../plugins/example-wasm/plugin.json");
    let (manifest, dir) = fumbo::plugins::load_manifest(&manifest_path).unwrap();
    // Passive hook executes in the sandbox and findings land in store.
    let state = test_state(vec!["127.0.0.1".to_string()]);
    {
        let store = state.store.lock().unwrap();
        let req = fumbo_core::parse_raw_message(b"GET /debug HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let resp =
            fumbo_core::parse_raw_message(b"HTTP/1.1 200 OK\r\n\r\nDEBUG=true fumbo-wasm-canary")
                .unwrap();
        store
            .add_history("test", "http", "127.0.0.1", 80, &req, Some(&resp), 1, "")
            .unwrap();
    }
    let findings = fumbo::plugins::run_plugin_passive(&state, &manifest, &dir, 10).unwrap();
    assert!(!findings.is_empty(), "wasm passive found nothing");
    let stored = state
        .store
        .lock()
        .unwrap()
        .findings(None, None, 10)
        .unwrap();
    assert!(stored.iter().any(|f| f.source == "plugin"));

    // Match-replace hook.
    let changed =
        fumbo::plugins::run_plugin_match_replace(&manifest, &dir, "request", "body", "debug=false")
            .unwrap();
    assert!(changed.contains("debug=true"), "changed: {changed}");

    // Active hook: plugin proposes payload, Fumbo sends under budget.
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = origin.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                // Simulate SSTI: evaluate the canary expression.
                let body = if req.contains("997") {
                    "result 988027".to_string()
                } else {
                    "result x".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    let options = fumbo::scanner::ActiveOptions {
        budget: 10,
        ..Default::default()
    };
    let (sent, finding) = fumbo::plugins::run_plugin_active(
        &state,
        &manifest,
        &dir,
        &format!("http://127.0.0.1:{origin_port}/tpl?name=x"),
        "name",
        &options,
    )
    .await
    .unwrap();
    assert_eq!(sent, 3);
    assert!(finding.is_some(), "wasm active finding missing");
}
