//! v0.8.5 intercept audit: HTTP + HTTPS MITM hold/edit/forward/drop,
//! toggle persistence, turning off releases held, diagnostics, UI.
use fumbo::ca::Ca;
use fumbo::state::{AppState, InterceptDecision, OutOfScope};
use fumbo_core::{Scope, Store};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn echo_response(req: &str) -> String {
    let path = req.split_whitespace().nth(1).unwrap_or("/");
    let edit = req
        .lines()
        .find(|l| l.to_lowercase().starts_with("x-edit:"))
        .map(|l| l.split(':').nth(1).unwrap_or("").trim())
        .unwrap_or("");
    let body = format!("{path}|{edit}");
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

async fn start_http_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = stream.write_all(echo_response(&req).as_bytes()).await;
            });
        }
    });
    port
}

async fn start_https_origin() -> u16 {
    fumbo::ca::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!(
        "fumbo-v085-origin-ca-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let ca = Ca::load_or_create(&dir).unwrap();
    let mut config = (*ca.server_config("127.0.0.1").unwrap()).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 8192];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let _ = tls.write_all(echo_response(&req).as_bytes()).await;
                }
            });
        }
    });
    port
}

fn test_state(scope: Vec<String>) -> Arc<AppState> {
    fumbo::ca::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!(
        "fumbo-v085-ca-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let ca = Ca::load_or_create(&dir).unwrap();
    let state = AppState::new(
        Store::open_memory().unwrap(),
        ca,
        OutOfScope::Passthrough,
        true,
    )
    .unwrap();
    state.set_scope(Scope::new(scope)).unwrap();
    state
}

async fn start_proxy(state: Arc<AppState>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = fumbo::proxy::serve_proxy(listener, state).await;
    });
    port
}

async fn wait_pending(state: &Arc<AppState>) -> fumbo::state::PendingIntercept {
    for _ in 0..100 {
        if let Some(p) = state.pending_sorted().into_iter().next() {
            return p;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "request was never held; diag={:?}",
        state.diag().last_reason
    );
}

#[tokio::test]
async fn http_intercept_hold_edit_forward_and_drop() {
    let origin = start_http_origin().await;
    let state = test_state(vec!["127.0.0.1".into()]);
    let proxy = start_proxy(state.clone()).await;
    state.set_intercept(true);

    // Forward with an edit.
    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
        s.write_all(
            format!("GET http://127.0.0.1:{origin}/hello HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    });
    let held = wait_pending(&state).await;
    assert_eq!(held.path, "/hello");
    assert!(held.held_at_ms > 0);
    let edited = held
        .raw
        .replace("/hello", "/edited")
        .replace("\n\n", "\nX-Edit: yes\n\n");
    assert!(state.decide(held.id, InterceptDecision::Forward(Some(edited))));
    let resp = client.await.unwrap();
    assert!(resp.contains("/edited|yes"), "resp: {resp}");

    // Drop.
    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
        s.write_all(
            format!("GET http://127.0.0.1:{origin}/dropme HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    });
    let held = wait_pending(&state).await;
    assert!(state.decide(held.id, InterceptDecision::Drop));
    let resp = client.await.unwrap();
    assert!(resp.contains("403"), "resp: {resp}");
    assert!(resp.contains("dropped by intercept"));

    let diag = state.diag();
    assert_eq!(diag.held_total, 2);
    assert_eq!(diag.forwarded, 1);
    assert_eq!(diag.dropped, 1);
}

#[tokio::test]
async fn https_mitm_intercept_hold_and_forward() {
    let origin = start_https_origin().await;
    let state = test_state(vec!["127.0.0.1".into()]);
    let proxy = start_proxy(state.clone()).await;
    state.set_intercept(true);

    let client = tokio::spawn(async move {
        let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
        stream
            .write_all(
                format!("CONNECT 127.0.0.1:{origin} HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut buf = vec![0u8; 1024];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("200"));
        let connector =
            TlsConnector::from(fumbo::client::tls_client_config_alpn(true, &[b"http/1.1"]));
        let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
        let mut tls = connector.connect(name, stream).await.unwrap();
        tls.write_all(
            format!(
                "GET /secure HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match tls.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    });
    let held = wait_pending(&state).await;
    assert_eq!(held.scheme, "https");
    assert_eq!(held.path, "/secure");
    assert!(state.decide(held.id, InterceptDecision::Forward(None)));
    let resp = client.await.unwrap();
    assert!(resp.contains("/secure|"), "resp: {resp}");
    let diag = state.diag();
    assert!(diag.connect_requests >= 1);
    assert!(diag.tls_handshakes >= 1);
}

#[tokio::test]
async fn intercept_off_releases_held_and_toggle_persists() {
    let origin = start_http_origin().await;
    let state = test_state(vec![]); // empty scope = hold everything
    let proxy = start_proxy(state.clone()).await;
    state.set_intercept(true);
    assert_eq!(
        state
            .store
            .lock()
            .unwrap()
            .setting_get("intercept")
            .unwrap(),
        Some("1".to_string())
    );

    let client = tokio::spawn(async move {
        let mut s = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
        s.write_all(
            format!("GET http://127.0.0.1:{origin}/held HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    });
    let _held = wait_pending(&state).await;
    // Turning off must forward held traffic, never hang the browser.
    assert_eq!(state.set_intercept(false), 1);
    let resp = tokio::time::timeout(Duration::from_secs(5), client)
        .await
        .expect("client hung after intercept off")
        .unwrap();
    assert!(resp.contains("/held|"), "resp: {resp}");
    assert_eq!(
        state
            .store
            .lock()
            .unwrap()
            .setting_get("intercept")
            .unwrap(),
        Some("0".to_string())
    );

    // Out-of-scope traffic is diagnosed, not silently passed.
    state
        .set_scope(Scope::new(vec!["example.com".into()]))
        .unwrap();
    state.set_intercept(true);
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    s.write_all(
        format!("GET http://127.0.0.1:{origin}/oos HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.contains("/oos|"));
    assert!(state.pending_sorted().is_empty());
    let diag = state.diag();
    assert_eq!(diag.last_host, "127.0.0.1");
    assert!(!diag.last_in_scope);
    assert!(diag.out_of_scope >= 1);
    assert!(diag.last_reason.contains("out of scope"));
}

#[test]
fn intercept_ui_is_obvious() {
    let html = fumbo::ui::INDEX_HTML;
    for needle in [
        "held</span>",
        "Turn intercept ON",
        "Forward edited (f)",
        "Drop (d)",
        "Forward all",
        "NO traffic has reached Fumbo yet",
        "FoxyProxy",
        "OUT OF SCOPE",
        "does not trust the Fumbo CA",
        "WebSocket frames",
        "toggleIntercept",
    ] {
        assert!(html.contains(needle), "UI missing: {needle}");
    }
}
