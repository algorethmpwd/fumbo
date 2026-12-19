use fumbo::ca::Ca;
use fumbo::state::{AppState, OutOfScope};
use fumbo_core::{HistoryFilter, Scope, Store};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let _ = stream.read(&mut buf).await;
                let body = "hello from origin";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

fn test_state(scope: Vec<String>) -> Arc<AppState> {
    fumbo::ca::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!(
        "fumbo-test-ca-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let ca = Ca::load_or_create(&dir).unwrap();
    let store = Store::open_memory().unwrap();
    let state = AppState::new(store, ca, OutOfScope::Refuse, false).unwrap();
    state.set_scope(Scope::new(scope)).unwrap();
    state
}

#[tokio::test]
async fn proxy_captures_history() {
    let origin_port = start_origin().await;
    let state = test_state(vec!["127.0.0.1".to_string()]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let serve_state = state.clone();
    tokio::spawn(async move {
        let _ = fumbo::proxy::serve_proxy(listener, serve_state).await;
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let request = format!(
        "GET http://127.0.0.1:{origin_port}/hello?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(response.contains("200 OK"), "response was: {response}");
    assert!(response.contains("hello from origin"));

    let entries = state
        .store
        .lock()
        .unwrap()
        .history(&HistoryFilter::default())
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].host, "127.0.0.1");
    assert_eq!(entries[0].path, "/hello?x=1");
    assert_eq!(entries[0].status, Some(200));
    assert!(entries[0].resp_body.contains("hello from origin"));
}

#[tokio::test]
async fn scope_refuses_out_of_scope_and_active_tools() {
    let origin_port = start_origin().await;
    let state = test_state(vec!["example.com".to_string()]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let serve_state = state.clone();
    tokio::spawn(async move {
        let _ = fumbo::proxy::serve_proxy(listener, serve_state).await;
    });

    // Proxy in refuse mode blocks out-of-scope hosts.
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let request = format!(
        "GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(response.contains("403"), "response was: {response}");

    // Repeater refuses out-of-scope and empty-scope sends before any socket.
    let raw = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let refused =
        fumbo::tools::send_repeater(&state, "http", "127.0.0.1", origin_port, raw, "test").await;
    assert!(refused.is_err());

    let empty = test_state(vec![]);
    let refused_empty =
        fumbo::tools::send_repeater(&empty, "http", "127.0.0.1", origin_port, raw, "test").await;
    assert!(refused_empty.is_err());
}

#[tokio::test]
async fn repeater_and_intruder_against_origin() {
    let origin_port = start_origin().await;
    let state = test_state(vec!["127.0.0.1".to_string()]);
    let raw = "GET /rep HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let outcome =
        fumbo::tools::send_repeater(&state, "http", "127.0.0.1", origin_port, raw, "test")
            .await
            .unwrap();
    assert_eq!(outcome.status, Some(200));
    assert!(outcome.response_body.contains("hello from origin"));

    let template = "GET /?id=\u{00a7}1\u{00a7} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let attack = fumbo::tools::run_intruder(
        &state,
        "http",
        "127.0.0.1",
        origin_port,
        template,
        fumbo_core::IntruderMode::Sniper,
        vec![vec!["1".to_string(), "2".to_string(), "3".to_string()]],
        3,
    )
    .await
    .unwrap();
    assert_eq!(attack.sent, 3);
    assert_eq!(attack.results.len(), 3);
    assert!(attack.results.iter().all(|r| r.status == Some(200)));
}
