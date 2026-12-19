use fumbo::ca::Ca;
use fumbo::state::{AppState, OutOfScope};
use fumbo_core::{Scope, Store};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Local HTTP/2 origin over TLS (leaf cert from a throwaway Fumbo CA).
async fn start_h2_origin() -> u16 {
    fumbo::ca::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!(
        "fumbo-h2-origin-ca-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let ca = Ca::load_or_create(&dir).unwrap();
    let acceptor = TlsAcceptor::from(ca.server_config("127.0.0.1").unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(stream).await {
                    Ok(tls) => tls,
                    Err(_) => return,
                };
                let mut connection = match h2::server::handshake(tls).await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                while let Some(accepted) = connection.accept().await {
                    let (request, mut respond) = match accepted {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    let path = request
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str().to_string())
                        .unwrap_or_else(|| "/".to_string());
                    tokio::spawn(async move {
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "text/plain")
                            .header("x-proto", "h2")
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(response, false) {
                            let _ = send
                                .send_data(bytes::Bytes::from(format!("hello h2 {path}")), true);
                        }
                    });
                }
            });
        }
    });
    port
}

fn test_state() -> Arc<AppState> {
    fumbo::ca::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("fumbo-h2-proxy-ca-{}", std::process::id()));
    let ca = Ca::load_or_create(&dir).unwrap();
    let store = Store::open_memory().unwrap();
    // insecure_upstream: the local origin uses a throwaway CA.
    let state = AppState::new(store, ca, OutOfScope::Refuse, true).unwrap();
    state
        .set_scope(Scope::new(vec!["127.0.0.1".to_string()]))
        .unwrap();
    state
}

#[tokio::test]
async fn upstream_http2_client() {
    let port = start_h2_origin().await;
    let resp = fumbo::client::send_raw(
        "https",
        "127.0.0.1",
        port,
        "GET /direct HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        true,
    )
    .await
    .unwrap();
    assert_eq!(resp.start_line, "HTTP/2 200");
    assert_eq!(resp.header("x-proto"), Some("h2"));
    assert_eq!(String::from_utf8_lossy(&resp.body), "hello h2 /direct");
}

#[tokio::test]
async fn proxy_http2_mitm() {
    let origin_port = start_h2_origin().await;
    let state = test_state();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let proxy_state = state.clone();
    tokio::spawn(async move {
        let _ = fumbo::proxy::serve_proxy(listener, proxy_state).await;
    });

    // CONNECT through the proxy, then TLS with ALPN h2, then an h2 request.
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    stream
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf = vec![0u8; 1024];
    let n = stream.read(&mut buf).await.unwrap();
    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(head.contains("200"), "CONNECT failed: {head}");

    let connector = TlsConnector::from(fumbo::client::tls_client_config(true));
    let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let tls = connector.connect(server_name, stream).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (mut send_request, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method("GET")
        .uri(format!("https://127.0.0.1:{origin_port}/h2path?x=1"))
        .body(())
        .unwrap();
    let (response_future, _) = send_request.send_request(request, true).unwrap();
    let response = response_future.await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers().get("x-proto").unwrap(), "h2");
    let mut body_stream = response.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = body_stream.data().await {
        let chunk = chunk.unwrap();
        let len = chunk.len();
        body.extend_from_slice(&chunk);
        let _ = body_stream.flow_control().release_capacity(len);
    }
    assert_eq!(String::from_utf8_lossy(&body), "hello h2 /h2path?x=1");

    // The h2 exchange landed in history with the translated model.
    let history = state
        .store
        .lock()
        .unwrap()
        .history(&fumbo_core::HistoryFilter {
            text: Some("h2path".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].status, Some(200));
    assert!(
        history[0].req_head.contains("HTTP/2"),
        "req head: {}",
        history[0].req_head
    );
}
