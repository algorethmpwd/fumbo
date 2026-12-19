use fumbo::ca::Ca;
use fumbo::state::{AppState, OutOfScope};
use fumbo::{oast, scanner, scanner3};
use fumbo_core::{Scope, Store};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn respond(status: &str, ct: &str, extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(), body
    )
}

fn qparam(path: &str, name: &str) -> String {
    let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return fumbo_core::decoder("url-decode", v).unwrap_or_else(|_| v.to_string());
            }
        }
    }
    String::new()
}

fn header(head: &str, name: &str) -> String {
    head.lines()
        .find(|l| {
            l.to_lowercase()
                .starts_with(&format!("{}:", name.to_lowercase()))
        })
        .map(|l| {
            l.split_once(':')
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default()
        })
        .unwrap_or_default()
}

/// Fixture server-side fetch for SSRF/XXE: plain HTTP GET, no redirect.
async fn server_fetch(url: &str) {
    let Some((_, host, port, path)) = fumbo_core::parse_absolute_target(url) else {
        return;
    };
    if let Ok(mut stream) = TcpStream::connect((host.as_str(), port)).await {
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
        let _ = stream.write_all(req.as_bytes()).await;
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf).await;
    }
}

async fn start_vuln() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let content_length: usize = header(&head, "content-length").parse().unwrap_or(0);
                while buf.len() < head_end + content_length {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
                let mut parts = head.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();
                let route = path.split('?').next().unwrap_or("/").to_string();

                // WebSocket echo endpoint.
                if route == "/ws" {
                    let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let mut ws_buf: Vec<u8> = buf[head_end..].to_vec();
                    let mut chunk = [0u8; 4096];
                    loop {
                        if let Some((_fin, opcode, payload, consumed)) =
                            fumbo::proxy::parse_ws_frame(&ws_buf)
                        {
                            ws_buf.drain(..consumed);
                            let echo = format!("echo:{}", String::from_utf8_lossy(&payload));
                            let frame =
                                fumbo::proxy::encode_ws_frame(opcode, echo.as_bytes(), false);
                            if stream.write_all(&frame).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => ws_buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                }

                let response = match (method.as_str(), route.as_str()) {
                    ("GET", "/item") => {
                        let id = qparam(&path, "id");
                        if id.contains("SLEEP(2)") {
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                            respond("200 OK", "text/html", "", "<html>Item 1 details, price 100, in stock, free delivery in Nairobi, warranty included, seller rating five stars</html>")
                        } else if id.contains("AND 1=2") {
                            respond("200 OK", "text/html", "", "<html>No items found.</html>")
                        } else if id.contains('\'') && !id.contains("''") {
                            respond(
                                "500 Internal Server Error",
                                "text/html",
                                "",
                                "<html>You have an error in your SQL syntax</html>",
                            )
                        } else {
                            respond("200 OK", "text/html", "", "<html>Item 1 details, price 100, in stock, free delivery in Nairobi, warranty included, seller rating five stars</html>")
                        }
                    }
                    ("GET", "/tpl") => {
                        let name = qparam(&path, "name");
                        let rendered = name.replace("{{731*719}}", "525589");
                        respond(
                            "200 OK",
                            "text/html",
                            "",
                            &format!("<html>Hello {rendered}</html>"),
                        )
                    }
                    ("GET", "/ping") => {
                        let host = qparam(&path, "host");
                        if host.contains("sleep 2") {
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                            respond("200 OK", "text/plain", "", "pong")
                        } else if host.contains("echo FUMBO$((731*719))") {
                            respond("200 OK", "text/plain", "", "pong FUMBO525589")
                        } else {
                            respond("200 OK", "text/plain", "", "pong")
                        }
                    }
                    ("GET", "/fetch") => {
                        let url = qparam(&path, "url");
                        if url.starts_with("http://127.0.0.1") {
                            server_fetch(&url).await;
                            respond("200 OK", "text/html", "", "<html>fetched</html>")
                        } else {
                            respond("400 Bad Request", "text/html", "", "<html>bad url</html>")
                        }
                    }
                    ("POST", "/xml") => {
                        if body.contains("file:///etc/passwd") {
                            respond(
                                "200 OK",
                                "text/xml",
                                "",
                                "<root>root:x:0:0:root:/root:/bin/bash</root>",
                            )
                        } else if let Some(start) = body.find("SYSTEM \"") {
                            let rest = &body[start + 8..];
                            let url = rest.split('"').next().unwrap_or("").to_string();
                            server_fetch(&url).await;
                            respond("200 OK", "text/xml", "", "<root>parsed</root>")
                        } else {
                            respond("200 OK", "text/xml", "", "<root>fumbo-control</root>")
                        }
                    }
                    ("GET", "/ldap") => {
                        let user = qparam(&path, "user");
                        if user.contains(")(") {
                            respond(
                                "500 Internal Server Error",
                                "text/html",
                                "",
                                "<html>LDAP error: bad search filter</html>",
                            )
                        } else {
                            respond(
                                "200 OK",
                                "text/html",
                                "",
                                &format!("<html>user {user}</html>"),
                            )
                        }
                    }
                    ("GET", "/xpath") => {
                        let q = qparam(&path, "q");
                        if q.contains("' or '") {
                            respond(
                                "500 Internal Server Error",
                                "text/html",
                                "",
                                "<html>XPath error: invalid expression</html>",
                            )
                        } else {
                            respond(
                                "200 OK",
                                "text/html",
                                "",
                                &format!("<html>results {q}</html>"),
                            )
                        }
                    }
                    ("GET", "/crlf") => {
                        let x = qparam(&path, "x");
                        // Vulnerable: reflect decoded value into a header raw.
                        respond(
                            "200 OK",
                            "text/html",
                            &format!("X-Reflected: {x}\r\n"),
                            "<html>ok</html>",
                        )
                    }
                    ("GET", "/cors") => {
                        let origin = header(&head, "origin");
                        let extra = if origin.is_empty() {
                            String::new()
                        } else {
                            format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n")
                        };
                        respond("200 OK", "application/json", &extra, "{\"ok\":true}")
                    }
                    ("GET", "/hostpage") => {
                        let host = header(&head, "host");
                        let xfh = header(&head, "x-forwarded-host");
                        respond(
                            "200 OK",
                            "text/html",
                            "Cache-Control: public, max-age=60\r\n",
                            &format!("<html>canonical host {host} forwarded {xfh}</html>"),
                        )
                    }
                    ("POST", "/upload") => {
                        let filename = body
                            .split("filename=\"")
                            .nth(1)
                            .and_then(|s| s.split('"').next())
                            .unwrap_or("")
                            .to_string();
                        respond(
                            "200 OK",
                            "text/html",
                            "",
                            &format!("<html>upload complete: {filename}</html>"),
                        )
                    }
                    ("GET", "/hidden") => {
                        let debug = qparam(&path, "debug");
                        let x_debug = header(&head, "x-debug");
                        let cookie = header(&head, "cookie");
                        if debug == "fumbo1"
                            || x_debug == "fumbo1"
                            || cookie.contains("admin=fumbo1")
                        {
                            respond("200 OK", "text/html", "",
                                "<html>DEBUG PANEL with internal settings, feature flags, build info and admin tools enabled here</html>")
                        } else {
                            respond("200 OK", "text/html", "", "<html>normal page</html>")
                        }
                    }
                    ("POST", "/graphql") => {
                        if body.contains("__schema") {
                            respond("200 OK", "application/json", "",
                                "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},\"types\":[{\"name\":\"Query\",\"kind\":\"OBJECT\"},{\"name\":\"User\",\"kind\":\"OBJECT\"},{\"name\":\"Order\",\"kind\":\"OBJECT\"}]}}}")
                        } else if body.contains("usr") {
                            respond("200 OK", "application/json", "",
                                "{\"errors\":[{\"message\":\"Cannot query field usr. Did you mean user?\"}]}")
                        } else {
                            respond("200 OK", "application/json", "", "{\"data\":{}}")
                        }
                    }
                    ("GET", "/account") => {
                        let cookie = header(&head, "cookie");
                        if cookie.contains("user=") {
                            respond("200 OK", "text/html", "",
                                "<html>account profile email owner@example.com balance 5000 orders list</html>")
                        } else {
                            respond("200 OK", "text/html", "", "<html>please log in</html>")
                        }
                    }
                    ("GET", "/api/users") => respond(
                        "200 OK",
                        "application/json",
                        "",
                        "[{\"id\":1,\"name\":\"alice\"}]",
                    ),
                    _ => respond(
                        "200 OK",
                        "text/html",
                        "",
                        "<html><title>Not Found</title>Sorry, that page is missing.</html>",
                    ),
                };
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    port
}

fn test_state() -> Arc<AppState> {
    fumbo::ca::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!(
        "fumbo-test-ca-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let ca = Ca::load_or_create(&dir).unwrap();
    let state =
        AppState::new(Store::open_memory().unwrap(), ca, OutOfScope::Refuse, false).unwrap();
    state
        .set_scope(Scope::new(vec!["127.0.0.1".to_string()]))
        .unwrap();
    state
}

#[tokio::test]
async fn phase3_active_checks_and_oast() {
    let port = start_vuln().await;
    let state = test_state();
    let base = format!("http://127.0.0.1:{port}");

    // OAST HTTP + DNS listeners on ephemeral ports, same project store.
    let oast_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oast_port = oast_listener.local_addr().unwrap().port();
    let oast_state = state.clone();
    tokio::spawn(async move {
        let _ = oast::serve_http(oast_listener, oast_state).await;
    });
    let dns_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_port = dns_socket.local_addr().unwrap().port();
    let dns_state = state.clone();
    tokio::spawn(async move {
        let _ = oast::serve_dns(dns_socket, dns_state).await;
    });

    // DNS interaction recorded.
    let token = oast::new_token(&state, "test-dns").unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in [token.as_str(), "oast", "test"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0, 1, 0, 1]);
    // Some sandboxes block UDP sends entirely (EPERM). The DNS parser is
    // unit-tested; here we assert recording only when the send worked.
    match client.send_to(&query, ("127.0.0.1", dns_port)).await {
        Ok(_) => {
            let mut buf = [0u8; 512];
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                client.recv_from(&mut buf),
            )
            .await;
            assert!(
                state
                    .store
                    .lock()
                    .unwrap()
                    .oast_has_interaction(&token)
                    .unwrap(),
                "DNS OAST interaction not recorded"
            );
        }
        Err(e) => eprintln!("UDP send blocked in this environment ({e}); DNS live check skipped"),
    }

    let oast_base = format!("http://127.0.0.1:{oast_port}");
    let urls = vec![
        format!("{base}/item?id=1"),
        format!("{base}/tpl?name=guest"),
        format!("{base}/ping?host=127.0.0.1"),
        format!("{base}/fetch?url=http://127.0.0.1:{port}/api/users"),
        format!("{base}/xml?x=1"),
        format!("{base}/ldap?user=alice"),
        format!("{base}/xpath?q=book"),
        format!("{base}/crlf?x=hello"),
        format!("{base}/cors?x=1"),
        format!("{base}/hostpage?x=1"),
        format!("{base}/upload?file=test"),
    ];
    let checks: Vec<String> = [
        "sqli-bool",
        "sqli-time",
        "ssti",
        "cmdi",
        "cmdi-time",
        "ssrf",
        "xxe",
        "ldap",
        "xpath",
        "crlf",
        "cors",
        "host-header",
        "cache",
        "upload",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let outcome = scanner::run_active(
        &state,
        &scanner::ActiveOptions {
            urls,
            checks,
            budget: 600,
            delay_ms: 0,
            param: None,
            oast_base: Some(oast_base),
        },
    )
    .await
    .unwrap();
    let ids: Vec<&str> = outcome
        .findings
        .iter()
        .map(|f| f.check_id.as_str())
        .collect();
    for expected in [
        "sqli-boolean",
        "sqli-time",
        "ssti",
        "cmdi",
        "cmdi-time",
        "ssrf-oast",
        "xxe",
        "ldap-injection-hint",
        "xpath-injection-hint",
        "crlf-header-injection",
        "cors-reflected-origin",
        "host-header-injection",
        "cache-poisoning-hint",
        "file-upload-hint",
    ] {
        assert!(
            ids.contains(&expected),
            "missing {expected}; got {ids:?} skipped {:?}",
            outcome.skipped
        );
    }
    // OAST interactions exist for ssrf and xxe callbacks.
    let interactions = state
        .store
        .lock()
        .unwrap()
        .oast_interactions(None, 100)
        .unwrap();
    assert!(
        interactions.iter().filter(|i| i.protocol == "http").count() >= 2,
        "expected http OAST callbacks, got {interactions:?}"
    );
}

#[tokio::test]
async fn phase3_param_mine_graphql_idor_api_import() {
    let port = start_vuln().await;
    let state = test_state();
    let base = format!("http://127.0.0.1:{port}");

    let mined = scanner3::param_mine(&state, &format!("{base}/hidden"), 120, 0)
        .await
        .unwrap();
    let names: Vec<String> = mined
        .found
        .iter()
        .map(|f| format!("{}:{}", f.kind, f.name))
        .collect();
    assert!(
        names.contains(&"query:debug".to_string()),
        "mined {names:?}"
    );
    assert!(
        names.contains(&"header:X-Debug".to_string()),
        "mined {names:?}"
    );
    assert!(
        names.contains(&"cookie:admin".to_string()),
        "mined {names:?}"
    );

    let gql = scanner3::graphql_check(&state, &format!("{base}/graphql"), 10)
        .await
        .unwrap();
    assert!(gql.introspection && gql.suggestions);
    assert!(gql.types.contains(&"User".to_string()));

    let idor = scanner3::idor_compare(
        &state,
        &format!("{base}/account?id=1"),
        "user=alice",
        "user=bob",
        10,
    )
    .await
    .unwrap();
    assert!(idor.similar && idor.finding.is_some());

    let spec = format!(
        "{{\"openapi\":\"3.0.0\",\"servers\":[{{\"url\":\"{base}\"}}],\"paths\":{{\"/api/users\":{{\"get\":{{\"operationId\":\"listUsers\",\"parameters\":[{{\"name\":\"q\",\"in\":\"query\",\"schema\":{{\"type\":\"string\",\"example\":\"a\"}}}}]}}}}}}}}"
    );
    let requests = fumbo_core::apispec::parse_api_spec(&spec, "auto", None).unwrap();
    assert_eq!(requests.len(), 1);
    let imported = scanner3::import_api(&state, requests, true, 10)
        .await
        .unwrap();
    assert_eq!(imported.imported, 1);
    assert_eq!(imported.sent, 1);
    let endpoints = state.store.lock().unwrap().endpoints(None).unwrap();
    assert!(
        endpoints
            .iter()
            .any(|e| e.path == "/api/users" && e.source == "api-import"),
        "endpoints {endpoints:?}"
    );
}

#[tokio::test]
async fn phase3_websocket_frame_capture_and_edit() {
    let port = start_vuln().await;
    let state = test_state();
    // Rule edits client text frames: hello -> jambo.
    state
        .store
        .lock()
        .unwrap()
        .add_rule("websocket", "all", "hello", "jambo")
        .unwrap();
    state.refresh_rules().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let serve_state = state.clone();
    tokio::spawn(async move {
        let _ = fumbo::proxy::serve_proxy(listener, serve_state).await;
    });

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let handshake = format!(
        "GET http://127.0.0.1:{port}/ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    client.write_all(handshake.as_bytes()).await.unwrap();
    // Read handshake response head.
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        let n = client.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&chunk[..n]);
    }
    assert!(String::from_utf8_lossy(&buf).contains("101"));

    let frame = fumbo::proxy::encode_ws_frame(1, b"hello fumbo", true);
    client.write_all(&frame).await.unwrap();
    // Read echo frame.
    let mut echo_buf: Vec<u8> = Vec::new();
    let payload = loop {
        if let Some((_fin, _op, payload, _consumed)) = fumbo::proxy::parse_ws_frame(&echo_buf) {
            break payload;
        }
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), client.read(&mut chunk))
            .await
            .expect("echo timeout")
            .unwrap();
        assert!(n > 0);
        echo_buf.extend_from_slice(&chunk[..n]);
    };
    assert_eq!(
        String::from_utf8_lossy(&payload),
        "echo:jambo fumbo",
        "websocket rule edit did not apply"
    );

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let frames = state.store.lock().unwrap().ws_frames(None, 10).unwrap();
    assert!(
        frames
            .iter()
            .any(|f| f.direction == "client" && f.payload == "jambo fumbo"),
        "client frame not captured: {frames:?}"
    );
    assert!(
        frames
            .iter()
            .any(|f| f.direction == "server" && f.payload == "echo:jambo fumbo"),
        "server frame not captured: {frames:?}"
    );
}
