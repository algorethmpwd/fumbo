use crate::client::{self, Conn};
use crate::state::{AppState, InterceptDecision, OutOfScope, PendingIntercept};
use anyhow::Result;
use fumbo_core::HttpMessage;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

pub async fn serve_proxy(listener: TcpListener, state: Arc<AppState>) -> Result<()> {
    loop {
        let (stream, _addr) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_client(stream, state).await {
                eprintln!("proxy connection error: {e:#}");
            }
        });
    }
}

async fn handle_client(stream: TcpStream, state: Arc<AppState>) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let mut conn = Conn::new(Box::new(stream));
    // First message decides: CONNECT (HTTPS or tunnel) or plain HTTP proxying.
    let Some(first) = conn.read_message(false, "").await? else {
        return Ok(());
    };
    if first.method().eq_ignore_ascii_case("CONNECT") {
        let (host, port) = fumbo_core::split_authority(first.target(), 443);
        if !state.proxy_in_scope(&host) {
            match state.out_of_scope {
                OutOfScope::Refuse => {
                    conn.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 22\r\n\r\nout of scope (Fumbo)\n")
                        .await?;
                    return Ok(());
                }
                OutOfScope::Passthrough => {
                    let upstream = TcpStream::connect((host.as_str(), port)).await?;
                    conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await?;
                    tunnel(conn, Conn::new(Box::new(upstream))).await;
                    return Ok(());
                }
            }
        }
        conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        // TLS interception with a leaf cert for this host.
        let acceptor = TlsAcceptor::from(state.ca.server_config(&host)?);
        let leftover = conn.leftover();
        if !leftover.is_empty() {
            // Bytes already read past CONNECT would break the handshake.
            // Browsers wait for the 200, so this is a broken client.
            return Err(anyhow::anyhow!("unexpected bytes after CONNECT"));
        }
        let tls = acceptor.accept(conn.stream).await?;
        let negotiated_h2 = tls
            .get_ref()
            .1
            .alpn_protocol()
            .map(|p| p == b"h2")
            .unwrap_or(false);
        if negotiated_h2 {
            return handle_h2(tls, &state, &host, port).await;
        }
        let mut tls_conn = Conn::new(Box::new(tls));
        handle_http_loop(&mut tls_conn, &state, "https", &host, port).await
    } else {
        // Plain HTTP: absolute-form target, or origin-form with Host header.
        let mut current = Some(first);
        while let Some(req) = current.take() {
            let (scheme, host, port, path) =
                match fumbo_core::parse_absolute_target(req.target()) {
                    Some(v) => v,
                    None => {
                        let host_header = req.header("host").unwrap_or("").to_string();
                        let (host, port) = fumbo_core::split_authority(&host_header, 80);
                        ("http".to_string(), host, port, req.target().to_string())
                    }
                };
            if host.eq_ignore_ascii_case("fumbo.local") {
                serve_ca_page(&mut conn, &state).await?;
                return Ok(());
            }
            let mut req = req;
            let method = req.method().to_string();
            req.start_line = format!("{method} {path} HTTP/1.1");
            if !forward_one(&mut conn, &state, &scheme, &host, port, req).await? {
                return Ok(());
            }
            current = conn.read_message(false, "").await?;
        }
        Ok(())
    }
}

async fn handle_http_loop(
    conn: &mut Conn,
    state: &Arc<AppState>,
    scheme: &str,
    host: &str,
    port: u16,
) -> Result<()> {
    while let Some(req) = conn.read_message(false, "").await? {
        // Inside TLS the target is origin-form. Absolute-form is normalized.
        let mut req = req;
        if let Some((_, _, _, path)) = fumbo_core::parse_absolute_target(req.target()) {
            let method = req.method().to_string();
            req.start_line = format!("{method} {path} HTTP/1.1");
        }
        if !forward_one(conn, state, scheme, host, port, req).await? {
            break;
        }
    }
    Ok(())
}

pub struct Exchange {
    pub response: HttpMessage,
    pub upstream: Option<Conn>,
    pub keep_alive: bool,
    pub is_upgrade: bool,
}

fn simple_response(status: u16, text: &str) -> HttpMessage {
    HttpMessage {
        start_line: format!("HTTP/1.1 {status}"),
        headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
        body: text.as_bytes().to_vec(),
    }
}

/// One full proxied exchange: scope, intercept, rules, upstream send
/// (HTTP/2 negotiated for HTTPS), history. Shared by the HTTP/1.1 loop
/// and the HTTP/2 stream handler so both protocols get identical
/// treatment.
pub async fn exchange(
    state: &Arc<AppState>,
    scheme: &str,
    host: &str,
    port: u16,
    mut req: HttpMessage,
) -> Result<Exchange> {
    let close_after = req
        .header("connection")
        .map(|v| v.to_lowercase().contains("close"))
        .unwrap_or(false);
    let in_scope = state.proxy_in_scope(host);
    if !in_scope && state.out_of_scope == OutOfScope::Refuse {
        return Ok(Exchange {
            response: simple_response(403, "out of scope (Fumbo)\n"),
            upstream: None,
            keep_alive: false,
            is_upgrade: false,
        });
    }

    if in_scope && *state.intercept_on.read().unwrap() {
        match intercept_hold(state, scheme, host, &req).await {
            InterceptDecision::Drop => {
                return Ok(Exchange {
                    response: simple_response(403, "dropped by intercept\n"),
                    upstream: None,
                    keep_alive: !close_after,
                    is_upgrade: false,
                });
            }
            InterceptDecision::Forward(Some(edited)) => {
                if let Ok(parsed) = fumbo_core::parse_raw_message(edited.as_bytes()) {
                    req = parsed;
                }
            }
            InterceptDecision::Forward(None) => {}
        }
    }

    if in_scope {
        let rules = state.rules();
        fumbo_core::apply_rules(&mut req, &rules, "request");
    }
    if req.header("host").is_none() {
        req.headers.insert(0, ("Host".to_string(), host.to_string()));
    }
    let is_upgrade = req
        .header("upgrade")
        .map(|v| v.to_lowercase().contains("websocket"))
        .unwrap_or(false);
    let method = req.method().to_string();
    let mut send_req = req.clone();
    if !is_upgrade {
        send_req.set_header("Connection", "close");
    }

    let started = Instant::now();
    // WebSocket upgrades need the raw upstream connection for tunnelling.
    // Everything else goes through send_message, which negotiates
    // HTTP/2 upstream for HTTPS.
    let (resp_result, upstream) = if is_upgrade {
        match client::connect(scheme, host, port, state.insecure_upstream).await {
            Ok(mut upstream) => {
                let result = async {
                    upstream.write_all(&send_req.to_bytes()).await?;
                    upstream
                        .read_message(true, &method)
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("no response from upstream"))
                }
                .await;
                (result, Some(upstream))
            }
            Err(e) => (Err(e), None),
        }
    } else {
        (
            client::send_message(scheme, host, port, send_req, state.insecure_upstream).await,
            None,
        )
    };
    let duration_ms = started.elapsed().as_millis() as i64;
    let mut resp = match resp_result {
        Ok(resp) => resp,
        Err(e) => {
            if in_scope {
                let _ = state.store.lock().unwrap().add_history(
                    "proxy", scheme, host, port, &req, None, duration_ms,
                    &format!("upstream error: {e:#}"),
                );
            }
            return Ok(Exchange {
                response: simple_response(502, &format!("Fumbo upstream error: {e:#}\n")),
                upstream: None,
                keep_alive: !close_after,
                is_upgrade: false,
            });
        }
    };
    if in_scope {
        let rules = state.rules();
        fumbo_core::apply_rules(&mut resp, &rules, "response");
        let note = if is_upgrade { "websocket upgrade" } else { "" };
        let _ = state.store.lock().unwrap().add_history(
            "proxy", scheme, host, port, &req, Some(&resp), duration_ms, note,
        );
    }
    Ok(Exchange {
        response: resp,
        upstream,
        keep_alive: !close_after,
        is_upgrade,
    })
}

/// Forward one HTTP/1.1 request and write the response back.
/// Returns false when the client loop should stop.
async fn forward_one(
    conn: &mut Conn,
    state: &Arc<AppState>,
    scheme: &str,
    host: &str,
    port: u16,
    req: HttpMessage,
) -> Result<bool> {
    let mut result = exchange(state, scheme, host, port, req).await?;
    conn.write_all(&result.response.to_bytes()).await?;
    if result.is_upgrade && result.response.status() == Some(101) {
        // WebSocket pass-through after the handshake. Frame-level intercept
        // is on the roadmap; the handshake is in history.
        if let Some(upstream) = result.upstream.as_mut() {
            tunnel_with_leftovers(conn, upstream).await;
        }
        return Ok(false);
    }
    Ok(result.keep_alive)
}

/// HTTP/2 MITM: accept h2 streams from the browser, translate each into
/// the internal message model (pseudo-headers become the start line and
/// Host header), run the same exchange path, and answer over h2.
async fn handle_h2<T>(
    tls: tokio_rustls::server::TlsStream<T>,
    state: &Arc<AppState>,
    host: &str,
    port: u16,
) -> Result<()>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut connection = h2::server::handshake(tls).await?;
    while let Some(accepted) = connection.accept().await {
        let (request, mut respond) = accepted?;
        let state = state.clone();
        let host = host.to_string();
        tokio::spawn(async move {
            let (parts, mut body_stream) = request.into_parts();
            let mut body: Vec<u8> = Vec::new();
            while let Some(chunk) = body_stream.data().await {
                match chunk {
                    Ok(chunk) => {
                        let len = chunk.len();
                        body.extend_from_slice(&chunk);
                        let _ = body_stream.flow_control().release_capacity(len);
                    }
                    Err(_) => break,
                }
            }
            let path = parts
                .uri
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| "/".to_string());
            let mut headers: Vec<(String, String)> = Vec::new();
            if let Some(authority) = parts.uri.authority() {
                headers.push(("Host".to_string(), authority.as_str().to_string()));
            }
            for (name, value) in parts.headers.iter() {
                headers.push((
                    name.to_string(),
                    value.to_str().unwrap_or("").to_string(),
                ));
            }
            let req = HttpMessage {
                start_line: format!("{} {} HTTP/2", parts.method, path),
                headers,
                body,
            };
            let response = match exchange(&state, "https", &host, port, req).await {
                Ok(result) => result.response,
                Err(e) => simple_response(502, &format!("Fumbo error: {e:#}\n")),
            };
            let status = response.status().unwrap_or(502);
            let mut builder = http::Response::builder().status(status);
            for (name, value) in &response.headers {
                let lower = name.to_lowercase();
                if ["connection", "content-length", "transfer-encoding", "keep-alive"]
                    .contains(&lower.as_str())
                {
                    continue;
                }
                builder = builder.header(name.as_str(), value.as_str());
            }
            if let Ok(http_response) = builder.body(()) {
                let has_body = !response.body.is_empty();
                if let Ok(mut send_stream) = respond.send_response(http_response, !has_body) {
                    if has_body {
                        let _ = send_stream
                            .send_data(bytes::Bytes::from(response.body), true);
                    }
                }
            }
        });
    }
    Ok(())
}

async fn intercept_hold(
    state: &Arc<AppState>,
    scheme: &str,
    host: &str,
    req: &HttpMessage,
) -> InterceptDecision {
    let id = {
        let mut next = state.next_pending.lock().unwrap();
        let id = *next;
        *next += 1;
        id
    };
    let (tx, rx) = oneshot::channel();
    let pending = PendingIntercept {
        id,
        method: req.method().to_string(),
        scheme: scheme.to_string(),
        host: host.to_string(),
        path: req.target().to_string(),
        raw: req.raw_text(),
    };
    state.pending.lock().unwrap().insert(id, (pending, tx));
    // Auto-forward after 120 seconds so a forgotten intercept cannot wedge
    // the browser forever.
    match tokio::time::timeout(Duration::from_secs(120), rx).await {
        Ok(Ok(decision)) => decision,
        _ => {
            state.pending.lock().unwrap().remove(&id);
            InterceptDecision::Forward(None)
        }
    }
}

async fn tunnel(a: Conn, b: Conn) {
    let mut a_stream = a.stream;
    let mut b_stream = b.stream;
    let _ = tokio::io::copy_bidirectional(&mut a_stream, &mut b_stream).await;
}

async fn tunnel_with_leftovers(client: &mut Conn, upstream: &mut Conn) {
    let client_left = client.leftover();
    let upstream_left = upstream.leftover();
    if !client_left.is_empty() {
        let _ = upstream.stream.write_all(&client_left).await;
    }
    if !upstream_left.is_empty() {
        let _ = client.stream.write_all(&upstream_left).await;
    }
    let _ = tokio::io::copy_bidirectional(&mut client.stream, &mut upstream.stream).await;
}

async fn serve_ca_page(conn: &mut Conn, state: &Arc<AppState>) -> Result<()> {
    let body = format!(
        "Fumbo CA certificate\n\nInstall this certificate as a trusted root CA in your browser or OS,\nthen set your browser proxy to this Fumbo instance.\n\n{}\n",
        state.ca.cert_pem
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    conn.write_all(resp.as_bytes()).await
}
