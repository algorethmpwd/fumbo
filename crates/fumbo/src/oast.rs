//! Self-hosted OAST (out-of-band) server, the Collaborator equivalent.
//! HTTP listener records any request to /<token>/... and a DNS listener
//! records queries for <token>.<domain>. Interactions land in the
//! project SQLite so scanner checks can poll for callbacks.
//!
//! Run it where targets can reach it: on a VPS, point a domain you own
//! at the box (A record for the HTTP host, NS delegation for DNS), then
//! `fumbo oast serve --http-addr 0.0.0.0:80 --dns-addr 0.0.0.0:53
//! --domain oast.example.com`. Locally it works on 127.0.0.1 high ports
//! for lab targets. No third-party service, no account, free.

use crate::state::AppState;
use anyhow::Result;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// Management auth token from FUMBO_OAST_AUTH_TOKEN. When set, the
/// management endpoints (mint token, list interactions) require it.
/// Callback recording stays open: targets must reach callback URLs.
pub fn auth_token() -> Option<String> {
    std::env::var("FUMBO_OAST_AUTH_TOKEN")
        .ok()
        .filter(|t| !t.trim().is_empty())
}

pub fn management_authorized(request_text: &str) -> bool {
    match auth_token() {
        None => true,
        Some(expected) => request_text.lines().any(|line| {
            let lower = line.to_lowercase();
            lower.starts_with("authorization:")
                && line
                    .split_once(':')
                    .map(|(_, v)| v.trim() == format!("Bearer {expected}"))
                    .unwrap_or(false)
        }),
    }
}

pub fn new_token(state: &Arc<AppState>, note: &str) -> Result<String> {
    let token = fumbo_core::store3::oast_token(note);
    state.store.lock().unwrap().oast_register(&token, note)?;
    Ok(token)
}

/// Extract a token from an HTTP path: first path segment, alphanumeric.
pub fn token_from_path(path: &str) -> String {
    path.trim_start_matches('/')
        .split(['/', '?', '.'])
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect()
}

/// Extract a token from a DNS qname: first label.
pub fn token_from_qname(qname: &str) -> String {
    qname.split('.').next().unwrap_or("").to_lowercase()
}

pub async fn serve_http(listener: TcpListener, state: Arc<AppState>) -> Result<()> {
    loop {
        let (mut stream, addr) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            // Read the full request: head plus Content-Length body.
            // A single read breaks clients that send headers and body
            // in separate writes (Java HttpURLConnection, curl -d @-).
            let mut data: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => data.extend_from_slice(&chunk[..n]),
                }
                if data.len() > 65_536 {
                    break;
                }
                let head = String::from_utf8_lossy(&data).into_owned();
                if let Some(pos) = head.find("\r\n\r\n") {
                    let want: usize = head[..pos]
                        .lines()
                        .find_map(|l| {
                            l.to_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    if data.len() >= pos + 4 + want {
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&data).into_owned();
            let mut parts = text.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let path = parts.next().unwrap_or("/").to_string();
            // Host header may carry <token>.<domain> for SSRF-by-host.
            let host = text
                .lines()
                .find(|l| l.to_lowercase().starts_with("host:"))
                .map(|l| l[5..].trim().to_string())
                .unwrap_or_default();
            // Management endpoints (v0.6): token-protected when
            // FUMBO_OAST_AUTH_TOKEN is set. Never recorded as callbacks.
            if path.starts_with("/__fumbo/") {
                let (status, body) = if !management_authorized(&text) {
                    (
                        "401 Unauthorized",
                        "{\"error\":\"management auth token required\"}\n".to_string(),
                    )
                } else if method == "POST" && path.starts_with("/__fumbo/token") {
                    match new_token(&state, "oast-management") {
                        Ok(token) => ("200 OK", format!("{{\"token\":\"{token}\"}}\n")),
                        Err(e) => (
                            "500 Internal Server Error",
                            format!("{{\"error\":\"{e}\"}}\n"),
                        ),
                    }
                } else if method == "GET" && path.starts_with("/__fumbo/interactions") {
                    match state.store.lock().unwrap().oast_interactions(None, 200) {
                        Ok(items) => (
                            "200 OK",
                            serde_json::to_string(&items).unwrap_or_else(|_| "[]".into()),
                        ),
                        Err(e) => (
                            "500 Internal Server Error",
                            format!("{{\"error\":\"{e}\"}}\n"),
                        ),
                    }
                } else {
                    (
                        "404 Not Found",
                        "{\"error\":\"unknown management endpoint\"}\n".to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                return;
            }
            let mut token = token_from_path(&path);
            if token.len() < 8 {
                let host_token = token_from_qname(&host);
                if host_token.len() >= 8 {
                    token = host_token;
                }
            }
            if !token.is_empty() {
                let detail = format!(
                    "{method} {path} host={host} from {addr}\n{}",
                    text.lines().take(12).collect::<Vec<_>>().join("\n")
                );
                let _ = state.store.lock().unwrap().oast_record(
                    &token,
                    "http",
                    &addr.ip().to_string(),
                    &detail,
                );
            }
            let body = "fumbo oast\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });
    }
}

/// Parse a DNS query, return (qname, response bytes answering 127.0.0.1).
pub fn dns_response(query: &[u8]) -> Option<(String, Vec<u8>)> {
    if query.len() < 12 {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        let len = *query.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if pos + len > query.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&query[pos..pos + len]).into_owned());
        pos += len;
    }
    let qname = labels.join(".");
    let question_end = pos + 4; // qtype + qclass
    if question_end > query.len() {
        return None;
    }
    let mut resp = Vec::new();
    resp.extend_from_slice(&query[0..2]); // id
    resp.extend_from_slice(&[0x81, 0x80]); // response, recursion available
    resp.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]); // qd=1 an=1
    resp.extend_from_slice(&query[12..question_end]);
    resp.extend_from_slice(&[0xc0, 0x0c]); // name pointer
    resp.extend_from_slice(&[0, 1, 0, 1]); // A, IN
    resp.extend_from_slice(&[0, 0, 0, 60]); // ttl
    resp.extend_from_slice(&[0, 4, 127, 0, 0, 1]); // rdlength + 127.0.0.1
    Some((qname, resp))
}

/// Build a DNS A query for qname (used by tests and self-checks).
pub fn dns_query(id: u16, qname: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in qname.trim_end_matches('.').split('.') {
        let label = &label.as_bytes()[..label.len().min(63)];
        q.push(label.len() as u8);
        q.extend_from_slice(label);
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]); // A, IN
    q
}

pub async fn serve_dns(socket: UdpSocket, state: Arc<AppState>) -> Result<()> {
    let mut buf = vec![0u8; 2048];
    loop {
        let (n, addr) = socket.recv_from(&mut buf).await?;
        if let Some((qname, resp)) = dns_response(&buf[..n]) {
            let token = token_from_qname(&qname);
            if !token.is_empty() {
                let _ = state.store.lock().unwrap().oast_record(
                    &token,
                    "dns",
                    &addr.ip().to_string(),
                    &format!("DNS query {qname} from {addr}"),
                );
            }
            let _ = socket.send_to(&resp, addr).await;
        }
    }
}

/// Basic SMTP OAST listener: greets, accepts one message, records the
/// token from the recipient address (<token>@domain) plus subject/body
/// preview. Enough to catch mail-based callbacks (password reset mail,
/// XXE-to-SMTP, SSRF to smtp). Not a mail server: nothing is relayed.
pub async fn serve_smtp(listener: TcpListener, state: Arc<AppState>) -> Result<()> {
    loop {
        let (stream, addr) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let _ = smtp_session(stream, addr, state).await;
        });
    }
}

async fn smtp_session(
    mut stream: TcpStream,
    addr: std::net::SocketAddr,
    state: Arc<AppState>,
) -> Result<()> {
    use tokio::io::AsyncBufReadExt;
    let (read_half, mut write_half) = stream.split();
    let mut lines = tokio::io::BufReader::new(read_half).lines();
    write_half
        .write_all(b"220 fumbo oast smtp ready\r\n")
        .await?;
    let mut token = String::new();
    let mut detail = String::new();
    let mut in_data = false;
    loop {
        let line = match tokio::time::timeout(std::time::Duration::from_secs(30), lines.next_line())
            .await
        {
            Ok(Ok(Some(line))) => line,
            _ => break,
        };
        if in_data {
            if line == "." {
                in_data = false;
                write_half.write_all(b"250 queued\r\n").await?;
                if !token.is_empty() {
                    let _ = state.store.lock().unwrap().oast_record(
                        &token,
                        "smtp",
                        &addr.ip().to_string(),
                        &detail.chars().take(900).collect::<String>(),
                    );
                }
            } else {
                if detail.len() < 900 {
                    detail.push_str(&line);
                    detail.push('\n');
                }
            }
            continue;
        }
        let upper = line.to_uppercase();
        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            write_half.write_all(b"250 fumbo oast\r\n").await?;
        } else if upper.starts_with("MAIL FROM") {
            detail.push_str(&format!("{line}\n"));
            write_half.write_all(b"250 ok\r\n").await?;
        } else if upper.starts_with("RCPT TO") {
            detail.push_str(&format!("{line}\n"));
            // Recipient looks like <token@oast.example.com>.
            if let Some(at) = line.find('@') {
                let before = &line[..at];
                let candidate: String = before
                    .chars()
                    .rev()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                if candidate.len() >= 8 {
                    token = candidate.to_lowercase();
                }
            }
            write_half.write_all(b"250 ok\r\n").await?;
        } else if upper.starts_with("DATA") {
            in_data = true;
            write_half
                .write_all(b"354 end with <CRLF>.<CRLF>\r\n")
                .await?;
        } else if upper.starts_with("QUIT") {
            write_half.write_all(b"221 bye\r\n").await?;
            break;
        } else if upper.starts_with("RSET") || upper.starts_with("NOOP") {
            write_half.write_all(b"250 ok\r\n").await?;
        } else {
            write_half.write_all(b"502 not implemented\r\n").await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_parse_and_token() {
        // Build a minimal A query for abc123.oast.test
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["abc123token", "oast", "test"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0, 1, 0, 1]);
        let (qname, resp) = dns_response(&q).unwrap();
        assert_eq!(qname, "abc123token.oast.test");
        assert_eq!(token_from_qname(&qname), "abc123token");
        assert_eq!(&resp[resp.len() - 4..], &[127, 0, 0, 1]);
        assert_eq!(token_from_path("/deadbeefcafe/ssrf?x=1"), "deadbeefcafe");
    }

    #[test]
    fn dns_query_roundtrip_and_malformed() {
        let q = dns_query(0x4242, "tok123456.oast.example.com");
        let (qname, resp) = dns_response(&q).unwrap();
        assert_eq!(qname, "tok123456.oast.example.com");
        assert_eq!(&resp[0..2], &[0x42, 0x42]);
        assert_eq!(resp[2], 0x81);
        // Malformed packets are refused, never panic.
        assert!(dns_response(&[]).is_none());
        assert!(dns_response(&[0u8; 11]).is_none());
        assert!(dns_response(&q[..16]).is_none());
        let mut bad = q.clone();
        bad[12] = 250; // label longer than packet
        assert!(dns_response(&bad).is_none());
    }

    /// Live UDP loopback. Some sandboxes block UDP sends with EPERM, so
    /// this is ignored by default. Run on a real machine with:
    /// cargo test -- --ignored dns_live_loopback
    #[tokio::test]
    #[ignore = "needs UDP loopback; sandbox may block with EPERM"]
    async fn dns_live_loopback() {
        use crate::state::{AppState, OutOfScope};
        let dir = std::env::temp_dir().join(format!("fumbo-dns-ca-{}", std::process::id()));
        crate::ca::install_crypto_provider();
        let ca = crate::ca::Ca::load_or_create(&dir).unwrap();
        let state = AppState::new(
            fumbo_core::Store::open_memory().unwrap(),
            ca,
            OutOfScope::Refuse,
            false,
        )
        .unwrap();
        let token = new_token(&state, "dns-live-test").unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(serve_dns(socket, state.clone()));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&dns_query(7, &format!("{token}.oast.test")), addr)
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            client.recv_from(&mut buf),
        )
        .await
        .expect("dns reply timeout")
        .unwrap();
        assert!(n > 12);
        let hits = state
            .store
            .lock()
            .unwrap()
            .oast_interactions(None, 10)
            .unwrap();
        assert!(hits.iter().any(|h| h.protocol == "dns" && h.token == token));
    }
}
