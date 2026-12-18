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
use tokio::net::{TcpListener, UdpSocket};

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
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let mut parts = text.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let path = parts.next().unwrap_or("/").to_string();
            // Host header may carry <token>.<domain> for SSRF-by-host.
            let host = text.lines()
                .find(|l| l.to_lowercase().starts_with("host:"))
                .map(|l| l[5..].trim().to_string())
                .unwrap_or_default();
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
                let _ = state.store.lock().unwrap()
                    .oast_record(&token, "http", &addr.ip().to_string(), &detail);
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

pub async fn serve_dns(socket: UdpSocket, state: Arc<AppState>) -> Result<()> {
    let mut buf = vec![0u8; 2048];
    loop {
        let (n, addr) = socket.recv_from(&mut buf).await?;
        if let Some((qname, resp)) = dns_response(&buf[..n]) {
            let token = token_from_qname(&qname);
            if !token.is_empty() {
                let _ = state.store.lock().unwrap().oast_record(
                    &token, "dns", &addr.ip().to_string(),
                    &format!("DNS query {qname} from {addr}"),
                );
            }
            let _ = socket.send_to(&resp, addr).await;
        }
    }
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
}
