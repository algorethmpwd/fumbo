use anyhow::{anyhow, Context, Result};
use fumbo_core::HttpMessage;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Hard caps so a hostile or broken peer cannot exhaust memory.
/// Heads over 1 MB and bodies over 64 MB are refused with a plain error.
pub const MAX_HEAD_BYTES: usize = 1024 * 1024;
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const READ_TIMEOUT_SECS: u64 = 60;

pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}

/// A buffered connection that can read HTTP/1.1 messages one at a time.
pub struct Conn {
    pub stream: Box<dyn IoStream>,
    buf: Vec<u8>,
    read_timeout: Duration,
}

impl Conn {
    pub fn new(stream: Box<dyn IoStream>) -> Self {
        Conn {
            stream,
            buf: Vec::new(),
            read_timeout: Duration::from_secs(READ_TIMEOUT_SECS),
        }
    }

    /// Override the per-read timeout (tests, slow lab targets).
    pub fn set_read_timeout(&mut self, timeout: Duration) {
        self.read_timeout = timeout;
    }

    async fn fill(&mut self) -> Result<usize> {
        let mut chunk = [0u8; 16384];
        let n = tokio::time::timeout(self.read_timeout, self.stream.read(&mut chunk))
            .await
            .map_err(|_| {
                anyhow!(
                    "read timed out after {:?} waiting for the peer",
                    self.read_timeout
                )
            })??;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    /// Read one HTTP message. Returns None on clean EOF before any bytes.
    /// `is_response` and `request_method` decide body rules.
    pub async fn read_message(
        &mut self,
        is_response: bool,
        request_method: &str,
    ) -> Result<Option<HttpMessage>> {
        // Find end of head.
        let head_end = loop {
            if let Some(pos) = find_subslice(&self.buf, b"\r\n\r\n") {
                break pos + 4;
            }
            if self.buf.len() > MAX_HEAD_BYTES {
                return Err(anyhow!(
                    "message head too large: over {} bytes without end of headers",
                    MAX_HEAD_BYTES
                ));
            }
            let n = self.fill().await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(anyhow!("connection closed mid-message"));
            }
        };
        let head_bytes: Vec<u8> = self.buf.drain(..head_end).collect();
        let head_text = String::from_utf8_lossy(&head_bytes).into_owned();
        let mut msg = fumbo_core::parse_raw_message(head_text.as_bytes())?;

        let status = msg.status().unwrap_or(0);
        let no_body = is_response
            && (request_method.eq_ignore_ascii_case("HEAD")
                || (100..200).contains(&status)
                || status == 204
                || status == 304);
        if no_body {
            msg.body = Vec::new();
            return Ok(Some(msg));
        }

        let chunked = msg
            .header("transfer-encoding")
            .map(|v| v.to_lowercase().contains("chunked"))
            .unwrap_or(false);
        if chunked {
            msg.body = self.read_chunked().await?;
            return Ok(Some(msg));
        }
        if let Some(len) = msg
            .header("content-length")
            .and_then(|v| v.parse::<usize>().ok())
        {
            if len > MAX_BODY_BYTES {
                return Err(anyhow!(
                    "message body too large: Content-Length {len} is over the {} byte cap",
                    MAX_BODY_BYTES
                ));
            }
            while self.buf.len() < len {
                if self.fill().await? == 0 {
                    return Err(anyhow!(
                        "connection closed mid-body: got {} of {len} bytes",
                        self.buf.len()
                    ));
                }
            }
            msg.body = self.buf.drain(..len).collect();
            return Ok(Some(msg));
        }
        if is_response {
            // Body until close.
            let mut body = std::mem::take(&mut self.buf);
            loop {
                let mut chunk = [0u8; 16384];
                match tokio::time::timeout(Duration::from_secs(10), self.stream.read(&mut chunk))
                    .await
                {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => body.extend_from_slice(&chunk[..n]),
                    Ok(Err(e)) => return Err(e.into()),
                }
                if body.len() > MAX_BODY_BYTES {
                    return Err(anyhow!(
                        "message body too large: over {} bytes with no Content-Length",
                        MAX_BODY_BYTES
                    ));
                }
            }
            msg.body = body;
        }
        Ok(Some(msg))
    }

    async fn read_chunked(&mut self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            // Read one line (chunk size).
            let line = loop {
                if let Some(pos) = find_subslice(&self.buf, b"\r\n") {
                    let line: Vec<u8> = self.buf.drain(..pos + 2).collect();
                    break String::from_utf8_lossy(&line).trim().to_string();
                }
                if self.buf.len() > 8192 {
                    return Err(anyhow!("chunk size line too large: over 8192 bytes"));
                }
                if self.fill().await? == 0 {
                    return Err(anyhow!("connection closed in chunked body"));
                }
            };
            let size_str = line.split(';').next().unwrap_or("0").trim();
            let size = usize::from_str_radix(size_str, 16)
                .map_err(|_| anyhow!("malformed chunk size: {size_str:?}"))?;
            if size > MAX_BODY_BYTES || body.len() + size > MAX_BODY_BYTES {
                return Err(anyhow!(
                    "message body too large: chunked body over {} bytes",
                    MAX_BODY_BYTES
                ));
            }
            if size == 0 {
                // Consume trailers up to blank line if present.
                loop {
                    if self.buf.starts_with(b"\r\n") {
                        self.buf.drain(..2);
                        break;
                    }
                    if let Some(pos) = find_subslice(&self.buf, b"\r\n\r\n") {
                        self.buf.drain(..pos + 4);
                        break;
                    }
                    if self.fill().await? == 0 {
                        break;
                    }
                    if self.buf.len() > 65536 {
                        break;
                    }
                }
                break;
            }
            while self.buf.len() < size + 2 {
                if self.fill().await? == 0 {
                    break;
                }
            }
            let take = size.min(self.buf.len());
            body.extend_from_slice(&self.buf.drain(..take).collect::<Vec<u8>>());
            // Skip trailing CRLF.
            if self.buf.starts_with(b"\r\n") {
                self.buf.drain(..2);
            }
        }
        Ok(body)
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.stream.write_all(data).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub fn leftover(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &crate::ca::ring_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &crate::ca::ring_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        crate::ca::ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn tls_client_config(insecure: bool) -> Arc<rustls::ClientConfig> {
    tls_client_config_alpn(insecure, &[b"h2", b"http/1.1"])
}

pub fn tls_client_config_alpn(insecure: bool, alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    crate::ca::install_crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(crate::ca::ring_provider())
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions");
    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

/// Open a connection to host:port, wrapping TLS when scheme is https.
pub async fn connect(scheme: &str, host: &str, port: u16, insecure: bool) -> Result<Conn> {
    let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("connect to {host}:{port} timed out"))?
        .with_context(|| format!("connecting to {host}:{port}"))?;
    let _ = tcp.set_nodelay(true);
    if scheme.eq_ignore_ascii_case("https") {
        let connector = TlsConnector::from(tls_client_config(insecure));
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| anyhow!("invalid TLS server name {host}"))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .with_context(|| format!("TLS handshake with {host}:{port}"))?;
        Ok(Conn::new(Box::new(tls)))
    } else {
        Ok(Conn::new(Box::new(tcp)))
    }
}

/// Send one raw request and read the response. Used by Repeater, Intruder,
/// the crawler, the scanner, and the AI layer. For HTTPS, ALPN negotiates
/// HTTP/2 when the server offers it, otherwise HTTP/1.1 on the same
/// connection. The internal model stays one HttpMessage either way; an
/// HTTP/2 response has an "HTTP/2 <status>" start line.
pub async fn send_raw(
    scheme: &str,
    host: &str,
    port: u16,
    raw: &str,
    insecure: bool,
) -> Result<HttpMessage> {
    let msg = fumbo_core::parse_raw_message(raw.as_bytes())?;
    send_message(scheme, host, port, msg, insecure).await
}

/// Send one parsed message, negotiating HTTP/2 for HTTPS via ALPN.
pub async fn send_message(
    scheme: &str,
    host: &str,
    port: u16,
    mut msg: HttpMessage,
    insecure: bool,
) -> Result<HttpMessage> {
    if let Some((_, _, _, path)) = fumbo_core::parse_absolute_target(msg.target()) {
        let method = msg.method().to_string();
        msg.start_line = format!("{method} {path} HTTP/1.1");
    }
    if msg.header("host").is_none() {
        let default_port = if scheme == "https" { 443 } else { 80 };
        let value = if port == default_port {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        msg.headers.insert(0, ("Host".to_string(), value));
    }
    let method = msg.method().to_string();

    if scheme.eq_ignore_ascii_case("https") {
        let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host, port)))
            .await
            .map_err(|_| anyhow!("connect to {host}:{port} timed out"))?
            .with_context(|| format!("connecting to {host}:{port}"))?;
        let _ = tcp.set_nodelay(true);
        let connector = TlsConnector::from(tls_client_config(insecure));
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| anyhow!("invalid TLS server name {host}"))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .with_context(|| format!("TLS handshake with {host}:{port}"))?;
        let negotiated_h2 = tls
            .get_ref()
            .1
            .alpn_protocol()
            .map(|p| p == b"h2")
            .unwrap_or(false);
        if negotiated_h2 {
            return send_h2(tls, scheme, host, port, &msg).await;
        }
        let mut conn = Conn::new(Box::new(tls));
        let mut send_msg = msg.clone();
        send_msg.set_header("Connection", "close");
        conn.write_all(&send_msg.to_bytes()).await?;
        return conn
            .read_message(true, &method)
            .await?
            .ok_or_else(|| anyhow!("no response from {host}:{port}"));
    }

    let mut conn = connect(scheme, host, port, insecure).await?;
    msg.set_header("Connection", "close");
    conn.write_all(&msg.to_bytes()).await?;
    conn.read_message(true, &method)
        .await?
        .ok_or_else(|| anyhow!("no response from {host}:{port}"))
}

/// Send one request over an established HTTP/2 connection and collect the
/// response into the internal message model.
pub async fn send_h2<T>(
    stream: T,
    scheme: &str,
    host: &str,
    port: u16,
    msg: &HttpMessage,
) -> Result<HttpMessage>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut send_request, connection) = h2::client::handshake(stream)
        .await
        .context("HTTP/2 client handshake")?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let authority = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let uri = format!("{}://{}{}", scheme, authority, msg.target());
    let mut builder = http::Request::builder().method(msg.method()).uri(uri);
    for (name, value) in &msg.headers {
        let lower = name.to_lowercase();
        // Connection-specific and pseudo headers are handled by h2 itself.
        if [
            "host",
            "connection",
            "content-length",
            "transfer-encoding",
            "keep-alive",
            "te",
            "trailer",
            "upgrade",
        ]
        .contains(&lower.as_str())
        {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder.body(()).context("building HTTP/2 request")?;
    let has_body = !msg.body.is_empty();
    let (response_future, mut send_stream) = send_request
        .send_request(request, !has_body)
        .context("sending HTTP/2 request")?;
    if has_body {
        send_stream
            .send_data(bytes::Bytes::from(msg.body.clone()), true)
            .context("sending HTTP/2 request body")?;
    }
    let response = tokio::time::timeout(Duration::from_secs(30), response_future)
        .await
        .map_err(|_| anyhow!("HTTP/2 response timed out"))?
        .context("reading HTTP/2 response")?;
    let status = response.status().as_u16();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let mut body_stream = response.into_body();
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = body_stream.data().await {
        let chunk = chunk.context("reading HTTP/2 response body")?;
        let len = chunk.len();
        body.extend_from_slice(&chunk);
        let _ = body_stream.flow_control().release_capacity(len);
        if body.len() > MAX_BODY_BYTES {
            return Err(anyhow!(
                "message body too large: HTTP/2 body over {} bytes",
                MAX_BODY_BYTES
            ));
        }
    }
    Ok(HttpMessage {
        start_line: format!("HTTP/2 {status}"),
        headers,
        body,
    })
}
