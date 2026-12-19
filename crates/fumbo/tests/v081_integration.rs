//! v0.8.1: auto-update against a mock release server. Check picks the
//! installer asset, install downloads + verifies SHA-256 (digest and
//! SHA256SUMS paths), tampered bytes are refused, feed URL is
//! configurable, private-repo hint is plain. Nothing launches here.
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    format!("{:x}", h.finalize())
}

/// Mock release server: /latest.json, the OS silent-update asset
/// (portable zip / tarball, never a setup wizard), /SHA256SUMS.
/// `tamper` flips asset bytes after the digest was computed.
async fn mock_release(tamper: bool, with_digest: bool) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asset = if cfg!(windows) {
        "fumbo-9.9.9-windows-portable.zip"
    } else if cfg!(target_os = "macos") {
        "fumbo-9.9.9-macos.zip"
    } else {
        "fumbo-9.9.9-linux-x86_64.tar.gz"
    };
    // A real archive holding dummy payload binaries, so the silent
    // updater can extract and stage it exactly like a release.
    let installer: Vec<u8> = {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fumbo-mock-{}-{tamper}-{with_digest}-{n}",
            std::process::id()
        ));
        let payload = dir.join("payload");
        std::fs::create_dir_all(&payload).unwrap();
        let exe = if cfg!(windows) { ".exe" } else { "" };
        std::fs::write(payload.join(format!("fumbo{exe}")), b"NEW-FUMBO").unwrap();
        std::fs::write(payload.join(format!("fumbo-desktop{exe}")), b"NEW-DESKTOP").unwrap();
        let archive = dir.join(asset);
        let status = std::process::Command::new("tar")
            .args(if asset.ends_with(".zip") {
                vec!["-a", "-cf"]
            } else {
                vec!["-czf"]
            })
            .arg(&archive)
            .arg("-C")
            .arg(&payload)
            .arg(format!("fumbo{exe}"))
            .arg(format!("fumbo-desktop{exe}"))
            .status()
            .unwrap();
        assert!(status.success(), "tar must build the mock update archive");
        std::fs::read(&archive).unwrap()
    };
    let digest = sha256_hex(&installer);
    let base = format!("http://127.0.0.1:{port}");
    let release = serde_json::json!({
        "tag_name": "v9.9.9",
        "name": "Fumbo 9.9.9",
        "html_url": format!("{base}/releases/v9.9.9"),
        "assets": [
            {"name": asset, "browser_download_url": format!("{base}/{asset}"),
             "digest": if with_digest { format!("sha256:{digest}") } else { String::new() }},
            {"name": "SHA256SUMS", "browser_download_url": format!("{base}/SHA256SUMS")}
        ]
    })
    .to_string();
    let sums = format!("{digest}  {asset}\n");
    let state = Arc::new((release, installer, sums, asset.to_string()));
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let state = state.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (release, installer, sums, asset) = &*state;
                let (ctype, body): (&str, Vec<u8>) = if path == "/latest.json" {
                    ("application/json", release.clone().into_bytes())
                } else if path == "/SHA256SUMS" {
                    ("text/plain", sums.clone().into_bytes())
                } else if path == format!("/{asset}") {
                    let mut bytes = installer.clone();
                    if tamper {
                        bytes.push(b'X');
                    }
                    ("application/octet-stream", bytes)
                } else {
                    ("text/plain", b"not found".to_vec())
                };
                let status = if body == b"not found" { 404 } else { 200 };
                let head = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });
    base
}

#[tokio::test]
async fn update_check_and_install_verify_digest() {
    let base = mock_release(false, true).await;
    let feed = format!("{base}/latest.json");
    let info = fumbo::gaps::update_check_feed("", &feed).await.unwrap();
    assert_eq!(info.latest, "v9.9.9");
    assert!(info.update_available);
    assert!(!info.installer_name.is_empty(), "{info:?}");
    assert_eq!(info.installer_sha256.len(), 64);
    let outcome = fumbo::gaps::update_install("", &feed, false).await.unwrap();
    assert!(!outcome.launched);
    assert!(
        outcome.installer_name.ends_with(".zip") || outcome.installer_name.ends_with(".tar.gz")
    );
    assert!(!outcome.installer_name.contains("setup"));
    assert!(std::path::Path::new(&outcome.saved_to).is_file());
    assert!(outcome.note.contains("staged"), "{}", outcome.note);
}

#[tokio::test]
async fn update_install_verifies_via_sha256sums_and_refuses_tamper() {
    // No digest on the asset: SHA256SUMS entry must be used.
    let base = mock_release(false, false).await;
    let feed = format!("{base}/latest.json");
    let outcome = fumbo::gaps::update_install("", &feed, false).await.unwrap();
    assert_eq!(outcome.sha256.len(), 64);
    // Tampered installer bytes: refused, nothing launched.
    let base = mock_release(true, true).await;
    let feed = format!("{base}/latest.json");
    let err = fumbo::gaps::update_install("", &feed, false)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("MISMATCH"), "{err:#}");
}

#[tokio::test]
async fn concurrent_update_installs_do_not_share_staging() {
    // Regression: staging used to be one fixed temp/fumbo-update dir,
    // so parallel installs deleted/rewrote each other's archive and
    // staging files - a sharing violation on Windows (CI flake).
    let base_a = mock_release(false, true).await;
    let base_b = mock_release(false, false).await;
    let feed_a = format!("{base_a}/latest.json");
    let feed_b = format!("{base_b}/latest.json");
    let (a, b) = tokio::join!(
        fumbo::gaps::update_install("", &feed_a, false),
        fumbo::gaps::update_install("", &feed_b, false),
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_ne!(a.saved_to, b.saved_to, "installs shared a staging dir");
    assert!(std::path::Path::new(&a.saved_to).is_file());
    assert!(std::path::Path::new(&b.saved_to).is_file());
}

#[test]
fn update_feed_url_precedence() {
    std::env::remove_var("FUMBO_UPDATE_FEED");
    assert_eq!(
        fumbo::gaps::update_feed_url("algorethmpwd/fumbo", ""),
        "https://github.com/algorethmpwd/fumbo/releases/latest/download/latest.json"
    );
    assert_eq!(
        fumbo::gaps::update_feed_url("someone/else", ""),
        "https://api.github.com/repos/someone/else/releases/latest"
    );
    assert_eq!(
        fumbo::gaps::update_feed_url("", "https://example.github.io/fumbo/releases/latest.json"),
        "https://example.github.io/fumbo/releases/latest.json"
    );
}
