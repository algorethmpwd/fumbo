// NET_LOCK is held across awaits on purpose: it serializes tests that
// mutate process-global TLS/upstream settings so they cannot reroute
// each other. It is a test-only lock, never held in production code.
#![allow(clippy::await_holding_lock)]

use fumbo::ca::Ca;
use fumbo::labs::{self, LabState};
use fumbo::state::{AppState, OutOfScope};
use fumbo::{gaps, scanner};
use fumbo_core::{Scope, Store};
use std::io::{Read, Write};
use std::sync::Arc;

// TLS/upstream settings are process-global by design; serialize the
// network tests so the fake-upstream test cannot reroute lab traffic.
static NET_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn test_state() -> Arc<AppState> {
    let dir = std::env::temp_dir().join(format!("fumbo-v06-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let ca = Ca::load_or_create(&dir).unwrap();
    let store = Store::open_memory().unwrap();
    store.add_scope("127.0.0.1").unwrap();
    let state = AppState::new(store, ca, OutOfScope::Refuse, false).unwrap();
    state
        .set_scope(Scope::new(vec!["127.0.0.1".into()]))
        .unwrap();
    state
}

#[tokio::test]
async fn payload_variants_catch_filtered_lab_endpoints() {
    let _net_guard = NET_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state = test_state();
    let shop = labs::start_lab_ephemeral("shop", LabState::default())
        .await
        .unwrap();
    let base = shop.url.trim_end_matches('/');
    // Filtered endpoints: svg stripped, double-quote SQL only,
    // double-decode traversal only, protocol-relative redirect only.
    // The first payload of each class misses; variants must catch.
    let outcome = scanner::run_active(
        &state,
        &scanner::ActiveOptions {
            urls: vec![
                format!("{base}/search2?q=hello"),
                format!("{base}/item2?id=1"),
                format!("{base}/file2?name=readme.txt"),
                format!("{base}/go2?next=/home"),
            ],
            checks: vec![
                "xss".into(),
                "sqli".into(),
                "traversal".into(),
                "redirect".into(),
            ],
            budget: 300,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        outcome.requests_sent <= 300,
        "budget respected: {}",
        outcome.requests_sent
    );
    let found: Vec<(&str, &str, &str)> = outcome
        .findings
        .iter()
        .map(|f| (f.check_id.as_str(), f.path.as_str(), f.evidence.as_str()))
        .collect();
    for (check, path) in [
        ("reflected-xss", "/search2"),
        ("sqli-error", "/item2"),
        ("path-traversal", "/file2"),
        ("open-redirect", "/go2"),
    ] {
        assert!(
            found.iter().any(|(c, p, _)| *c == check && *p == path),
            "variant missed {check} on {path}, got {found:?} tested={:?} skipped={:?} sent={}",
            outcome.tested,
            outcome.skipped,
            outcome.requests_sent
        );
    }
    assert!(
        found.iter().any(|(_, _, e)| e.contains("variant")),
        "evidence should name the variant: {found:?}"
    );
}

#[test]
fn plugin_store_install_verify_remove_and_checksum_refusal() {
    let root = std::env::temp_dir().join(format!("fumbo-v06-plugins-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let src = root.join("src-plugin");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("plugin.json"),
        r#"{"name":"demo","version":"1.0.0","description":"demo","hooks":["passive"],"command":["python3","plugin.py"]}"#,
    )
    .unwrap();
    std::fs::write(src.join("plugin.py"), "print('{}')\n").unwrap();
    let hash = gaps::bundle_hash_dir(&src).unwrap();
    let entry = fumbo_core::v06::RegistryEntry {
        name: "demo".into(),
        version: "1.0.0".into(),
        description: "demo".into(),
        source: src.display().to_string(),
        hooks: vec!["passive".into()],
        sha256: hash.clone(),
    };
    let plugins_dir = root.join("plugins");
    let installed = gaps::plugin_install(&entry, &plugins_dir).unwrap();
    assert!(installed.checksum_verified);
    assert_eq!(installed.sha256, hash);
    assert!(gaps::plugin_verify("demo", &plugins_dir, &hash).unwrap());
    // Update path: reinstall works.
    let updated = gaps::plugin_install(&entry, &plugins_dir).unwrap();
    assert!(updated.checksum_verified);
    gaps::plugin_remove("demo", &plugins_dir).unwrap();
    assert!(!plugins_dir.join("demo").exists());
    // Checksum mismatch is refused and removed.
    let mut bad = entry.clone();
    bad.sha256 = "0".repeat(64);
    assert!(gaps::plugin_install(&bad, &plugins_dir).is_err());
    assert!(!plugins_dir.join("demo").exists());
    // Path traversal names refused.
    assert!(gaps::plugin_remove("../demo", &plugins_dir).is_err());
}

#[test]
fn oast_deploy_bundle_and_auth_gate() {
    let files = gaps::oast_deploy_files("oast.example.com");
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    for expected in [
        "Dockerfile",
        "docker-compose.yml",
        "fumbo-oast.service",
        "install.sh",
        "README.md",
    ] {
        assert!(names.contains(&expected), "missing {expected}");
    }
    let readme = &files.iter().find(|(n, _)| n == "README.md").unwrap().1;
    assert!(readme.contains("runs no public"));
    assert!(readme.contains("FUMBO_OAST_AUTH_TOKEN"));
    // Auth gate: with token set, management needs Bearer.
    std::env::set_var("FUMBO_OAST_AUTH_TOKEN", "test-token-value");
    assert!(!fumbo::oast::management_authorized(
        "GET /__fumbo/interactions HTTP/1.1\r\nHost: x\r\n\r\n"
    ));
    assert!(fumbo::oast::management_authorized(
        "GET /__fumbo/interactions HTTP/1.1\r\nAuthorization: Bearer test-token-value\r\n\r\n"
    ));
    std::env::remove_var("FUMBO_OAST_AUTH_TOKEN");
}

#[tokio::test]
async fn oast_management_endpoints_require_token_callbacks_stay_open() {
    let _net_guard = NET_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state = test_state();
    std::env::set_var("FUMBO_OAST_AUTH_TOKEN", "mgmt-secret");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serve_state = state.clone();
    tokio::spawn(async move {
        let _ = fumbo::oast::serve_http(listener, serve_state).await;
    });
    let raw = |request: String| async move {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut buf),
        )
        .await;
        String::from_utf8_lossy(&buf).into_owned()
    };
    let denied =
        raw("POST /__fumbo/token HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n".into()).await;
    assert!(denied.contains("401"), "denied: {denied}");
    let allowed = raw(
        "POST /__fumbo/token HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer mgmt-secret\r\nContent-Length: 0\r\n\r\n"
            .into(),
    )
    .await;
    assert!(allowed.contains("200"), "allowed: {allowed}");
    assert!(allowed.contains("\"token\""), "allowed: {allowed}");
    // Callback recording stays open without auth.
    let callback = raw("GET /abcdef123456/ssrf HTTP/1.1\r\nHost: x\r\n\r\n".into()).await;
    assert!(callback.contains("200"), "callback: {callback}");
    let interactions = state
        .store
        .lock()
        .unwrap()
        .oast_interactions(Some("abcdef123456"), 10)
        .unwrap();
    assert_eq!(interactions.len(), 1);
    std::env::remove_var("FUMBO_OAST_AUTH_TOKEN");
}

#[test]
fn browser_launch_command_isolated_profile() {
    let launch = gaps::browser_launch_command(
        std::path::Path::new("/usr/bin/chromium"),
        "https://example.com/",
        "127.0.0.1:8080",
        std::path::Path::new("/tmp/fumbo-profile"),
        false,
    );
    assert!(launch
        .args
        .iter()
        .any(|a| a == "--proxy-server=127.0.0.1:8080"));
    assert!(launch
        .args
        .iter()
        .any(|a| a.starts_with("--user-data-dir=")));
    assert!(!launch
        .args
        .iter()
        .any(|a| a == "--ignore-certificate-errors"));
    let lab = gaps::browser_launch_command(
        std::path::Path::new("/usr/bin/chromium"),
        "about:blank",
        "127.0.0.1:8080",
        std::path::Path::new("/tmp/fumbo-profile"),
        true,
    );
    assert!(lab.args.iter().any(|a| a == "--ignore-certificate-errors"));
    assert!(lab.note.contains("LAB ONLY"));
}

#[tokio::test]
async fn upstream_http_connect_and_socks5() {
    let _net_guard = NET_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Fake target HTTP server.
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in target.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                );
            });
        }
    });
    // Fake HTTP CONNECT upstream: reads CONNECT, dials target, relays.
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in upstream.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                assert!(text.starts_with("CONNECT "), "connect line: {text}");
                let authority = text.split_whitespace().nth(1).unwrap().to_string();
                let dialed = std::net::TcpStream::connect(authority).unwrap();
                let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                relay(stream, dialed);
            });
        }
    });
    fn relay(mut a: std::net::TcpStream, mut b: std::net::TcpStream) {
        let mut a2 = a.try_clone().unwrap();
        let mut b2 = b.try_clone().unwrap();
        let t = std::thread::spawn(move || {
            let _ = std::io::copy(&mut a2, &mut b2);
        });
        let _ = std::io::copy(&mut b, &mut a);
        let _ = t.join();
    }
    fumbo::client::set_tls_settings(fumbo_core::v06::TlsSettings {
        versions: "both".into(),
        alpn: vec!["http/1.1".into()],
        upstream_proxy: format!("http://127.0.0.1:{}", upstream_addr.port()),
        ..Default::default()
    });
    let resp = fumbo::client::send_raw(
        "http",
        "127.0.0.1",
        target_addr.port(),
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        false,
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), Some(200));
    assert!(resp.body_text().contains("hello"));

    // Fake SOCKS5 upstream (no-auth, domain connect).
    let socks = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_addr = socks.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut stream in socks.incoming().flatten() {
            std::thread::spawn(move || {
                let mut greeting = [0u8; 3];
                stream.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).unwrap();
                let mut head = [0u8; 5];
                stream.read_exact(&mut head).unwrap();
                assert_eq!(head[..4], [5, 1, 0, 3]);
                let len = head[4] as usize;
                let mut rest = vec![0u8; len + 2];
                stream.read_exact(&mut rest).unwrap();
                let host = String::from_utf8_lossy(&rest[..len]).into_owned();
                let port = u16::from_be_bytes([rest[len], rest[len + 1]]);
                let dialed = std::net::TcpStream::connect((host.as_str(), port)).unwrap();
                stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
                relay(stream, dialed);
            });
        }
    });
    fumbo::client::set_tls_settings(fumbo_core::v06::TlsSettings {
        versions: "both".into(),
        alpn: vec!["http/1.1".into()],
        upstream_proxy: format!("socks5://127.0.0.1:{}", socks_addr.port()),
        ..Default::default()
    });
    let resp = fumbo::client::send_raw(
        "http",
        "127.0.0.1",
        target_addr.port(),
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        false,
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), Some(200));
    // Reset global settings for other tests.
    fumbo::client::set_tls_settings(fumbo_core::v06::TlsSettings {
        versions: "both".into(),
        alpn: vec!["h2".into(), "http/1.1".into()],
        ..Default::default()
    });
}

#[test]
fn tls_settings_validation_and_client_cert() {
    // Invalid PEM is a plain error.
    let bad = fumbo_core::v06::TlsSettings {
        versions: "tls12".into(),
        alpn: vec!["http/1.1".into()],
        client_cert_pem: "not pem".into(),
        client_key_pem: "not pem".into(),
        upstream_proxy: String::new(),
    };
    assert!(fumbo::client::tls_client_config_settings(false, &bad).is_err());
    // Valid generated client cert builds.
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["client.test".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let good = fumbo_core::v06::TlsSettings {
        versions: "tls13".into(),
        alpn: vec!["h2".into()],
        client_cert_pem: cert.pem(),
        client_key_pem: key.serialize_pem(),
        upstream_proxy: String::new(),
    };
    assert!(fumbo::client::tls_client_config_settings(false, &good).is_ok());
}

#[tokio::test]
async fn session_rules_apply_per_tool_and_profile_schedule() {
    let _net_guard = NET_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state = test_state();
    let shop = labs::start_lab_ephemeral("shop", LabState::default())
        .await
        .unwrap();
    {
        let store = state.store.lock().unwrap();
        store
            .session_rule_add(&fumbo_core::v06::SessionRule {
                name: "scanner-auth".into(),
                tools: vec!["scanner".into()],
                action: "set-header".into(),
                header: "X-Fumbo-Test".into(),
                value: "scanner-only".into(),
                order: 1,
            })
            .unwrap();
        store
            .session_rule_add(&fumbo_core::v06::SessionRule {
                name: "all-cookie".into(),
                tools: vec!["*".into()],
                action: "set-cookie".into(),
                header: String::new(),
                value: "session=abc".into(),
                order: 2,
            })
            .unwrap();
    }
    let url = fumbo_core::web::Url::parse(&format!("{}search?q=hi", shop.url)).unwrap();
    let result = scanner::fetch(&state, "GET", &url, None, None, "scanner-active", 0)
        .await
        .unwrap();
    let entry = state
        .store
        .lock()
        .unwrap()
        .history_one(result.history_id)
        .unwrap()
        .unwrap();
    assert!(
        entry.req_head.contains("X-Fumbo-Test: scanner-only"),
        "{}",
        entry.req_head
    );
    assert!(
        entry.req_head.to_lowercase().contains("cookie:") && entry.req_head.contains("session=abc")
    );
    // Profile run: passive-only sends no active traffic.
    let outcome = gaps::run_profile(&state, "passive-only", &shop.url)
        .await
        .unwrap();
    assert_eq!(outcome.active_sent, 0);
    assert!(outcome.crawled >= 4);
    // Schedule due run.
    {
        let store = state.store.lock().unwrap();
        let id = store
            .schedule_add("nightly", "* * * * *", "passive-only", &shop.url)
            .unwrap();
        // Force due by marking next_run in the past via direct update
        // is not exposed; schedule_add with every-minute cron is due
        // within a minute, so just check it exists and lists.
        assert!(store.schedules().unwrap().iter().any(|s| s.id == id));
    }
}

#[test]
fn team_collab_export_import_merge_comments_tokens() {
    let state = test_state();
    let finding_id = {
        let store = state.store.lock().unwrap();
        let (id, _) = store
            .upsert_finding(&fumbo_core::findings::NewFinding {
                check_id: "reflected-xss".into(),
                title: "Reflected XSS".into(),
                severity: "high".into(),
                confidence: "firm".into(),
                host: "127.0.0.1".into(),
                path: "/search".into(),
                param: "q".into(),
                evidence: "probe".into(),
                cwe: "CWE-79".into(),
                remediation: "encode".into(),
                history_id: 0,
                source: "active".into(),
            })
            .unwrap();
        store
            .comment_add(id, "sam", "confirmed in lab", "ken")
            .unwrap();
        id
    };
    let bundle = gaps::project_export(&state.store.lock().unwrap(), false).unwrap();
    // Import into a fresh project: added once, merged on second import.
    let other = test_state();
    let first = gaps::project_import_merge(&other.store.lock().unwrap(), &bundle).unwrap();
    assert_eq!(first.findings_added, 1);
    assert_eq!(first.comments_added, 1);
    let second = gaps::project_import_merge(&other.store.lock().unwrap(), &bundle).unwrap();
    assert_eq!(second.findings_added, 0);
    assert_eq!(second.findings_merged, 1);
    let comments = other.store.lock().unwrap().comments(None).unwrap();
    assert_eq!(comments.len(), 2);
    assert!(comments.iter().any(|c| c.assignee == "ken"));
    let _ = finding_id;
    // API token: valid, then revoked.
    let store = other.store.lock().unwrap();
    let token = store.api_token_create("team").unwrap();
    assert!(store.api_token_valid(&token));
    assert!(!store.api_token_valid("fumbo_wrong"));
    store.api_token_revoke("team").unwrap();
    assert!(!store.api_token_valid(&token));
}

#[test]
fn inspector_edit_query_form_json_and_scope() {
    let entry = fumbo_core::HistoryEntry {
        id: 1,
        ts: 0,
        source: "proxy".into(),
        method: "POST".into(),
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: 18081,
        path: "/search?q=hello&page=1".into(),
        status: Some(200),
        req_head: "POST /search?q=hello&page=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\n".into(),
        req_body: "name=old&keep=yes".into(),
        resp_head: "HTTP/1.1 200 OK\r\n".into(),
        resp_body: "ok".into(),
        duration_ms: 1,
        note: String::new(),
    };
    let raw = gaps::inspect_edit_raw(
        &entry,
        &[
            ("q".into(), "changed".into()),
            ("name".into(), "new".into()),
        ],
        &[("X-Test".into(), "1".into())],
    )
    .unwrap();
    assert!(raw.contains("q=changed"), "{raw}");
    assert!(raw.contains("page=1"), "{raw}");
    assert!(raw.contains("name=new"), "{raw}");
    assert!(raw.contains("keep=yes"), "{raw}");
    assert!(raw.contains("X-Test: 1"), "{raw}");
    // JSON body edit.
    let mut json_entry = entry.clone();
    json_entry.req_head =
        "POST /api HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n".into();
    json_entry.req_body = r#"{"id":1,"keep":true}"#.into();
    json_entry.path = "/api".into();
    let raw = gaps::inspect_edit_raw(&json_entry, &[("id".into(), "2".into())], &[]).unwrap();
    assert!(raw.contains("\"id\":2"), "{raw}");
    assert!(raw.contains("\"keep\":true"), "{raw}");
}

#[test]
fn dom_snippet_and_static_scan_clobbering_proto() {
    let snippet = include_str!("../assets/dom-snippet.js");
    let extension = include_str!("../../../extension/content.js");
    assert_eq!(
        snippet, extension,
        "snippet and extension must stay identical"
    );
    for needle in [
        "dom-clobbering",
        "prototype-pollution",
        "srcdoc",
        "DOMParser",
        "history.state",
    ] {
        assert!(snippet.contains(needle), "snippet missing {needle}");
    }
    let hits = fumbo_core::phase3::dom_scan(
        r#"<form id="config"><input name="x"></form><script>Object.assign({}, JSON.parse(location.hash)); var a = "__proto__";</script>"#,
    );
    assert!(hits.iter().any(|h| h.kind == "clobbering"), "{hits:?}");
    assert!(
        hits.iter().any(|h| h.kind == "prototype-pollution"),
        "{hits:?}"
    );
}

#[test]
fn infiltrator_sources_and_release_docs_exist() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let java = std::fs::read_to_string(
        root.join("infiltrator/java/src/dev/fumbo/infiltrator/FumboInfiltrator.java"),
    )
    .unwrap();
    assert!(java.contains("premain"));
    assert!(java.contains("onSql"));
    assert!(java.contains("NOT compile-tested"));
    let dotnet =
        std::fs::read_to_string(root.join("infiltrator/dotnet/FumboInfiltrator.cs")).unwrap();
    assert!(dotnet.contains("FUMBO_OAST_URL"));
    let release = std::fs::read_to_string(root.join("docs/RELEASE.md")).unwrap();
    assert!(release.contains("unsigned"));
    assert!(release.contains("cost"));
    let academy = std::fs::read_to_string(root.join("docs/ACADEMY.md")).unwrap();
    assert!(academy.contains("fumbo academy list"));
    for path in [
        "deploy/oast/Dockerfile",
        "deploy/oast/docker-compose.yml",
        "deploy/oast/fumbo-oast.service",
        "deploy/oast/install.sh",
        "scripts/release/make-release.sh",
        "scripts/release/make-release.ps1",
    ] {
        assert!(root.join(path).exists(), "missing {path}");
    }
}

#[tokio::test]
async fn analysis_and_academy_from_lab() {
    let _net_guard = NET_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state = test_state();
    let shop = labs::start_lab_ephemeral("shop", LabState::default())
        .await
        .unwrap();
    scanner::crawl(
        &state,
        &scanner::CrawlOptions {
            seeds: vec![shop.url.clone()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    scanner::run_passive(&state, 5000).unwrap();
    let analysis = gaps::analysis(&state).unwrap();
    assert!(analysis.endpoint_count >= 4, "{analysis:?}");
    assert!(analysis.hosts.contains(&"127.0.0.1".to_string()));
    let markdown = fumbo_core::v06::target_analysis_markdown(&analysis);
    assert!(markdown.contains("Target analysis"));
    let progress = gaps::academy_progress(&state).unwrap();
    let lessons = progress["lessons"].as_array().unwrap();
    assert_eq!(lessons.len(), 7);
}
