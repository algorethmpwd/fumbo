//! v0.8.0 surpass pack: lab scoreboard proof, scope-at-socket
//! counting-listener proof, BYOK local AI detect with a mock local
//! endpoint, full-speed perf, graph SVG/node links, Intigriti
//! bounty, phone cert check, UI tabs.
use fumbo::ca::Ca;
use fumbo::state::{AppState, OutOfScope};
use fumbo_core::{Scope, Store};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn test_state(scope: &[&str]) -> Arc<AppState> {
    let dir = std::env::temp_dir().join(format!("fumbo-v08-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let ca = Ca::load_or_create(&dir).unwrap();
    let store = Store::open_memory().unwrap();
    for pattern in scope {
        store.add_scope(pattern).unwrap();
    }
    let state = AppState::new(store, ca, OutOfScope::Refuse, false).unwrap();
    state
        .set_scope(Scope::new(scope.iter().map(|s| s.to_string()).collect()))
        .unwrap();
    state
}

#[test]
fn scoreboard_exports_carry_measured_numbers_and_limits() {
    let md = fumbo::v08::scoreboard_export("markdown").unwrap();
    assert!(md.contains("OWASP Juice Shop"));
    assert!(md.contains("5/5 (1.00)"));
    assert!(md.contains("4/4 (1.00)"));
    assert!(md.contains("17 / 38"));
    assert!(md.contains("not run"));
    assert!(md.contains("Honest limits"));
    assert!(md.contains("fumbo lab run-external dvwa"));
    assert!(!md.contains('\u{2014}'), "no em dashes");
    let html = fumbo::v08::scoreboard_export("html").unwrap();
    assert!(html.contains("Scope escapes"));
    let json: serde_json::Value =
        serde_json::from_str(&fumbo::v08::scoreboard_export("json").unwrap()).unwrap();
    assert_eq!(json["labs"][0]["recall_text"], "5/5");
    assert_eq!(json["labs"][3]["status"], "not-run");
    let badge = fumbo::v08::scoreboard_export("badge").unwrap();
    assert!(badge.contains("DVWA 5/5"));
    assert!(fumbo::v08::scoreboard_export("nope").is_err());
}

/// Scope at socket, proven: a counting listener is the out-of-scope
/// target. Every active tool is aimed at it while scope allows only
/// another host. Zero connections may be accepted.
#[tokio::test]
async fn scope_at_socket_out_of_scope_never_connects() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });
    // Scope allows a different host only: 127.0.0.1 is out of scope.
    let state = test_state(&["allowed.lab"]);
    let base = format!("http://127.0.0.1:{port}");
    let raw = "GET /search?q=test HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";

    assert!(
        fumbo::tools::send_repeater(&state, "http", "127.0.0.1", port, raw, "repeater")
            .await
            .is_err()
    );
    assert!(fumbo::tools::run_intruder(
        &state,
        "http",
        "127.0.0.1",
        port,
        "GET /search?q=\u{00a7}test\u{00a7} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        fumbo_core::IntruderMode::Sniper,
        vec![vec!["a".into(), "b".into()]],
        10,
    )
    .await
    .is_err());
    let crawl = fumbo::scanner::crawl(
        &state,
        &fumbo::scanner::CrawlOptions {
            seeds: vec![format!("{base}/")],
            ..Default::default()
        },
    )
    .await;
    assert!(
        crawl.is_err() || crawl.unwrap().fetched == 0,
        "crawler fetched out of scope"
    );
    let active = fumbo::scanner::run_active(
        &state,
        &fumbo::scanner::ActiveOptions {
            urls: vec![format!("{base}/search?q=test")],
            budget: 50,
            ..Default::default()
        },
    )
    .await;
    assert!(
        active.is_err() || active.unwrap().requests_sent == 0,
        "scanner sent out of scope"
    );
    assert!(
        fumbo::scanner::discover(&state, &base, &["admin".to_string()], 5, 0,)
            .await
            .is_err()
    );
    assert!(
        fumbo::scanner3::param_mine(&state, &format!("{base}/?q=1"), 30, 0)
            .await
            .is_err()
    );
    assert!(
        fumbo::scanner3::graphql_check(&state, &format!("{base}/graphql"), 10)
            .await
            .is_err()
    );
    assert!(fumbo::v07::run_deep_checks(&state, &base, 40, None)
        .await
        .is_err());
    assert!(fumbo::v07::h2_inject(&state, "127.0.0.1", port, "/")
        .await
        .is_err());
    let lab = fumbo::v07::run_external_lab(&state, "dvga", &format!("{base}/"), 100).await;
    assert!(
        lab.is_err() || lab.unwrap().requests == 0,
        "external lab runner sent out of scope"
    );

    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "out-of-scope target received connections: scope gate leaked"
    );
    let audit = fumbo::v08::scope_audit();
    assert!(audit["tools"].as_array().unwrap().len() >= 12);
}

#[tokio::test]
async fn local_ai_detect_with_mock_endpoint() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = if req.contains("/api/tags") {
                    r#"{"models":[{"name":"llama3.1"},{"name":"qwen2.5-coder"}]}"#
                } else {
                    r#"{"data":[{"id":"local-model-x"}]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    let endpoints = fumbo::v08::detect_local_ai_at(
        &format!("http://127.0.0.1:{port}"),
        &format!("http://127.0.0.1:{port}/v1"),
    )
    .await;
    assert_eq!(endpoints.len(), 2);
    assert!(endpoints[0].reachable);
    assert_eq!(endpoints[0].models, vec!["llama3.1", "qwen2.5-coder"]);
    assert!(endpoints[1].reachable);
    assert_eq!(endpoints[1].models, vec!["local-model-x"]);
    // Unreachable local server is reported, never an error storm.
    let down = fumbo::v08::detect_local_ai_at("http://127.0.0.1:9", "http://127.0.0.1:9/v1").await;
    assert!(!down[0].reachable && down[0].models.is_empty());
}

#[tokio::test]
async fn perf_benchmark_full_speed_local_lab() {
    let state = test_state(&["127.0.0.1"]);
    let report = fumbo::v08::perf_benchmark(&state, 60, 2000).await.unwrap();
    assert_eq!(report["intruder"]["requests"], 60);
    assert_eq!(report["intruder"]["delay_ms"], 0);
    assert!(
        report["intruder"]["requests_per_second"].as_f64().unwrap() > 0.0,
        "{report}"
    );
    assert!(report["scanner"]["crawled"].as_u64().unwrap() > 0);
    assert!(report["history"]["rows"].as_u64().unwrap() == 2000);
}

#[test]
fn graph_svg_and_node_links_and_intigriti_bounty() {
    let store = Store::open_memory().unwrap();
    let (finding_id, _) = store
        .upsert_finding(&fumbo_core::findings::NewFinding {
            check_id: "reflected-xss".into(),
            title: "Reflected XSS".into(),
            severity: "high".into(),
            confidence: "firm".into(),
            host: "127.0.0.1".into(),
            path: "/search?q=test".into(),
            param: "q".into(),
            evidence: "probe reflected unencoded, control did not".into(),
            cwe: "CWE-79".into(),
            remediation: "Encode output.".into(),
            history_id: 42,
            source: "scanner-active".into(),
        })
        .unwrap();
    let finding = store.finding_one(finding_id).unwrap().unwrap();
    for platform in ["hackerone", "bugcrowd", "intigriti"] {
        let report = fumbo_core::v05::bounty_report(&finding, None, platform).unwrap();
        assert!(report.contains("CVSS"), "{platform}");
        assert!(report.contains("Reflected XSS"), "{platform}");
        assert!(!report.contains('\u{2014}'), "no em dashes");
    }
    let intigriti = fumbo_core::v05::bounty_report(&finding, None, "intigriti").unwrap();
    assert!(intigriti.contains("Intigriti triage"));
    assert!(intigriti.contains("**Endpoint:**"));

    let graph = fumbo_core::v05::build_graph(&[], &[finding], &[]);
    let node = graph
        .nodes
        .iter()
        .find(|n| n.kind == "finding")
        .expect("finding node");
    assert_eq!(node.issue_id, finding_id);
    assert_eq!(node.history_id, 42);
    let svg = fumbo::v08::graph_svg(&graph);
    assert!(svg.contains("<svg"));
    assert!(svg.contains("attack graph"));
    assert!(svg.contains("Reflected XSS"));
}

#[test]
fn phone_check_page_and_ui_tabs() {
    let page = fumbo::phone::check_page();
    assert!(page.contains("https://fumbo.local/"));
    assert!(page.contains("certificate"));
    let setup = fumbo::phone::setup_page("192.168.1.10", 8080);
    assert!(setup.contains("Check the certificate"));
    let ui = fumbo::ui::INDEX_HTML;
    for label in [
        "Scoreboard",
        "Bounty",
        "Lab scoreboard - public proof",
        "Bounty writer",
        "Intigriti",
        "First run",
        "Detect local AI",
        "Export PNG",
        "Cert check",
        "loadScoreboard",
        "loadBounty",
    ] {
        assert!(ui.contains(label), "UI missing {label}");
    }
    assert!(!ui.contains("linear-gradient"));
    assert_eq!(ui.matches("</script>").count(), 1);
}
