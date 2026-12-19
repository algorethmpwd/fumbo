//! v0.7.0: deep verified checks, scan control, signed registry,
//! h2 live inject, benchmark, external lab scoring, MCP surface,
//! DNS OAST live loopback, session application in Repeater.
use fumbo::ca::Ca;
use fumbo::labs::{self, LabState};
use fumbo::state::{AppState, OutOfScope};
use fumbo_core::{Scope, Store};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn test_state() -> Arc<AppState> {
    let dir = std::env::temp_dir().join(format!("fumbo-v07-test-{}", std::process::id()));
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
async fn deep_checks_confirm_second_order_auth_bypass_deser() {
    let state = test_state();
    let lab = labs::start_lab_ephemeral("shop", LabState::default())
        .await
        .unwrap();
    // OAST HTTP listener for the deserialization callback.
    let oast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oast_port = oast_listener.local_addr().unwrap().port();
    let oast_state = state.clone();
    tokio::spawn(async move {
        let _ = fumbo::oast::serve_http(oast_listener, oast_state).await;
    });
    let out = fumbo::v07::run_deep_checks(
        &state,
        &lab.url,
        60,
        Some(&format!("http://127.0.0.1:{oast_port}")),
    )
    .await
    .unwrap();
    let confirmed = out["confirmed"].to_string();
    assert!(confirmed.contains("second-order-verified"), "{out}");
    assert!(confirmed.contains("auth-bypass-verified"), "{out}");
    assert!(confirmed.contains("deserialization-verified"), "{out}");
    let findings = state
        .store
        .lock()
        .unwrap()
        .findings(None, None, 100)
        .unwrap();
    for id in [
        "second-order-verified",
        "auth-bypass-verified",
        "deserialization-verified",
    ] {
        let f = findings.iter().find(|f| f.check_id == id).unwrap();
        assert_eq!(f.confidence, "certain", "{id}");
    }
}

#[tokio::test]
async fn scan_control_pause_resume_cancel_and_recovery() {
    let state = test_state();
    assert_eq!(fumbo::v07::scan_control("pause").unwrap(), "paused");
    // Gate waits while paused; resume from another task.
    let gate_state = state.clone();
    let gate = tokio::spawn(async move { fumbo::v07::scan_gate(&gate_state).await });
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    assert!(!gate.is_finished());
    fumbo::v07::scan_control("resume").unwrap();
    gate.await.unwrap().unwrap();
    fumbo::v07::scan_control("cancel").unwrap();
    assert!(fumbo::v07::scan_gate(&state).await.is_err());
    fumbo::v07::scan_control("resume").unwrap();
    let recovery = fumbo::v07::scan_recovery(&state);
    assert!(recovery["note"].to_string().contains("WAL"));
}

#[test]
fn signed_registry_verifies_and_tamper_refused() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let registry = root.join("plugins/registry.json");
    let loaded = fumbo::gaps::load_registry(&registry).unwrap();
    assert!(loaded.plugins.len() >= 5);
    // Tamper a copy: signature must refuse it.
    let dir = std::env::temp_dir().join(format!("fumbo-reg-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut bytes = std::fs::read(&registry).unwrap();
    bytes.push(b' ');
    std::fs::write(dir.join("registry.json"), &bytes).unwrap();
    std::fs::copy(
        root.join("plugins/registry.json.sig"),
        dir.join("registry.json.sig"),
    )
    .unwrap();
    assert!(fumbo::gaps::load_registry(&dir.join("registry.json")).is_err());
    // Windows CRLF checkout of the same registry must still verify.
    let crlf = std::fs::read(&registry)
        .unwrap()
        .iter()
        .flat_map(|b| {
            if *b == b'\n' {
                vec![b'\r', b'\n']
            } else {
                vec![*b]
            }
        })
        .collect::<Vec<u8>>();
    std::fs::write(dir.join("registry.json"), &crlf).unwrap();
    assert!(fumbo::gaps::load_registry(&dir.join("registry.json")).is_ok());
}

#[tokio::test]
async fn h2_live_inject_gets_headers_from_fixture() {
    let state = test_state();
    // Minimal h2c fixture: read preface+frames, reply SETTINGS+HEADERS.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            // SETTINGS (empty) + HEADERS stream 1, HPACK :status 200 (0x88)
            let resp: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88];
            let _ = sock.write_all(resp).await;
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
    });
    let out = fumbo::v07::h2_inject(&state, "127.0.0.1", port, "/")
        .await
        .unwrap();
    assert_eq!(out["headers_received"], true, "{out}");
    // Out of scope refused before socket.
    assert!(fumbo::v07::h2_inject(&state, "example.com", 80, "/")
        .await
        .is_err());
}

#[test]
fn benchmark_100k_history() {
    let out = fumbo::v07::history_benchmark(100_000).unwrap();
    assert_eq!(out["rows"], 100_000);
    assert!(out["indexed_hits"].as_u64().unwrap() > 0);
    assert!(out["text_hits"].as_u64().unwrap() > 0);
    println!("benchmark: {out}");
}

#[tokio::test]
async fn external_lab_scoring_against_shop_fixture() {
    let state = test_state();
    let lab = labs::start_lab_ephemeral("shop", LabState::default())
        .await
        .unwrap();
    // Score the shop fixture with the dvwa catalog shape (same classes).
    let score = fumbo::v07::run_external_lab(&state, "dvwa", &lab.url, 300)
        .await
        .unwrap();
    assert!(score.requests > 0, "{score:?}");
    assert_eq!(score.scope_escapes, 0);
    assert!(score.recall > 0.0, "{score:?}");
    println!("external score: {score:?}");
}

#[tokio::test]
async fn external_lab_dvga_catalog_finds_graphql_introspection() {
    // Regression: first real DVGA run missed introspection because the
    // lab runner never sent the GraphQL check, and the catalog named a
    // check id the scanner never emits.
    let state = test_state();
    let lab = labs::start_lab_ephemeral("api", LabState::default())
        .await
        .unwrap();
    let score = fumbo::v07::run_external_lab(&state, "dvga", &lab.url, 300)
        .await
        .unwrap();
    assert!(
        score
            .found_checks
            .contains(&"graphql-introspection".to_string()),
        "{score:?}"
    );
    assert_eq!(score.scope_escapes, 0);
}

#[tokio::test]
async fn dns_oast_live_loopback() {
    let state = test_state();
    let socket = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => s,
        Err(e) => {
            // Sandbox blocks UDP entirely (EPERM). The parser is unit
            // tested and oast doctor proves live DNS on a real host.
            eprintln!("dns live loopback skipped: UDP bind blocked here: {e}");
            return;
        }
    };
    let port = socket.local_addr().unwrap().port();
    let dns_state = state.clone();
    tokio::spawn(async move {
        let _ = fumbo::oast::serve_dns(socket, dns_state).await;
    });
    let token = fumbo::oast::new_token(&state, "v07-dns").unwrap();
    let query = fumbo::oast::dns_query(0x1234, &format!("{token}.oast.lab"));
    let client = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dns live loopback skipped: UDP blocked here: {e}");
            return;
        }
    };
    if let Err(e) = client.send_to(&query, ("127.0.0.1", port)).await {
        eprintln!("dns live loopback skipped: UDP send blocked here: {e}");
        return;
    }
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client.recv_from(&mut buf),
    )
    .await
    .expect("dns response timed out")
    .unwrap();
    assert!(n > 12);
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let hits = state
        .store
        .lock()
        .unwrap()
        .oast_interactions(Some(&token), 10)
        .unwrap();
    assert!(!hits.is_empty(), "dns interaction recorded");
    assert_eq!(hits[0].protocol, "dns");
}

#[tokio::test]
async fn repeater_applies_session_rules() {
    let state = test_state();
    state
        .store
        .lock()
        .unwrap()
        .session_rule_add(&fumbo_core::v06::SessionRule {
            name: "auth".into(),
            tools: vec!["repeater".into()],
            action: "set-header".into(),
            header: "X-Session-Applied".into(),
            value: "yes".into(),
            order: 1,
        })
        .unwrap();
    let raw = fumbo::tools::apply_session_to_raw(
        &state,
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "repeater",
        "127.0.0.1",
    );
    assert!(raw.contains("X-Session-Applied: yes"), "{raw}");
    let raw2 = fumbo::tools::apply_session_to_raw(
        &state,
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "intruder",
        "127.0.0.1",
    );
    assert!(
        !raw2.contains("X-Session-Applied"),
        "per-tool chain: {raw2}"
    );
}

#[test]
fn ui_has_v07_panels_and_no_ai_tells() {
    let html = fumbo::ui::INDEX_HTML;
    for label in [
        "External lab scoreboard",
        "Pause scan",
        "Resume scan",
        "Cancel scan",
        "OAST doctor",
        "Deep checks",
    ] {
        assert!(html.contains(label), "missing UI label {label}");
    }
    for banned in ["linear-gradient", "class=\"cards\"", "Solve the mystery"] {
        assert!(!html.contains(banned), "AI tell present: {banned}");
    }
}

#[test]
fn crawler_never_follows_logout_or_destructive_links() {
    // DVWA proof: crawler followed /logout.php, killed its own
    // authenticated session, active checks all hit the login redirect.
    for path in ["/logout.php", "/signout", "/admin/delete.php", "/reset"] {
        assert!(fumbo::scanner::is_destructive_path(path), "{path}");
    }
    for path in ["/vulnerabilities/xss_r/", "/index.php", "/login.php"] {
        assert!(!fumbo::scanner::is_destructive_path(path), "{path}");
    }
    let dvwa = fumbo::v07::external_lab("dvwa").unwrap();
    assert!(dvwa.expected_checks.contains(&"cmdi"));
}
