use fumbo::ca::Ca;
use fumbo::labs::{self, LabState};
use fumbo::state::{AppState, OutOfScope};
use fumbo::{hunt, phone, scanner, scanner3};
use fumbo_core::{HistoryFilter, Scope, Store};
use std::sync::Arc;

fn test_state() -> Arc<AppState> {
    let dir = std::env::temp_dir().join(format!("fumbo-v05-test-{}", std::process::id()));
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
async fn labs_respond_and_scanner_scores_shop() {
    let state = test_state();
    let lab_state = LabState::default();
    let shop = labs::start_lab_ephemeral("shop", lab_state.clone())
        .await
        .unwrap();
    // Crawl + passive.
    let crawl = scanner::crawl(
        &state,
        &scanner::CrawlOptions {
            seeds: vec![shop.url.clone()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(crawl.fetched >= 4, "crawl fetched {}", crawl.fetched);
    scanner::run_passive(&state, 5000).unwrap();
    // Active scan the seed URLs.
    let base = shop.url.trim_end_matches('/');
    let outcome = scanner::run_active(
        &state,
        &scanner::ActiveOptions {
            urls: vec![
                format!("{base}/search?q=hello"),
                format!("{base}/item?id=1"),
                format!("{base}/go?next=/home"),
                format!("{base}/file?name=readme.txt"),
            ],
            checks: vec![
                "xss".into(),
                "sqli".into(),
                "redirect".into(),
                "traversal".into(),
            ],
            budget: 200,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let found: Vec<&str> = outcome
        .findings
        .iter()
        .map(|f| f.check_id.as_str())
        .collect();
    for expected in [
        "reflected-xss",
        "sqli-error",
        "open-redirect",
        "path-traversal",
    ] {
        assert!(
            found.contains(&expected),
            "missing {expected}, got {found:?}"
        );
    }
    let findings = state
        .store
        .lock()
        .unwrap()
        .findings(None, None, 5000)
        .unwrap();
    let score = fumbo_core::v05::lab_score("shop", &findings, Some("127.0.0.1")).unwrap();
    assert_eq!(score.score_percent, 100, "shop score: {score:?}");
    // Reset clears lab state.
    assert!(lab_state.hit_count() > 0);
    lab_state.reset();
    assert_eq!(lab_state.hit_count(), 0);
    // Brain recorded confirmed outcomes from the active scan.
    let stats = state.store.lock().unwrap().brain_stats().unwrap();
    assert!(
        stats.iter().any(|s| s.confirmed > 0),
        "brain stats {stats:?}"
    );
}

#[tokio::test]
async fn api_and_auth_labs_expected_classes() {
    let state = test_state();
    let api = labs::start_lab_ephemeral("api", LabState::default())
        .await
        .unwrap();
    let base = api.url.trim_end_matches('/').to_string();
    scanner::crawl(
        &state,
        &scanner::CrawlOptions {
            seeds: vec![api.url.clone()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    scanner::run_passive(&state, 5000).unwrap();
    let gql = scanner3::graphql_check(&state, &format!("{base}/graphql"), 10)
        .await
        .unwrap();
    assert!(gql.introspection);
    let idor = scanner3::idor_compare(
        &state,
        &format!("{base}/api/users?id=2"),
        "session=user-a",
        "session=user-b",
        10,
    )
    .await
    .unwrap();
    assert!(idor.finding.is_some(), "idor hint expected");
    let cors = scanner::run_active(
        &state,
        &scanner::ActiveOptions {
            urls: vec![format!("{base}/api/users?id=1")],
            checks: vec!["cors".into()],
            budget: 30,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(
        cors.findings
            .iter()
            .any(|f| f.check_id == "cors-reflected-origin"),
        "cors findings: {:?}",
        cors.findings
    );
    let findings = state
        .store
        .lock()
        .unwrap()
        .findings(None, None, 5000)
        .unwrap();
    let score = fumbo_core::v05::lab_score("api", &findings, Some("127.0.0.1")).unwrap();
    assert_eq!(score.score_percent, 100, "api score: {score:?}");

    let auth = labs::start_lab_ephemeral("auth", LabState::default())
        .await
        .unwrap();
    scanner::crawl(
        &state,
        &scanner::CrawlOptions {
            seeds: vec![auth.url.clone()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    scanner::run_passive(&state, 5000).unwrap();
    let findings = state
        .store
        .lock()
        .unwrap()
        .findings(None, None, 5000)
        .unwrap();
    let score = fumbo_core::v05::lab_score("auth", &findings, Some("127.0.0.1")).unwrap();
    assert_eq!(score.score_percent, 100, "auth score: {score:?}");
}

#[tokio::test]
async fn hunt_planner_zero_unapproved_then_approved_finds() {
    let state = test_state();
    let lab_state = LabState::default();
    let shop = labs::start_lab_ephemeral("shop", lab_state.clone())
        .await
        .unwrap();
    let hunt_id = state
        .store
        .lock()
        .unwrap()
        .hunt_create("find shop bugs", 500)
        .unwrap();
    // Plan with crawl seed: proposals ranked, pending.
    let plan = hunt::hunt_plan(&state, hunt_id, Some(&shop.url), 10, "planner")
        .await
        .unwrap();
    assert!(!plan.proposals.is_empty(), "planner queued nothing");
    let scores: Vec<f64> = plan
        .proposals
        .iter()
        .map(|p| p["score"].as_f64().unwrap())
        .collect();
    let mut sorted = scores.clone();
    sorted.sort_by(|a, b| b.partial_cmp(a).unwrap());
    assert_eq!(scores, sorted, "proposals must be ranked by score");
    // Planning again without a seed sends zero traffic to the target.
    let hits_before = lab_state.hit_count();
    let plan2 = hunt::hunt_plan(&state, hunt_id, None, 10, "planner")
        .await
        .unwrap();
    assert_eq!(
        lab_state.hit_count(),
        hits_before,
        "unapproved planning sent traffic"
    );
    assert!(!plan2.proposals.is_empty());
    // Run with approve_top 0: still zero active traffic.
    let run0 = hunt::hunt_run(&state, hunt_id, None, 5, 0, "human")
        .await
        .unwrap();
    assert_eq!(run0.requests_sent, 0);
    assert_eq!(lab_state.hit_count(), hits_before);
    // Approve top proposals: real vuln found with evidence, next round queued.
    let run = hunt::hunt_run(&state, hunt_id, None, 10, 4, "human")
        .await
        .unwrap();
    assert!(run.requests_sent > 0);
    assert!(
        !run.findings.is_empty(),
        "approved hunt found nothing: {run:?}"
    );
    assert!(
        run.next_round_proposals > 0,
        "next round must queue proposals"
    );
    assert!(run.remaining_budget < 500 && run.remaining_budget >= 0);
    // Audit log has planner and approval entries.
    let audit = state
        .store
        .lock()
        .unwrap()
        .audit_log(Some(hunt_id), 100)
        .unwrap();
    assert!(audit.iter().any(|a| a.action == "hunt_plan"));
    assert!(audit.iter().any(|a| a.action == "proposal_approve"));
    // Kill switch blocks further planning.
    hunt::hunt_kill(&state, hunt_id, "human").unwrap();
    assert!(hunt::hunt_plan(&state, hunt_id, None, 5, "planner")
        .await
        .is_err());
}

#[tokio::test]
async fn graph_bounty_phone_from_seeded_lab() {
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
    let store = state.store.lock().unwrap();
    store.sync_endpoints_from_history(&state.scope()).unwrap();
    let graph = fumbo_core::v05::build_graph(
        &store.endpoints(None).unwrap(),
        &store.findings(None, None, 5000).unwrap(),
        &store
            .history(&HistoryFilter {
                limit: Some(1000),
                ..Default::default()
            })
            .unwrap(),
    );
    assert!(graph.nodes.iter().any(|n| n.kind == "host"));
    assert!(graph.nodes.iter().any(|n| n.kind == "page"));
    assert!(graph.nodes.iter().any(|n| n.kind == "param"));
    assert!(graph.nodes.iter().any(|n| n.kind == "finding"));
    assert!(graph.edges.iter().any(|e| e.kind == "links-to"));
    // Bounty report from a real finding, secrets redacted.
    let finding = store
        .findings(None, None, 10)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let history = store.history_one(finding.history_id).unwrap();
    let report = fumbo_core::v05::bounty_report(&finding, history.as_ref(), "hackerone").unwrap();
    assert!(report.contains("Steps to reproduce"));
    assert!(
        !report.contains("shop-session-1"),
        "cookie value leaked:\n{report}"
    );
    drop(store);
    // Phone QR + setup page.
    let setup = phone::phone_setup(8090, 8080, Some("192.168.1.10")).unwrap();
    assert_eq!(setup.setup_url, "http://192.168.1.10:8090/phone");
    assert!(setup.qr_svg.contains("<svg") && setup.qr_svg.len() > 1000);
    assert!(setup.warnings.iter().any(|w| w.contains("same Wi-Fi")));
    let page = phone::setup_page("192.168.1.10", 8080);
    assert!(page.contains("/ca.pem") && page.contains("Android") && page.contains("iOS"));
}

#[tokio::test]
async fn api_labs_start_does_not_deadlock() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let state = test_state();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(fumbo::api::serve_api(listener, state));
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let body = "{\"id\":\"auth\"}";
    let req = format!(
        "POST /api/labs/start HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_to_string(&mut out),
    )
    .await
    .expect("labs/start deadlocked")
    .unwrap();
    assert!(out.contains("\"ok\":true"), "labs/start response: {out}");
    assert!(out.contains("18083"), "auth lab url: {out}");
}
