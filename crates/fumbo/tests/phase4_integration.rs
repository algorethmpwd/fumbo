use fumbo::ca::Ca;
use fumbo::state::{AppState, OutOfScope};
use fumbo::{cdp, hunt, oast, plugins, scanner, scanner4};
use fumbo_core::{Scope, Store};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn respond(status: &str, ct: &str, extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

fn qparams(path: &str, name: &str) -> Vec<String> {
    let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .filter(|(k, _)| *k == name)
        .map(|(_, v)| fumbo_core::decoder("url-decode", v).unwrap_or_else(|_| v.to_string()))
        .collect()
}

fn qparam(path: &str, name: &str) -> String {
    qparams(path, name).into_iter().next().unwrap_or_default()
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

#[derive(Default)]
struct FixtureState {
    comments: Vec<String>,
    redeemed: HashMap<String, usize>,
    polluted: String,
    profile_name: String,
    reset_counter: i64,
}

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
    let shared = Arc::new(Mutex::new(FixtureState::default()));
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let shared = shared.clone();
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
                // Read body with a short timeout so smuggling probes
                // (which deliberately send fewer bytes than CL claims)
                // do not hang the fixture forever.
                while buf.len() < head_end + content_length {
                    match tokio::time::timeout(
                        std::time::Duration::from_millis(400),
                        stream.read(&mut chunk),
                    )
                    .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
                let mut parts = head.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();
                let route = path.split('?').next().unwrap_or("/").to_string();

                // Smuggling simulation: a back end that honours
                // Transfer-Encoding waits for the final chunk; one that
                // honours Content-Length waits for the claimed bytes.
                if route == "/smuggle" {
                    let te = header(&head, "transfer-encoding").to_lowercase();
                    let cl: usize = header(&head, "content-length").parse().unwrap_or(0);
                    let chunked_complete = body.contains("\r\n0\r\n") || body.starts_with("0\r\n");
                    let smuggle_wait = te.contains("chunked")
                        && ((!chunked_complete && cl > 0) || (chunked_complete && cl > body.len()));
                    if smuggle_wait {
                        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    }
                    let response = respond("200 OK", "text/plain", "", "smuggle ok");
                    let _ = stream.write_all(response.as_bytes()).await;
                    return;
                }

                let response = match (method.as_str(), route.as_str()) {
                    ("GET", "/comment") => {
                        let text = qparam(&path, "text");
                        let mut state = shared.lock().unwrap();
                        if !text.is_empty() {
                            state.comments.push(text);
                        }
                        let all = state.comments.join("\n");
                        respond(
                            "200 OK",
                            "text/html",
                            "",
                            &format!("<html>comments:\n{all}</html>"),
                        )
                    }
                    ("POST", "/comment") => {
                        let text = body
                            .split('&')
                            .filter_map(|p| p.split_once('='))
                            .find(|(k, _)| *k == "text")
                            .map(|(_, v)| {
                                fumbo_core::decoder("url-decode", v)
                                    .unwrap_or_else(|_| v.to_string())
                            })
                            .unwrap_or_default();
                        shared.lock().unwrap().comments.push(text);
                        respond("200 OK", "text/html", "", "<html>posted</html>")
                    }
                    ("GET", "/redeem") => {
                        let code = qparam(&path, "code");
                        // Check-then-act race: read, sleep, write.
                        let already = {
                            let state = shared.lock().unwrap();
                            *state.redeemed.get(&code).unwrap_or(&0)
                        };
                        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                        if already == 0 {
                            let mut state = shared.lock().unwrap();
                            *state.redeemed.entry(code).or_insert(0) += 1;
                            respond("200 OK", "text/plain", "", "redeemed success")
                        } else {
                            respond("200 OK", "text/plain", "", "failed already redeemed")
                        }
                    }
                    ("GET", "/admin") => {
                        let cookie = header(&head, "cookie");
                        let original_url = header(&head, "x-original-url");
                        if cookie.contains("session=admin") || !original_url.is_empty() {
                            respond(
                                "200 OK",
                                "text/html",
                                "",
                                "<html>admin dashboard secret settings users billing audit logs configuration panel</html>",
                            )
                        } else {
                            respond(
                                "403 Forbidden",
                                "text/html",
                                "",
                                "<html>please log in</html>",
                            )
                        }
                    }
                    ("GET", "/api/config") => {
                        let polluted = shared.lock().unwrap().polluted.clone();
                        respond(
                            "200 OK",
                            "application/json",
                            "",
                            &format!("{{\"fumboPolluted\":\"{polluted}\"}}"),
                        )
                    }
                    ("POST", "/api/config") => {
                        if body.contains("__proto__") {
                            if let Some(start) = body.find("fumboPP") {
                                let canary: String = body[start..]
                                    .chars()
                                    .take_while(|c| c.is_ascii_alphanumeric())
                                    .collect();
                                shared.lock().unwrap().polluted = canary;
                            }
                        }
                        respond("200 OK", "application/json", "", "{\"ok\":true}")
                    }
                    ("POST", "/graphql") => {
                        let trimmed = body.trim_start();
                        if trimmed.starts_with('[') {
                            respond(
                                "200 OK",
                                "application/json",
                                "",
                                "[{\"data\":{\"__typename\":\"Query\"}},{\"data\":{\"__typename\":\"Query\"}},{\"data\":{\"__typename\":\"Query\"}}]",
                            )
                        } else {
                            respond(
                                "200 OK",
                                "application/json",
                                "",
                                "{\"data\":{\"__typename\":\"Query\"}}",
                            )
                        }
                    }
                    ("GET", "/echo") => {
                        let values = qparams(&path, "q").join(" ");
                        respond(
                            "200 OK",
                            "text/html",
                            "",
                            &format!("<html>echo {values}</html>"),
                        )
                    }
                    ("POST", "/deser") => {
                        if body.contains("rO0AB") {
                            if let Some(start) = body.find("http") {
                                let url: String = body[start..]
                                    .chars()
                                    .take_while(|c| !c.is_whitespace() && *c != '&' && *c != '"')
                                    .collect();
                                let decoded =
                                    fumbo_core::decoder("url-decode", &url).unwrap_or(url);
                                server_fetch(&decoded).await;
                            }
                            respond(
                                "500 Internal Server Error",
                                "text/html",
                                "",
                                "<html>java.io.InvalidClassException during deserialization</html>",
                            )
                        } else if body.contains("O%3A") || body.contains("O:") {
                            respond(
                                "500 Internal Server Error",
                                "text/html",
                                "",
                                "<html>unserialize(): error</html>",
                            )
                        } else {
                            respond("200 OK", "text/html", "", "<html>ok</html>")
                        }
                    }
                    ("GET", "/profile") => {
                        let name = qparam(&path, "name");
                        if !name.is_empty() {
                            shared.lock().unwrap().profile_name = name.clone();
                        }
                        respond(
                            "200 OK",
                            "text/html",
                            "",
                            &format!("<html>profile {name}</html>"),
                        )
                    }
                    ("GET", "/other") => {
                        let name = shared.lock().unwrap().profile_name.clone();
                        respond(
                            "200 OK",
                            "text/html",
                            "",
                            &format!("<html>recent member: {name}</html>"),
                        )
                    }
                    ("GET", "/account") => {
                        let cookie = header(&head, "cookie");
                        if cookie.contains("user=") {
                            respond(
                                "200 OK",
                                "text/html",
                                "",
                                "<html>account profile email owner@example.com balance 5000 orders</html>",
                            )
                        } else {
                            respond("200 OK", "text/html", "", "<html>please log in</html>")
                        }
                    }
                    ("POST", "/login") => {
                        if body.contains("username=admin")
                            && body.contains("password=admin")
                            && !body.contains("fumbo-wrong")
                        {
                            respond(
                                "200 OK",
                                "text/html",
                                "",
                                "<html>welcome dashboard logout</html>",
                            )
                        } else {
                            respond(
                                "200 OK",
                                "text/html",
                                "",
                                "<html>login failed, try again</html>",
                            )
                        }
                    }
                    ("GET", "/reset") => {
                        let mut state = shared.lock().unwrap();
                        state.reset_counter += 1;
                        let token = 1000 + state.reset_counter;
                        respond(
                            "200 OK",
                            "text/html",
                            "",
                            &format!("<html>reset token={token}</html>"),
                        )
                    }
                    ("POST", "/api/login") => respond(
                        "200 OK",
                        "application/json",
                        "",
                        "{\"access_token\":\"tok-fumbo-123\"}",
                    ),
                    ("GET", "/api/me") => {
                        let auth = header(&head, "authorization");
                        if auth == "Bearer tok-fumbo-123" {
                            respond("200 OK", "application/json", "", "{\"me\":\"sam\"}")
                        } else {
                            respond(
                                "401 Unauthorized",
                                "application/json",
                                "",
                                "{\"error\":\"unauthorized\"}",
                            )
                        }
                    }
                    ("GET", "/page") => respond(
                        "200 OK",
                        "text/html",
                        "X-Debug: 1\r\n",
                        "<html>see internal.corp.example for details</html>",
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
async fn phase4_active_checks() {
    let port = start_vuln().await;
    let state = test_state();
    let base = format!("http://127.0.0.1:{port}");

    // OAST HTTP for the deserialization canary.
    let oast_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oast_port = oast_listener.local_addr().unwrap().port();
    let oast_state = state.clone();
    tokio::spawn(async move {
        let _ = oast::serve_http(oast_listener, oast_state).await;
    });

    // Authenticated cookie for the auth-bypass baseline.
    state
        .store
        .lock()
        .unwrap()
        .store_cookies("127.0.0.1", &["session=admin; Path=/".to_string()])
        .unwrap();

    // Seed history with /other for the second-order check.
    let other = fumbo_core::web::Url::parse(&format!("{base}/other")).unwrap();
    scanner::fetch(&state, "GET", &other, None, None, "crawler", 0)
        .await
        .unwrap();

    let urls = vec![
        format!("{base}/comment?text=hello"),
        format!("{base}/redeem?code=START"),
        format!("{base}/admin?x=1"),
        format!("{base}/api/config?x=1"),
        format!("{base}/graphql?x=1"),
        format!("{base}/echo?q=hello"),
        format!("{base}/deser?data=x"),
        format!("{base}/smuggle?x=1"),
        format!("{base}/profile?name=guest"),
    ];
    let checks: Vec<String> = [
        "stored-xss",
        "race",
        "auth-bypass",
        "prototype-pollution",
        "graphql-batch",
        "hpp",
        "deserialization",
        "smuggling",
        "second-order",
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
            oast_base: Some(format!("http://127.0.0.1:{oast_port}")),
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
        "stored-xss",
        "race-condition",
        "auth-bypass-hint",
        "prototype-pollution",
        "graphql-batching-depth",
        "http-parameter-pollution",
        "deserialization-hint",
        "request-smuggling-hint",
        "second-order-hint",
    ] {
        assert!(
            ids.contains(&expected),
            "missing {expected}; got {ids:?} skipped {:?}",
            outcome.skipped
        );
    }
}

#[tokio::test]
async fn phase4_matrix_creds_tokens_plugins_hunt_smtp() {
    let port = start_vuln().await;
    let state = test_state();
    let base = format!("http://127.0.0.1:{port}");
    // Authorization matrix: bob sees alice's account page.
    {
        let store = state.store.lock().unwrap();
        store.session_user_add("alice", "user=alice", "").unwrap();
        store.session_user_add("bob", "user=bob", "").unwrap();
    }
    let matrix = scanner4::authz_matrix(&state, &format!("{base}/account?id=1"), 10)
        .await
        .unwrap();
    assert_eq!(matrix.rows.len(), 3);
    assert!(matrix.finding.is_some(), "matrix rows {:?}", matrix.rows);
    // Default credentials: opt-in gate first, then the check.
    let refused = scanner4::default_creds_check(
        &state,
        &format!("{base}/login"),
        "username",
        "password",
        10,
        false,
    )
    .await;
    assert!(refused.is_err(), "default creds must require opt-in");
    let creds = scanner4::default_creds_check(
        &state,
        &format!("{base}/login"),
        "username",
        "password",
        10,
        true,
    )
    .await
    .unwrap();
    assert!(creds.finding.is_some(), "default creds not found");
    // Reset tokens are sequential numbers: predictable.
    let verdict = scanner4::reset_token_sample(
        &state,
        &format!("{base}/reset?x=1"),
        5,
        10,
        r"token=([0-9]+)",
    )
    .await
    .unwrap();
    assert_eq!(verdict["sequential_numbers"], true, "verdict {verdict}");
    // Token extraction: login response token auto-applies to /api/me.
    state
        .store
        .lock()
        .unwrap()
        .token_rule_add(&fumbo_core::phase4::TokenRule::default())
        .unwrap();
    let login_url = fumbo_core::web::Url::parse(&format!("{base}/api/login")).unwrap();
    scanner::fetch(
        &state,
        "POST",
        &login_url,
        Some("{}"),
        Some("application/json"),
        "session",
        0,
    )
    .await
    .unwrap();
    let me_url = fumbo_core::web::Url::parse(&format!("{base}/api/me")).unwrap();
    let me = scanner::fetch(&state, "GET", &me_url, None, None, "scanner-active", 0)
        .await
        .unwrap();
    assert_eq!(
        me.status,
        Some(200),
        "extracted token was not applied: {}",
        me.body
    );
    // Plugins: example passive over a fetched page, active payload
    // proposal, match-replace transform.
    let page_url = fumbo_core::web::Url::parse(&format!("{base}/page")).unwrap();
    scanner::fetch(&state, "GET", &page_url, None, None, "crawler", 0)
        .await
        .unwrap();
    let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../plugins/example-passive/plugin.json");
    let (manifest, dir) = plugins::load_manifest(&manifest_path).unwrap();
    let findings = plugins::run_plugin_passive(&state, &manifest, &dir, 50).unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f.check_id.contains("internal-hostname")),
        "plugin passive findings {findings:?}"
    );
    let active_manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../plugins/example-active/plugin.json");
    let (active_manifest, active_dir) = plugins::load_manifest(&active_manifest_path).unwrap();
    let changed = plugins::run_plugin_match_replace(
        &active_manifest,
        &active_dir,
        "request",
        "body",
        "debug=false",
    )
    .unwrap();
    assert_eq!(changed, "debug=true");
}

#[tokio::test]
async fn phase4_hunt_smtp_browser() {
    let port = start_vuln().await;
    let state = test_state();
    let base = format!("http://127.0.0.1:{port}");

    // Hunt mode: propose, approve (runs), kill switch blocks the next.
    let hunt_id = state
        .store
        .lock()
        .unwrap()
        .hunt_create("find parameter bugs", 50)
        .unwrap();
    let proposal_id = state
        .store
        .lock()
        .unwrap()
        .hunt_propose(
            hunt_id,
            "HPP on echo",
            &format!("{base}/echo?q=hello"),
            &["hpp".to_string()],
            10,
            "echo reflects q",
            "agent",
        )
        .unwrap();
    // Nothing sent before approval: proposal is pending.
    let status = hunt::hunt_status(&state, hunt_id).unwrap();
    assert_eq!(status.proposals[0].status, "pending");
    assert_eq!(status.hunt.spent, 0);
    let result = hunt::hunt_approve(&state, proposal_id, "human")
        .await
        .unwrap();
    assert_eq!(result["requests_sent"], 3);
    let status = hunt::hunt_status(&state, hunt_id).unwrap();
    assert_eq!(status.hunt.spent, 3);
    assert_eq!(status.proposals[0].status, "done");
    let audit = state
        .store
        .lock()
        .unwrap()
        .audit_log(Some(hunt_id), 50)
        .unwrap();
    assert!(audit.iter().any(|a| a.action == "proposal_approve"));
    // Kill switch: a second proposal cannot run.
    let proposal2 = state
        .store
        .lock()
        .unwrap()
        .hunt_propose(
            hunt_id,
            "again",
            &format!("{base}/echo?q=hello"),
            &["hpp".to_string()],
            10,
            "",
            "agent",
        )
        .unwrap();
    hunt::hunt_kill(&state, hunt_id, "human").unwrap();
    assert!(hunt::hunt_approve(&state, proposal2, "human")
        .await
        .is_err());
    // SMTP OAST: speak SMTP, token from recipient is recorded.
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_port = smtp_listener.local_addr().unwrap().port();
    let smtp_state = state.clone();
    tokio::spawn(async move {
        let _ = oast::serve_smtp(smtp_listener, smtp_state).await;
    });
    let token = oast::new_token(&state, "smtp-test").unwrap();
    let mut smtp = TcpStream::connect(("127.0.0.1", smtp_port)).await.unwrap();
    let mut buf = [0u8; 1024];
    let _ = smtp.read(&mut buf).await;
    let script = format!(
        "EHLO tester\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<{token}@oast.test>\r\nDATA\r\nSubject: fumbo smtp canary\r\n\r\nhello\r\n.\r\nQUIT\r\n"
    );
    smtp.write_all(script.as_bytes()).await.unwrap();
    // Read replies until the server closes or times out.
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(2), smtp.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(_)) => continue,
            Ok(Err(_)) => break,
        }
    }
    assert!(
        state
            .store
            .lock()
            .unwrap()
            .oast_has_interaction(&token)
            .unwrap(),
        "SMTP OAST interaction not recorded"
    );
    let interactions = state
        .store
        .lock()
        .unwrap()
        .oast_interactions(Some(&token), 10)
        .unwrap();
    assert!(interactions.iter().any(|i| i.protocol == "smtp"));
    // Browser crawl: graceful error when no Chrome is installed.
    if cdp::find_chrome().is_none() {
        let result = cdp::browser_crawl(
            &state,
            &cdp::BrowserCrawlOptions {
                seeds: vec![format!("{base}/page")],
                max_pages: 5,
                wait_ms: 100,
            },
        )
        .await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("no local Chromium"), "error: {error}");
    }
}

#[tokio::test]
async fn phase4_hunt_mock_ai_proposes_nothing_sent() {
    // Mock OpenAI-compatible provider returning one hunt proposal.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ai_port = listener.local_addr().unwrap().port();
    let vuln_port = start_vuln().await;
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let _ = stream.read(&mut buf).await;
                let proposal = format!(
                    "[{{\"title\":\"mock ai hpp\",\"url\":\"http://127.0.0.1:{vuln_port}/echo?q=hello\",\"checks\":[\"hpp\"],\"budget\":10,\"rationale\":\"mock\"}}]"
                );
                let body = serde_json::json!({
                    "choices": [{"message": {"content": proposal}}]
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    std::env::set_var(
        "FUMBO_AI_BASE_URL",
        format!("http://127.0.0.1:{ai_port}/v1"),
    );
    std::env::set_var("FUMBO_AI_MODEL", "mock-model");
    std::env::set_var("FUMBO_AI_PROVIDER", "openai-compatible");

    let state = test_state();
    let hunt_id = state
        .store
        .lock()
        .unwrap()
        .hunt_create("mock ai hunt", 50)
        .unwrap();
    let ids = hunt::hunt_propose_ai(&state, hunt_id).await.unwrap();
    assert_eq!(ids.len(), 1);
    let status = hunt::hunt_status(&state, hunt_id).unwrap();
    assert_eq!(status.proposals[0].status, "pending");
    assert_eq!(status.proposals[0].title, "mock ai hpp");
    // AI proposed only: no target traffic, no budget spent.
    assert_eq!(status.hunt.spent, 0);
    let history = state
        .store
        .lock()
        .unwrap()
        .history(&fumbo_core::HistoryFilter {
            limit: Some(10),
            ..Default::default()
        })
        .unwrap();
    assert!(history.is_empty(), "AI proposal sent traffic: {history:?}");
    let audit = state
        .store
        .lock()
        .unwrap()
        .audit_log(Some(hunt_id), 20)
        .unwrap();
    assert!(audit
        .iter()
        .any(|a| a.actor == "ai" && a.action == "proposal_add"));

    std::env::remove_var("FUMBO_AI_BASE_URL");
    std::env::remove_var("FUMBO_AI_MODEL");
    std::env::remove_var("FUMBO_AI_PROVIDER");
}
