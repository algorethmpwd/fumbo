use fumbo::ca::Ca;
use fumbo::scanner;
use fumbo::state::{AppState, OutOfScope};
use fumbo_core::{Scope, Store};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn respond(status: &str, content_type: &str, extra_headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nServer: Apache/2.4.49\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

fn query_param(path: &str, name: &str) -> String {
    let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return fumbo_core::decoder("url-decode", v).unwrap_or_else(|_| v.to_string());
            }
        }
    }
    String::new()
}

async fn start_vuln_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let port_cell = Arc::new(OnceLock::new());
    let _ = port_cell.set(port);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let port_cell = port_cell.clone();
            tokio::spawn(async move {
                let port = *port_cell.get().unwrap();
                // Read head, then body per Content-Length.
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
                let content_length: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + content_length {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
                let mut parts = head.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();
                let route = path.split('?').next().unwrap_or("/").to_string();
                let cookie = head
                    .lines()
                    .find(|l| l.to_lowercase().starts_with("cookie:"))
                    .unwrap_or("")
                    .to_string();

                let response = match (method.as_str(), route.as_str()) {
                    ("GET", "/") => respond(
                        "200 OK",
                        "text/html",
                        "Set-Cookie: session=abc123; Path=/\r\n",
                        "<html><head><title>Vuln Shop</title><script src=\"/app.js\"></script></head><body>\
                             <a href=\"/search?q=hello\">Search</a>\
                             <a href=\"/item?id=1\">Item</a>\
                             <a href=\"/go?next=/home\">Go</a>\
                             <a href=\"/file?name=readme.txt\">File</a>\
                             <a href=\"/login\">Login</a>\
                             <a href=\"/private\">Private</a>\
                             <form method=\"post\" action=\"/login\"><input name=\"user\">\
                             <input type=\"password\" name=\"pass\"></form>\
                             </body></html>",
                    ),
                    ("GET", "/robots.txt") => respond(
                        "200 OK",
                        "text/plain",
                        "",
                        "User-agent: *\nDisallow: /private\n",
                    ),
                    ("GET", "/sitemap.xml") => respond(
                        "200 OK",
                        "application/xml",
                        "",
                        &format!(
                            "<urlset><url><loc>http://127.0.0.1:{port}/search?q=hello</loc></url>\
                             <url><loc>http://127.0.0.1:{port}/item?id=1</loc></url></urlset>"
                        ),
                    ),
                    ("GET", "/app.js") => respond(
                        "200 OK",
                        "application/javascript",
                        "",
                        "fetch('/api/data?x=1'); axios.get(\"/api/users\");",
                    ),
                    ("GET", "/api/data") | ("GET", "/api/users") => {
                        respond("200 OK", "application/json", "", "{\"ok\":true}")
                    }
                    ("GET", "/search") => {
                        let q = query_param(&path, "q");
                        respond(
                            "200 OK",
                            "text/html",
                            "",
                            &format!("<html><title>Search</title>Results for {q}</html>"),
                        )
                    }
                    ("GET", "/item") => {
                        let id = query_param(&path, "id");
                        if id.contains('\'') && !id.contains("''") {
                            respond(
                                "500 Internal Server Error",
                                "text/html",
                                "",
                                "<html><title>Error</title>You have an error in your SQL syntax near ''</html>",
                            )
                        } else {
                            respond(
                                "200 OK",
                                "text/html",
                                "",
                                &format!("<html><title>Item</title>Item {id} details</html>"),
                            )
                        }
                    }
                    ("GET", "/go") => {
                        let next = query_param(&path, "next");
                        respond(
                            "302 Found",
                            "text/html",
                            &format!("Location: {next}\r\n"),
                            "<html>redirecting</html>",
                        )
                    }
                    ("GET", "/file") => {
                        let name = query_param(&path, "name");
                        if name.contains("..") {
                            respond(
                                "200 OK",
                                "text/plain",
                                "",
                                "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
                            )
                        } else if name == "readme.txt" {
                            respond("200 OK", "text/plain", "", "hello file")
                        } else {
                            respond(
                                "200 OK",
                                "text/html",
                                "",
                                "<html><title>Not Found</title>Sorry, that page is missing from this shop.</html>",
                            )
                        }
                    }
                    ("GET", "/login") => respond(
                        "200 OK",
                        "text/html",
                        "",
                        "<html><title>Login</title><form method=\"post\" action=\"/login\">\
                         <input name=\"user\"><input type=\"password\" name=\"pass\"></form></html>",
                    ),
                    ("POST", "/login") => {
                        if body.contains("user=admin") && body.contains("pass=secret") {
                            respond(
                                "200 OK",
                                "text/html",
                                "Set-Cookie: auth=tok123; Path=/; HttpOnly\r\n",
                                "<html><title>Welcome</title>welcome admin, logout</html>",
                            )
                        } else {
                            respond(
                                "401 Unauthorized",
                                "text/html",
                                "",
                                "<html><title>Login</title>bad credentials</html>",
                            )
                        }
                    }
                    ("GET", "/me") => {
                        if cookie.contains("auth=tok123") {
                            respond(
                                "200 OK",
                                "text/html",
                                "",
                                "<html><title>Me</title>admin profile, logout</html>",
                            )
                        } else {
                            respond(
                                "200 OK",
                                "text/html",
                                "",
                                "<html><title>Login</title>please log in</html>",
                            )
                        }
                    }
                    ("GET", "/admin") => respond(
                        "200 OK",
                        "text/html",
                        "",
                        "<html><title>Admin Panel</title>Admin controls, user management, settings and reports live here.</html>",
                    ),
                    ("GET", "/private") => respond(
                        "200 OK",
                        "text/html",
                        "",
                        "<html><title>Private</title>secret private page</html>",
                    ),
                    _ => respond(
                        "200 OK",
                        "text/html",
                        "",
                        "<html><title>Not Found</title>Sorry, that page is missing from this shop.</html>",
                    ),
                };
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    port
}

fn test_state(scope: Vec<String>) -> Arc<AppState> {
    fumbo::ca::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!(
        "fumbo-test-ca-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let ca = Ca::load_or_create(&dir).unwrap();
    let store = Store::open_memory().unwrap();
    let state = AppState::new(store, ca, OutOfScope::Refuse, false).unwrap();
    state.set_scope(Scope::new(scope)).unwrap();
    state
}

#[tokio::test]
async fn crawl_passive_active_discovery_end_to_end() {
    let port = start_vuln_origin().await;
    let state = test_state(vec!["127.0.0.1".to_string()]);
    let base = format!("http://127.0.0.1:{port}");

    // Crawl.
    let crawl = scanner::crawl(
        &state,
        &scanner::CrawlOptions {
            seeds: vec![format!("{base}/")],
            max_depth: 3,
            max_pages: 100,
            concurrency: 5,
            ignore_robots: false,
            delay_ms: 0,
        },
    )
    .await
    .unwrap();
    assert!(
        crawl.fetched >= 8,
        "fetched {} urls {:?}",
        crawl.fetched,
        crawl.urls
    );
    assert!(
        crawl.urls.iter().any(|u| u.contains("/search")),
        "search not crawled: {:?}",
        crawl.urls
    );
    assert!(
        crawl.urls.iter().any(|u| u.contains("/api/data")),
        "JS endpoint not crawled: {:?}",
        crawl.urls
    );
    assert!(
        !crawl.urls.iter().any(|u| u.contains("/private")),
        "robots-disallowed page was crawled: {:?}",
        crawl.urls
    );

    // Site map has endpoints with params.
    let endpoints = state.store.lock().unwrap().endpoints(None).unwrap();
    let search = endpoints
        .iter()
        .find(|e| e.path == "/search")
        .expect("search endpoint");
    assert!(search.params.contains(&"q".to_string()));
    let tree = state.store.lock().unwrap().sitemap_tree().unwrap();
    assert_eq!(tree["hosts"][0]["host"], "127.0.0.1");

    // Passive checks.
    let passive = scanner::run_passive(&state, 5000).unwrap();
    assert!(passive.scanned >= 8);
    assert!(passive.new_findings > 0);
    let findings = state
        .store
        .lock()
        .unwrap()
        .findings(None, None, 200)
        .unwrap();
    let ids: Vec<&str> = findings.iter().map(|f| f.check_id.as_str()).collect();
    for expected in [
        "missing-csp",
        "cookie-no-httponly",
        "version-disclosure",
        "password-over-http",
    ] {
        assert!(
            ids.contains(&expected),
            "passive missing {expected}: {ids:?}"
        );
    }
    // Dedup: second passive run creates no new findings.
    let passive2 = scanner::run_passive(&state, 5000).unwrap();
    assert_eq!(passive2.new_findings, 0);

    // Active checks with controls.
    let active = scanner::run_active(
        &state,
        &scanner::ActiveOptions {
            urls: vec![
                format!("{base}/search?q=hello"),
                format!("{base}/item?id=1"),
                format!("{base}/go?next=/home"),
                format!("{base}/file?name=readme.txt"),
            ],
            checks: vec![],
            budget: 60,
            delay_ms: 0,
            param: None,
            oast_base: None,
        },
    )
    .await
    .unwrap();
    assert!(active.requests_sent <= 60);
    let active_ids: Vec<&str> = active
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
            active_ids.contains(&expected),
            "active missing {expected}: {active_ids:?} tested {:?} skipped {:?}",
            active.tested,
            active.skipped
        );
    }
    assert!(active.findings.iter().all(|f| f.source == "active"));
    assert!(active
        .findings
        .iter()
        .all(|f| f.evidence.contains("history #")));

    // Budget is a hard cap.
    let capped = scanner::run_active(
        &state,
        &scanner::ActiveOptions {
            urls: vec![format!("{base}/search?q=hello")],
            checks: vec!["xss".into()],
            budget: 2,
            delay_ms: 0,
            param: None,
            oast_base: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(capped.requests_sent, 0);

    // Content discovery with soft-404 clustering.
    let discovery = scanner::discover(
        &state,
        &format!("{base}/"),
        &[
            "admin".to_string(),
            "login".to_string(),
            "definitely-not-here-xyz".to_string(),
        ],
        3,
        0,
    )
    .await
    .unwrap();
    let found: Vec<&str> = discovery.found.iter().map(|d| d.url.as_str()).collect();
    assert!(
        found.iter().any(|u| u.ends_with("/admin")),
        "admin not found: {found:?}"
    );
    assert!(
        found.iter().any(|u| u.ends_with("/login")),
        "login not found: {found:?}"
    );
    assert!(
        !found.iter().any(|u| u.contains("definitely-not-here")),
        "soft-404 reported as found: {found:?}"
    );

    // Organizer + HAR roundtrip over real history.
    let history = state
        .store
        .lock()
        .unwrap()
        .history(&fumbo_core::HistoryFilter::default())
        .unwrap();
    assert!(!history.is_empty());
    state
        .store
        .lock()
        .unwrap()
        .organizer_add("interesting", history[0].id, "check this", "red", "auth")
        .unwrap();
    let items = state
        .store
        .lock()
        .unwrap()
        .organizer_items(Some("interesting"))
        .unwrap();
    assert_eq!(items.len(), 1);
    let har = fumbo_core::findings::har_export(&history);
    let imported = fumbo_core::findings::har_import(&har).unwrap();
    assert_eq!(imported.len(), history.len());
}

#[tokio::test]
async fn session_login_macro_and_relogin() {
    let port = start_vuln_origin().await;
    let state = test_state(vec!["127.0.0.1".to_string()]);
    let base = format!("http://127.0.0.1:{port}");

    // Record a login request in history, as the proxy would.
    let raw = "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass=secret";
    let outcome = fumbo::tools::send_repeater(&state, "http", "127.0.0.1", port, raw, "proxy")
        .await
        .unwrap();
    assert_eq!(outcome.status, Some(200));

    state
        .store
        .lock()
        .unwrap()
        .set_session_config(&fumbo_core::store2::SessionConfig {
            login_history_ids: vec![outcome.history_id],
            check_url: format!("{base}/me"),
            expected_text: "logout".to_string(),
        })
        .unwrap();

    // No cookies yet: check fails, ensure_session logs in, check passes.
    state.store.lock().unwrap().clear_cookies().unwrap();
    assert!(!scanner::session_check(&state).await.unwrap());
    assert!(scanner::ensure_session(&state).await.unwrap());
    assert!(scanner::session_check(&state).await.unwrap());
    let cookies = state.store.lock().unwrap().cookies().unwrap();
    assert!(cookies.iter().any(|c| c.name == "auth"));
    // Cookie values never serialize.
    let json = serde_json::to_string(&cookies).unwrap();
    assert!(
        !json.contains("tok123"),
        "cookie value leaked in JSON: {json}"
    );

    // Authenticated crawl reaches /me with the session cookie.
    let crawl = scanner::crawl(
        &state,
        &scanner::CrawlOptions {
            seeds: vec![format!("{base}/me")],
            max_depth: 0,
            max_pages: 10,
            concurrency: 2,
            ignore_robots: true,
            delay_ms: 0,
        },
    )
    .await
    .unwrap();
    assert!(crawl.urls.iter().any(|u| u.ends_with("/me")));
    let history = state
        .store
        .lock()
        .unwrap()
        .history(&fumbo_core::HistoryFilter {
            text: Some("admin profile".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(!history.is_empty(), "authenticated /me body not in history");
}

#[tokio::test]
async fn scanner_scope_refusal() {
    let port = start_vuln_origin().await;
    let base = format!("http://127.0.0.1:{port}");

    let wrong_scope = test_state(vec!["example.com".to_string()]);
    assert!(scanner::crawl(
        &wrong_scope,
        &scanner::CrawlOptions {
            seeds: vec![format!("{base}/")],
            ..Default::default()
        }
    )
    .await
    .is_err());
    assert!(scanner::run_active(
        &wrong_scope,
        &scanner::ActiveOptions {
            urls: vec![format!("{base}/search?q=x")],
            budget: 10,
            ..Default::default()
        }
    )
    .await
    .is_err());
    assert!(
        scanner::discover(&wrong_scope, &format!("{base}/"), &["admin".into()], 1, 0)
            .await
            .is_err()
    );

    let empty_scope = test_state(vec![]);
    assert!(scanner::run_active(
        &empty_scope,
        &scanner::ActiveOptions {
            urls: vec![format!("{base}/search?q=x")],
            budget: 10,
            ..Default::default()
        }
    )
    .await
    .is_err());
    // Zero budget is refused before anything sends.
    let scoped = test_state(vec!["127.0.0.1".to_string()]);
    assert!(scanner::run_active(
        &scoped,
        &scanner::ActiveOptions {
            urls: vec![format!("{base}/search?q=x")],
            budget: 0,
            ..Default::default()
        }
    )
    .await
    .is_err());
    // Keep TcpStream import used on all platforms.
    let _ = TcpStream::connect(("127.0.0.1", port)).await;
}
