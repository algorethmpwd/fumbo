use fumbo::ca::Ca;
use fumbo::labs::{self, LabState};
use fumbo::state::{AppState, OutOfScope};
use fumbo_core::{Scope, Store};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn test_state() -> Arc<AppState> {
    let dir = std::env::temp_dir().join(format!("fumbo-v061-test-{}", std::process::id()));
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

async fn http(port: u16, method: &str, path: &str, body: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        stream.read_to_string(&mut out),
    )
    .await
    .expect("api request timed out")
    .unwrap();
    out
}

fn json_body(resp: &str) -> serde_json::Value {
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    serde_json::from_str(body).unwrap_or_else(|e| panic!("bad json {e}: {resp}"))
}

#[tokio::test]
async fn ui_tabs_visible_and_repeater_history_collaborator_work() {
    // Visible Burp-like tabs, nothing important hidden in More.
    let html = fumbo::ui::INDEX_HTML;
    for label in [
        "Dashboard",
        "Proxy / History",
        "Target / Site map",
        "Repeater",
        "Intruder",
        "Scanner / Issues",
        "Collaborator",
        "Decoder",
        "Comparer",
        "Sequencer",
        "Organizer",
        "Hunt",
        "Labs",
        "Graph",
        "Phone",
        "Send to Repeater",
        "Send to Intruder",
        "Generate payload",
        "server callback",
    ] {
        assert!(html.contains(label), "UI missing visible label: {label}");
    }
    assert!(!html.contains("data-tab=\"oast\""), "OAST tab not renamed");
    assert_eq!(
        html.matches("</script>").count(),
        1,
        "stray script close breaks UI JS"
    );
    for label in [
        "id=\"sidebar\"",
        "id=\"resizer\"",
        "Settings / More",
        "colorHttp",
        "id=\"menubar\"",
        "id=\"toolbar\"",
        "id=\"statusbar\"",
        "id=\"toolstrip\"",
        "id=\"ctxmenu\"",
        "Project overview",
        "Issues by severity",
        "Recent activity",
        "Send to Organizer",
        "Copy URL",
    ] {
        assert!(html.contains(label), "desktop UI missing: {label}");
    }
    // v0.6.2: no AI-dashboard tells.
    for banned in [
        "linear-gradient",
        "class=\"cards\"",
        "class=\"card\"",
        "Solve the mystery",
    ] {
        assert!(
            !html.contains(banned),
            "AI-gen UI tell still present: {banned}"
        );
    }

    let state = test_state();
    let shop = labs::start_lab_ephemeral("shop", LabState::default())
        .await
        .unwrap();

    // Collaborator HTTP listener on an ephemeral port, registered in state
    // the same way serve does, so payload URLs point at the real listener.
    let oast_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oast_port = oast_listener.local_addr().unwrap().port();
    state
        .oast_listeners
        .write()
        .unwrap()
        .push(("http".into(), format!("127.0.0.1:{oast_port}")));
    tokio::spawn(fumbo::oast::serve_http(oast_listener, state.clone()));

    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = api_listener.local_addr().unwrap().port();
    tokio::spawn(fumbo::api::serve_api(api_listener, state.clone()));

    // Repeater send to the local lab returns a full response.
    let raw =
        "GET /search?q=hello HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n";
    let body = format!(
        "{{\"scheme\":\"http\",\"host\":\"127.0.0.1\",\"port\":{},\"raw\":\"{raw}\"}}",
        shop.port
    );
    let resp = http(api_port, "POST", "/api/repeater", &body).await;
    let data = json_body(&resp);
    assert_eq!(data["status"], 200, "repeater response: {resp}");
    assert!(
        data["response_head"].as_str().unwrap().contains("200"),
        "repeater response head: {resp}"
    );
    assert!(
        !data["response_body"].as_str().unwrap().is_empty(),
        "repeater response body empty: {resp}"
    );
    let history_id = data["history_id"].as_i64().unwrap();

    // History detail carries request AND response for the split pane.
    let resp = http(api_port, "GET", &format!("/api/history/{history_id}"), "").await;
    let entry = json_body(&resp);
    assert!(entry["req_head"].as_str().unwrap().contains("/search"));
    assert!(entry["resp_head"].as_str().unwrap().contains("200"));
    assert!(!entry["resp_body"].as_str().unwrap().is_empty());
    assert_eq!(entry["source"], "repeater");

    // Out-of-scope repeater send is refused before any socket.
    let body =
        format!("{{\"scheme\":\"http\",\"host\":\"example.com\",\"port\":80,\"raw\":\"{raw}\"}}");
    let resp = http(api_port, "POST", "/api/repeater", &body).await;
    assert!(
        json_body(&resp)["error"].as_str().is_some(),
        "out of scope repeater not refused: {resp}"
    );

    // Collaborator payload generation, then a real callback interaction.
    let resp = http(api_port, "POST", "/api/oast/token", "{\"note\":\"test\"}").await;
    let payload = json_body(&resp);
    let token = payload["token"].as_str().unwrap().to_string();
    let payload_url = payload["payload_url"].as_str().unwrap().to_string();
    assert!(
        payload_url.contains(&token) && payload_url.contains(&oast_port.to_string()),
        "payload url: {payload_url}"
    );
    assert!(payload["payload_host"].as_str().unwrap().contains(&token));
    assert_eq!(payload["listeners"][0]["protocol"], "http");

    let callback = http(oast_port, "GET", &format!("/{token}/probe?x=1"), "").await;
    assert!(callback.contains("200"), "callback response: {callback}");

    let resp = http(api_port, "GET", "/api/oast", "").await;
    let oast = json_body(&resp);
    let interactions = oast["interactions"].as_array().unwrap();
    assert!(
        interactions.iter().any(|i| i["token"] == token.as_str()),
        "collaborator interaction missing: {resp}"
    );
    assert_eq!(oast["listeners"][0]["running"], true);

    // Decoder, Comparer, Sequencer endpoints behind the new tabs.
    let resp = http(
        api_port,
        "POST",
        "/api/decoder",
        "{\"op\":\"base64-encode\",\"input\":\"hello\"}",
    )
    .await;
    assert_eq!(json_body(&resp)["result"], "aGVsbG8=");

    let resp = http(
        api_port,
        "POST",
        "/api/comparer",
        "{\"left\":\"a\\nb\",\"right\":\"a\\nx\"}",
    )
    .await;
    let diff = json_body(&resp)["diff"].as_str().unwrap().to_string();
    assert!(diff.contains("- b") && diff.contains("+ x"), "diff: {diff}");

    let tokens: Vec<String> = (0..30).map(|i| format!("{i:032x}")).collect();
    let body = serde_json::json!({"text": tokens.join("\n")}).to_string();
    let resp = http(api_port, "POST", "/api/sequencer", &body).await;
    assert_eq!(json_body(&resp)["count"], 30);
}
