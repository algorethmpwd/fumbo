//! v0.8.3: one title bar (frameless), decluttered Settings, AI panel.
//! Mock OpenAI-compatible provider end to end: Test connection, then
//! the AI command box picks hunt_propose and Fumbo creates a pending
//! proposal with zero traffic sent.
use fumbo::ca::Ca;
use fumbo::state::{AppState, OutOfScope};
use fumbo_core::{Scope, Store};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn mock_ai() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(req.contains("Bearer mock-key"), "key header shape: {req}");
                let content = if req.contains("hunt_propose") && req.contains("propose") {
                    r#"{"reply":"proposing","tool":"hunt_propose","args":{"goal":"xss hunt","url":"http://target.lab/search?q=1","checks":["xss"],"budget":20}}"#
                } else {
                    "OK"
                };
                let body =
                    serde_json::json!({"choices":[{"message":{"content":content}}]}).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

async fn post(port: u16, path: &str, body: &str) -> serde_json::Value {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let raw = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(raw.as_bytes()).await.unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).await.unwrap();
    let json_start = out.find('{').unwrap();
    serde_json::from_str(&out[json_start..]).unwrap()
}

#[tokio::test]
async fn ai_test_and_command_tool_call_with_mock_provider() {
    let ai_port = mock_ai().await;
    std::env::set_var("FUMBO_AI_PROVIDER", "openai-compatible");
    std::env::set_var("FUMBO_AI_MODEL", "mock-model");
    std::env::set_var(
        "FUMBO_AI_BASE_URL",
        format!("http://127.0.0.1:{ai_port}/v1"),
    );
    std::env::set_var("FUMBO_AI_API_KEY", "mock-key");

    let dir = std::env::temp_dir().join(format!("fumbo-v083-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let ca = Ca::load_or_create(&dir).unwrap();
    let store = Store::open_memory().unwrap();
    store.add_scope("target.lab").unwrap();
    let state = AppState::new(store, ca, OutOfScope::Refuse, false).unwrap();
    state
        .set_scope(Scope::new(vec!["target.lab".to_string()]))
        .unwrap();
    let state: Arc<AppState> = state;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = listener.local_addr().unwrap().port();
    tokio::spawn(fumbo::api::serve_api(listener, state.clone()));

    // Test connection button shape.
    let tested = post(api_port, "/api/ai/test", "{}").await;
    assert_eq!(tested["ok"], true, "{tested}");
    assert_eq!(tested["reply"], "OK");

    // Command box: model picks hunt_propose, proposal pending, sent 0.
    let out = post(
        api_port,
        "/api/ai/command",
        r#"{"message":"propose an xss scan of http://target.lab/search?q=1"}"#,
    )
    .await;
    assert_eq!(out["tool"], "hunt_propose", "{out}");
    assert_eq!(out["tool_result"]["status"], "pending_approval");
    assert_eq!(out["tool_result"]["sent"], 0);
    assert!(out["tool_result"]["proposal_id"].as_i64().unwrap() > 0);
}

#[test]
fn ui_one_title_bar_and_clean_settings() {
    let html = fumbo::ui::INDEX_HTML;
    // Window controls hidden unless native frameless window.
    assert!(html.contains("body.frameless #wincontrols{display:flex}"));
    assert!(html.contains("#wincontrols{display:none;"));
    assert!(html.contains("frameless"));
    // AI settings panel.
    for needle in [
        "AI (bring your own key)",
        "ai-provider",
        "Test connection",
        "ai-cmd",
        "Plugins",
        "Profiles",
        "Updates",
    ] {
        assert!(html.contains(needle), "missing {needle}");
    }
    // Old text-wall headings gone.
    assert!(!html.contains("BYOK local AI (Ollama / LM Studio)"));
    assert!(!html.contains("Plugin store (static registry, checksum pinned)"));
}
