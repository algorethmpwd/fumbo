//! BYOK AI layer. The user brings their own key. Keys live in the OS
//! keyring or an environment variable, never in the project database,
//! config file, logs or history. Fumbo works fully with no key at all.

use crate::client;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiConfig {
    /// openai-compatible, anthropic, or gemini. Ollama and LM Studio are
    /// openai-compatible with a localhost base URL, so no data leaves.
    pub provider: String,
    pub model: String,
    pub base_url: String,
    /// Name of the keyring entry. The key itself is never stored here.
    pub key_ref: String,
}

impl Default for AiConfig {
    fn default() -> Self {
        AiConfig {
            provider: "openai-compatible".to_string(),
            model: String::new(),
            base_url: "https://api.openai.com/v1".to_string(),
            key_ref: "default".to_string(),
        }
    }
}

pub fn config_path() -> PathBuf {
    if let Some(dirs) = directories::ProjectDirs::from("dev", "Fumbo", "Fumbo") {
        return dirs.config_dir().join("ai.json");
    }
    PathBuf::from(".fumbo-ai.json")
}

pub fn load_config() -> AiConfig {
    let mut config: AiConfig = std::fs::read_to_string(config_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    // Environment overrides (handy for local Ollama and for tests).
    // The key itself still only ever comes from env or keyring.
    if let Ok(v) = std::env::var("FUMBO_AI_PROVIDER") {
        config.provider = v;
    }
    if let Ok(v) = std::env::var("FUMBO_AI_MODEL") {
        config.model = v;
    }
    if let Ok(v) = std::env::var("FUMBO_AI_BASE_URL") {
        config.base_url = v;
    }
    config
}

pub fn save_config(config: &AiConfig) -> Result<PathBuf> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, serde_json::to_string_pretty(config)?)?;
    Ok(path)
}

/// Resolve the API key: environment first, then OS keyring.
/// Returns None for local providers that need no key.
pub fn resolve_key(config: &AiConfig) -> Option<String> {
    for var in [
        "FUMBO_AI_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "OPENROUTER_API_KEY",
    ] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                return Some(v);
            }
        }
    }
    keyring::Entry::new("fumbo", &config.key_ref)
        .ok()
        .and_then(|entry| entry.get_password().ok())
        .filter(|v| !v.trim().is_empty())
}

pub fn store_key_in_keyring(key_ref: &str, key: &str) -> Result<()> {
    let entry = keyring::Entry::new("fumbo", key_ref).context(
        "opening OS keyring (Windows Credential Manager, macOS Keychain, or Linux Secret Service)",
    )?;
    entry
        .set_password(key)
        .context("storing key in OS keyring")?;
    Ok(())
}

pub fn key_status(config: &AiConfig) -> String {
    if config.base_url.contains("localhost") || config.base_url.contains("127.0.0.1") {
        return "local provider, no key needed, no data leaves this machine".to_string();
    }
    match resolve_key(config) {
        Some(_) => "key found in environment or OS keyring (value never shown)".to_string(),
        None => "no key found. Set FUMBO_AI_API_KEY or store one in the OS keyring".to_string(),
    }
}

/// Send one chat prompt to the configured provider. The prompt must already
/// be redacted by the caller; this function never logs it.
pub async fn chat(config: &AiConfig, system: &str, user: &str) -> Result<String> {
    let key = resolve_key(config);
    chat_with_key(config, system, user, key.as_deref()).await
}

/// chat() with an explicit key, so tests can use local mock providers
/// without touching the environment or keyring.
pub async fn chat_with_key(
    config: &AiConfig,
    system: &str,
    user: &str,
    key: Option<&str>,
) -> Result<String> {
    if config.model.trim().is_empty() {
        return Err(anyhow!(
            "no AI model configured. Run: fumbo ai config --provider openai-compatible --model <model>"
        ));
    }
    let key = key.map(|k| k.to_string());
    let is_local = config.base_url.contains("localhost") || config.base_url.contains("127.0.0.1");
    if key.is_none() && !is_local {
        return Err(anyhow!(
            "no AI API key found. Set FUMBO_AI_API_KEY, or store a key in the OS keyring with: fumbo ai config --store-key-from-env"
        ));
    }
    let base = config.base_url.trim_end_matches('/');
    let (url, headers, body) = match config.provider.as_str() {
        "anthropic" => {
            let body = serde_json::json!({
                "model": config.model,
                "max_tokens": 2048,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            });
            let mut headers = vec![
                ("anthropic-version".to_string(), "2023-06-01".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ];
            if let Some(k) = &key {
                headers.push(("x-api-key".to_string(), k.clone()));
            }
            (format!("{base}/v1/messages"), headers, body)
        }
        "gemini" => {
            let body = serde_json::json!({
                "system_instruction": {"parts": [{"text": system}]},
                "contents": [{"parts": [{"text": user}]}],
            });
            let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
            if let Some(k) = &key {
                headers.push(("x-goog-api-key".to_string(), k.clone()));
            }
            (
                format!("{base}/v1beta/models/{}:generateContent", config.model),
                headers,
                body,
            )
        }
        _ => {
            // OpenAI-compatible: OpenAI, OpenRouter, Ollama, LM Studio, others.
            let body = serde_json::json!({
                "model": config.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            });
            let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
            if let Some(k) = &key {
                headers.push(("Authorization".to_string(), format!("Bearer {k}")));
            }
            (format!("{base}/chat/completions"), headers, body)
        }
    };

    let (scheme, host, port, path) = fumbo_core::parse_absolute_target(&url)
        .ok_or_else(|| anyhow!("invalid AI base URL: {}", config.base_url))?;
    let body_text = body.to_string();
    let mut raw = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in &headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str(&format!(
        "Content-Length: {}\r\n\r\n{}",
        body_text.len(),
        body_text
    ));
    let resp = client::send_raw(&scheme, &host, port, &raw, false).await?;
    let status = resp.status().unwrap_or(0);
    let text = resp.body_text();
    if status >= 400 {
        // Provider error bodies do not contain our key; still cap the length.
        let snippet: String = text.chars().take(500).collect();
        return Err(anyhow!("AI provider returned HTTP {status}: {snippet}"));
    }
    let value: serde_json::Value =
        serde_json::from_str(&text).context("parsing AI provider response")?;
    let content = match config.provider.as_str() {
        "anthropic" => value["content"][0]["text"].as_str().map(|s| s.to_string()),
        "gemini" => value["candidates"][0]["content"]["parts"][0]["text"]
            .as_str()
            .map(|s| s.to_string()),
        _ => value["choices"][0]["message"]["content"]
            .as_str()
            .map(|s| s.to_string()),
    };
    content.ok_or_else(|| anyhow!("AI provider response had no text content"))
}

pub const SYSTEM_PROMPT: &str = "You are a web application security testing assistant inside Fumbo, an intercepting proxy. \
The user is testing systems they own or are authorized to test. Be concrete and practical. \
Suggest specific next tests, payloads and checks. Never invent findings that the traffic does not support. \
Secrets in the traffic have been redacted before reaching you.";

pub fn explain_prompt(entry: &fumbo_core::HistoryEntry) -> String {
    let raw = format!(
        "{} {}\n{}\n\nResponse:\n{}\n{}",
        entry.method, entry.path, entry.req_head, entry.resp_head, entry.resp_body
    );
    format!(
        "Explain this HTTP exchange for a security tester. What does it do, what looks interesting or risky, and what should be tested next?\n\n{}",
        fumbo_core::redact_for_ai(&raw)
    )
}

pub fn suggest_prompt(entry: &fumbo_core::HistoryEntry) -> String {
    let raw = format!(
        "{} {}\n{}\n{}\n\nResponse:\n{}\n{}",
        entry.method, entry.path, entry.req_head, entry.req_body, entry.resp_head, entry.resp_body
    );
    format!(
        "Suggest the next security tests for this request, in priority order. For each: the bug class, the exact parameter or header to change, example payloads, and what response would confirm it. Only suggest tests against this host.\n\n{}",
        fumbo_core::redact_for_ai(&raw)
    )
}

pub fn triage_prompt(finding: &fumbo_core::findings::Finding) -> String {
    let raw = format!(
        "Check: {} ({})\nTitle: {}\nSeverity: {} confidence {}\nHost: {} path {} param {}\nCWE: {}\nEvidence: {}\nRemediation: {}",
        finding.check_id, finding.source, finding.title, finding.severity, finding.confidence,
        finding.host, finding.path, finding.param, finding.cwe, finding.evidence,
        finding.remediation
    );
    format!(
        "Triage this scanner finding for a security tester. Explain the bug in plain words, estimate false-positive likelihood and why, give exact manual confirmation steps, and suggest the fix. Do not invent evidence.\n\n{}",
        fumbo_core::redact_for_ai(&raw)
    )
}

pub fn sitemap_prompt(sitemap_json: &str) -> String {
    let truncated: String = sitemap_json.chars().take(12000).collect();
    format!(
        "This is a site map from a crawl: hosts, paths, methods, parameters, statuses. Suggest the highest-value security tests next, in priority order, naming exact paths and parameters and the bug class for each. Only suggest tests against in-scope hosts.\n\n{}",
        fumbo_core::redact_for_ai(&truncated)
    )
}

pub fn hunt_prompt(issues_json: &str, sitemap_json: &str) -> String {
    let issues: String = issues_json.chars().take(8000).collect();
    let sitemap: String = sitemap_json.chars().take(8000).collect();
    let raw = format!("Findings so far:\n{issues}\n\nSite map:\n{sitemap}");
    format!(
        "You are planning the next hunt. From these findings and this site map, suggest the highest-value next tests in priority order. For each: bug class, exact path and parameter or header, payload idea, what response confirms it, and which Fumbo check to run (xss, sqli, sqli-bool, sqli-time, ssti, cmdi, ssrf, xxe, cors, host-header, cache, upload, graphql, param-mine, idor). Suggestions only: a human approves before anything is sent. Only suggest tests against in-scope hosts.\n\n{}",
        fumbo_core::redact_for_ai(&raw)
    )
}
