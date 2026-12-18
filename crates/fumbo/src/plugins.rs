//! Plugin system. Two runtimes, one JSON protocol:
//!
//! 1. Subprocess plugins (default, any language): the manifest command
//!    reads one JSON object on stdin and writes one JSON object on
//!    stdout. Hooks:
//!    - passive: input {"hook":"passive","entry":{...history entry...}}
//!      output {"findings":[{"title":...,"severity":...,"evidence":...}]}
//!    - active: input {"hook":"active","url":...,"param":...,"original":...}
//!      output {"payload":"...","match_regex":"..."} and Fumbo itself
//!      sends baseline/control/probe under scope and budget, so a plugin
//!      can never send traffic on its own.
//!    - match-replace: input {"hook":"match-replace","target":"request",
//!      "part":"body","text":"..."} output {"text":"...changed..."}
//! 2. WASM plugins (cargo feature `wasm-plugins`, wasmi interpreter):
//!    the module exports `memory`, `alloc(len) -> ptr` and
//!    `fumbo_hook(ptr, len) -> i64` returning packed (ptr << 32) | len
//!    of a JSON response, same protocol as above. Sandboxed: no host
//!    imports are provided, so a WASM plugin cannot touch disk, network
//!    or environment.
//!
//! Plugins are local code the user chose to install; subprocess plugins
//! run with the user's privileges, exactly like Burp extensions do.
//! Only install plugins you trust. The registry is a plain JSON index
//! file (local or in a git repo), no central store account needed.

use crate::scanner::{fetch, ActiveOptions};
use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use fumbo_core::findings::NewFinding;
use fumbo_core::phase4::PluginManifest;
use fumbo_core::web::Url;
use fumbo_core::HistoryEntry;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

pub fn load_manifest(path: &Path) -> Result<(PluginManifest, PathBuf)> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading plugin manifest {}", path.display()))?;
    let manifest = fumbo_core::phase4::parse_plugin_manifest(&text)?;
    let dir = path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    Ok((manifest, dir))
}

/// Discover plugin manifests in a directory: each immediate subdirectory
/// with a plugin.json, plus plugin.json files directly inside.
pub fn discover_plugins(dir: &Path) -> Result<Vec<(PluginManifest, PathBuf)>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            let manifest = path.join("plugin.json");
            if manifest.exists() {
                candidates.push(manifest);
            }
        } else if path
            .file_name()
            .map(|n| n == "plugin.json")
            .unwrap_or(false)
        {
            candidates.push(path);
        }
    }
    candidates.sort();
    for candidate in candidates {
        if let Ok(loaded) = load_manifest(&candidate) {
            out.push(loaded);
        }
    }
    Ok(out)
}

/// Invoke one plugin hook with a JSON input, return its JSON output.
pub fn invoke_plugin(
    manifest: &PluginManifest,
    dir: &Path,
    input: &serde_json::Value,
) -> Result<serde_json::Value> {
    if let Some(wasm) = &manifest.wasm {
        return invoke_wasm(&dir.join(wasm), input);
    }
    if manifest.command.is_empty() {
        return Err(anyhow!("plugin {} has no command", manifest.name));
    }
    let mut command = Command::new(&manifest.command[0]);
    command
        .args(&manifest.command[1..])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("starting plugin {}", manifest.name))?;
    {
        let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("plugin stdin"))?;
        stdin.write_all(input.to_string().as_bytes())?;
        drop(stdin); // EOF so the plugin knows input is complete
    }
    // Simple timeout: poll try_wait for up to 10 seconds.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait()? {
            Some(_status) => break,
            None => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    return Err(anyhow!("plugin {} timed out after 10s", manifest.name));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(anyhow!(
            "plugin {} exited with {}: {}",
            manifest.name,
            output.status,
            String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(300)
                .collect::<String>()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(text.trim())
        .map_err(|e| anyhow!("plugin {} returned invalid JSON: {e}", manifest.name))
}

#[cfg(feature = "wasm-plugins")]
fn invoke_wasm(path: &Path, input: &serde_json::Value) -> Result<serde_json::Value> {
    use wasmi::{Engine, Linker, Module, Store, TypedFunc};
    let bytes =
        std::fs::read(path).with_context(|| format!("reading wasm plugin {}", path.display()))?;
    let engine = Engine::default();
    let module = Module::new(&engine, &bytes[..])
        .map_err(|e| anyhow!("invalid wasm module {}: {e}", path.display()))?;
    let mut store = Store::new(&engine, ());
    // No host imports: the plugin is fully sandboxed.
    let linker = Linker::<()>::new(&engine);
    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|e| anyhow!("instantiating wasm plugin: {e}"))?
        .start(&mut store)
        .map_err(|e| anyhow!("starting wasm plugin: {e}"))?;
    let memory = instance
        .get_memory(&store, "memory")
        .ok_or_else(|| anyhow!("wasm plugin must export memory"))?;
    let alloc: TypedFunc<i32, i32> = instance
        .get_typed_func(&store, "alloc")
        .map_err(|e| anyhow!("wasm plugin must export alloc(i32) -> i32: {e}"))?;
    let hook: TypedFunc<(i32, i32), i64> = instance
        .get_typed_func(&store, "fumbo_hook")
        .map_err(|e| anyhow!("wasm plugin must export fumbo_hook(i32, i32) -> i64: {e}"))?;
    let input_bytes = input.to_string().into_bytes();
    let ptr = alloc
        .call(&mut store, input_bytes.len() as i32)
        .map_err(|e| anyhow!("wasm alloc failed: {e}"))?;
    memory
        .write(&mut store, ptr as usize, &input_bytes)
        .map_err(|e| anyhow!("writing wasm memory: {e}"))?;
    let packed = hook
        .call(&mut store, (ptr, input_bytes.len() as i32))
        .map_err(|e| anyhow!("wasm fumbo_hook trapped: {e}"))?;
    let out_ptr = (packed >> 32) as usize;
    let out_len = (packed & 0xffff_ffff) as usize;
    let mut out = vec![0u8; out_len];
    memory
        .read(&store, out_ptr, &mut out)
        .map_err(|e| anyhow!("reading wasm output: {e}"))?;
    serde_json::from_slice(&out).map_err(|e| anyhow!("wasm plugin returned invalid JSON: {e}"))
}

#[cfg(not(feature = "wasm-plugins"))]
fn invoke_wasm(path: &Path, _input: &serde_json::Value) -> Result<serde_json::Value> {
    Err(anyhow!(
        "plugin {} is a WASM plugin; rebuild Fumbo with --features wasm-plugins to run it, or use a subprocess plugin",
        path.display()
    ))
}

fn findings_from_plugin(
    manifest: &PluginManifest,
    output: &serde_json::Value,
    entry: &HistoryEntry,
) -> Vec<NewFinding> {
    let mut out = Vec::new();
    if let Some(items) = output["findings"].as_array() {
        for item in items {
            let title = item["title"].as_str().unwrap_or("Plugin finding");
            out.push(NewFinding {
                check_id: format!(
                    "plugin-{}",
                    item["check_id"].as_str().unwrap_or(&manifest.name)
                ),
                title: title.to_string(),
                severity: item["severity"].as_str().unwrap_or("medium").to_string(),
                confidence: item["confidence"]
                    .as_str()
                    .unwrap_or("tentative")
                    .to_string(),
                host: entry.host.clone(),
                path: entry
                    .path
                    .split('?')
                    .next()
                    .unwrap_or(&entry.path)
                    .to_string(),
                param: item["param"].as_str().unwrap_or("").to_string(),
                evidence: format!(
                    "plugin {}: {}",
                    manifest.name,
                    item["evidence"].as_str().unwrap_or("")
                ),
                cwe: item["cwe"].as_str().unwrap_or("").to_string(),
                remediation: item["remediation"].as_str().unwrap_or("").to_string(),
                history_id: entry.id,
                source: "plugin".into(),
            });
        }
    }
    out
}

/// Run a plugin's passive hook over history entries. Sends nothing.
pub fn run_plugin_passive(
    state: &Arc<AppState>,
    manifest: &PluginManifest,
    dir: &Path,
    limit: i64,
) -> Result<Vec<NewFinding>> {
    if !manifest.hooks.iter().any(|h| h == "passive") {
        return Err(anyhow!("plugin {} has no passive hook", manifest.name));
    }
    let entries = state
        .store
        .lock()
        .unwrap()
        .history(&fumbo_core::HistoryFilter {
            limit: Some(limit),
            ..Default::default()
        })?;
    let mut findings = Vec::new();
    for entry in &entries {
        let input = serde_json::json!({
            "hook": "passive",
            "entry": {
                "id": entry.id, "method": entry.method, "scheme": entry.scheme,
                "host": entry.host, "port": entry.port, "path": entry.path,
                "status": entry.status, "req_head": entry.req_head,
                "req_body": entry.req_body, "resp_head": entry.resp_head,
                "resp_body": entry.resp_body,
            }
        });
        let output = invoke_plugin(manifest, dir, &input)?;
        for finding in findings_from_plugin(manifest, &output, entry) {
            state.store.lock().unwrap().upsert_finding(&finding)?;
            findings.push(finding);
        }
    }
    Ok(findings)
}

/// Run a plugin's active hook: the plugin proposes a payload and a
/// match regex; Fumbo sends baseline/control/probe under scope and
/// budget and only reports when the probe matches and control does not.
pub async fn run_plugin_active(
    state: &Arc<AppState>,
    manifest: &PluginManifest,
    dir: &Path,
    url_text: &str,
    param: &str,
    options: &ActiveOptions,
) -> Result<(usize, Option<NewFinding>)> {
    if !manifest.hooks.iter().any(|h| h == "active") {
        return Err(anyhow!("plugin {} has no active hook", manifest.name));
    }
    if options.budget < 3 {
        return Err(anyhow!("plugin active check needs a budget of at least 3"));
    }
    let url = Url::parse(url_text)?;
    state.scope().check_active(&url.host)?;
    let original = url
        .query_params()
        .into_iter()
        .find(|(k, _)| k == param)
        .map(|(_, v)| v)
        .unwrap_or_default();
    let input = serde_json::json!({
        "hook": "active", "url": url_text, "param": param, "original": original,
    });
    let output = invoke_plugin(manifest, dir, &input)?;
    let payload = output["payload"]
        .as_str()
        .ok_or_else(|| anyhow!("plugin {} active hook returned no payload", manifest.name))?
        .to_string();
    let match_regex = output["match_regex"].as_str().unwrap_or("").to_string();
    let re = regex::Regex::new(&match_regex)
        .map_err(|e| anyhow!("plugin {} returned invalid match_regex: {e}", manifest.name))?;
    let baseline = fetch(state, "GET", &url, None, None, "plugin-active", 0).await?;
    let control = fetch(
        state,
        "GET",
        &url.with_query_param(param, "fumbo-plugin-control"),
        None,
        None,
        "plugin-active",
        0,
    )
    .await?;
    let probe = fetch(
        state,
        "GET",
        &url.with_query_param(param, &payload),
        None,
        None,
        "plugin-active",
        0,
    )
    .await?;
    let finding = if re.is_match(&probe.body)
        && !re.is_match(&control.body)
        && !re.is_match(&baseline.body)
    {
        let finding = NewFinding {
            check_id: format!("plugin-{}", manifest.name),
            title: output["title"]
                .as_str()
                .unwrap_or("Plugin active finding")
                .to_string(),
            severity: output["severity"].as_str().unwrap_or("medium").to_string(),
            confidence: "firm".into(),
            host: url.host.clone(),
            path: url.path.clone(),
            param: param.to_string(),
            evidence: format!(
                "plugin {} payload matched /{}/ in probe only (baseline #{}, control #{}, probe #{})",
                manifest.name, match_regex, baseline.history_id, control.history_id, probe.history_id
            ),
            cwe: output["cwe"].as_str().unwrap_or("").to_string(),
            remediation: output["remediation"].as_str().unwrap_or("").to_string(),
            history_id: probe.history_id,
            source: "plugin".into(),
        };
        state.store.lock().unwrap().upsert_finding(&finding)?;
        Some(finding)
    } else {
        None
    };
    Ok((3, finding))
}

/// Run a plugin's match-replace hook over one text.
pub fn run_plugin_match_replace(
    manifest: &PluginManifest,
    dir: &Path,
    target: &str,
    part: &str,
    text: &str,
) -> Result<String> {
    if !manifest.hooks.iter().any(|h| h == "match-replace") {
        return Err(anyhow!(
            "plugin {} has no match-replace hook",
            manifest.name
        ));
    }
    let input = serde_json::json!({
        "hook": "match-replace", "target": target, "part": part, "text": text,
    });
    let output = invoke_plugin(manifest, dir, &input)?;
    Ok(output["text"].as_str().unwrap_or(text).to_string())
}
