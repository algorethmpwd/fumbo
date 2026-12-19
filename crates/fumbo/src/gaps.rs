//! v0.6 Burp-gap slices: plugin store, OAST deploy, browser launcher,
//! upstream proxy, inspector editor, project export/import, update
//! check, profile/schedule runners, analysis and Academy helpers.

use crate::scanner::{self, ActiveOptions, CrawlOptions};
use crate::state::AppState;
use anyhow::{anyhow, Context, Result};
use fumbo_core::v06::{self, RegistryEntry};
use fumbo_core::{HistoryFilter, Store};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

// ------------------------------------------------------------ plugin store

fn safe_plugin_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(anyhow!("unsafe plugin name {name}"));
    }
    Ok(())
}

pub fn collect_bundle_files(dir: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    fn walk(base: &Path, dir: &Path, files: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                if path
                    .file_name()
                    .map(|n| n == ".git" || n == "target")
                    .unwrap_or(false)
                {
                    continue;
                }
                walk(base, &path, files)?;
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                // Skip built wasm binaries: hash covers source + manifest.
                if rel.ends_with(".wasm") {
                    continue;
                }
                files.push((rel, std::fs::read(&path)?));
            }
        }
        Ok(())
    }
    walk(dir, dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

pub fn bundle_hash_dir(dir: &Path) -> Result<String> {
    Ok(v06::bundle_hash(&collect_bundle_files(dir)?))
}

fn copy_dir(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git" || name == "target" {
            continue;
        }
        let target = dst.join(&name);
        if path.is_dir() {
            copy_dir(&path, &target)?;
        } else if path.is_file() {
            std::fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct PluginInstall {
    pub name: String,
    pub version: String,
    pub installed_to: String,
    pub sha256: String,
    pub checksum_verified: bool,
    pub warning: String,
}

/// Install a plugin from a registry entry (local path or git URL) into
/// `plugins_dir/<name>`. When the registry pins a sha256, the bundle
/// must match or the install is refused and removed. Subprocess
/// plugins are trusted local code; the warning says so plainly.
pub fn plugin_install(entry: &RegistryEntry, plugins_dir: &Path) -> Result<PluginInstall> {
    safe_plugin_name(&entry.name)?;
    std::fs::create_dir_all(plugins_dir)?;
    let dest = plugins_dir.join(&entry.name);
    if dest.exists() {
        std::fs::remove_dir_all(&dest)?;
    }
    let source = entry.source.trim();
    if source.starts_with("https://") || source.starts_with("http://") || source.ends_with(".git") {
        let status = std::process::Command::new("git")
            .args(["clone", "--depth", "1", source])
            .arg(&dest)
            .status()
            .map_err(|e| anyhow!("git clone needs git on PATH: {e}"))?;
        if !status.success() {
            let _ = std::fs::remove_dir_all(&dest);
            return Err(anyhow!("git clone of {source} failed"));
        }
        let _ = std::fs::remove_dir_all(dest.join(".git"));
    } else {
        let src = Path::new(source);
        if !src.is_dir() {
            return Err(anyhow!(
                "plugin source {source} is not a directory or git URL"
            ));
        }
        copy_dir(src, &dest)?;
    }
    if !dest.join("plugin.json").exists() {
        let _ = std::fs::remove_dir_all(&dest);
        return Err(anyhow!(
            "installed plugin {} has no plugin.json",
            entry.name
        ));
    }
    let hash = bundle_hash_dir(&dest)?;
    let verified = !entry.sha256.is_empty();
    if verified && !hash.eq_ignore_ascii_case(&entry.sha256) {
        let _ = std::fs::remove_dir_all(&dest);
        return Err(anyhow!(
            "checksum mismatch for {}: registry pins {}, bundle hashes {}. Refusing install.",
            entry.name,
            entry.sha256,
            hash
        ));
    }
    Ok(PluginInstall {
        name: entry.name.clone(),
        version: entry.version.clone(),
        installed_to: dest.display().to_string(),
        sha256: hash,
        checksum_verified: verified,
        warning: "Subprocess plugins run with your privileges. Only install plugins you trust."
            .to_string(),
    })
}

pub fn plugin_remove(name: &str, plugins_dir: &Path) -> Result<()> {
    safe_plugin_name(name)?;
    let dest = plugins_dir.join(name);
    if !dest.exists() {
        return Err(anyhow!(
            "plugin {name} is not installed in {}",
            plugins_dir.display()
        ));
    }
    std::fs::remove_dir_all(&dest)?;
    Ok(())
}

pub fn plugin_verify(name: &str, plugins_dir: &Path, expected_sha256: &str) -> Result<bool> {
    safe_plugin_name(name)?;
    let dest = plugins_dir.join(name);
    if !dest.is_dir() {
        return Err(anyhow!("plugin {name} is not installed"));
    }
    Ok(bundle_hash_dir(&dest)?.eq_ignore_ascii_case(expected_sha256.trim()))
}

pub fn load_registry(path: &Path) -> Result<v06::Registry> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading registry {}", path.display()))?;
    // Signed registry: a sibling registry.json.sig must verify against
    // the maintainer key baked into the binary. Tampered = refused.
    let sig_path = path.with_extension("json.sig");
    if sig_path.exists() {
        let sig = std::fs::read_to_string(&sig_path)?;
        if !crate::v07::verify_registry_signature(&bytes, &sig, crate::v07::REGISTRY_PUBKEY_HEX)? {
            return Err(anyhow!("registry signature verification FAILED for {} - refusing to install from a tampered registry", path.display()));
        }
    }
    v06::parse_registry(&String::from_utf8_lossy(&bytes))
}

/// Update check for installed plugins against a (signed) registry.
pub fn plugin_updates(registry: &v06::Registry, plugins_dir: &Path) -> Vec<serde_json::Value> {
    registry
        .plugins
        .iter()
        .filter_map(|e| {
            let installed = plugins_dir.join(&e.name).join("plugin.json");
            let text = std::fs::read_to_string(installed).ok()?;
            let v: serde_json::Value = serde_json::from_str(&text).ok()?;
            let cur = v["version"].as_str().unwrap_or("");
            if cur != e.version {
                Some(serde_json::json!({"name": e.name, "installed": cur, "available": e.version}))
            } else {
                None
            }
        })
        .collect()
}

// ------------------------------------------------------------ OAST deploy

pub fn oast_deploy_files(domain: &str) -> Vec<(String, String)> {
    let domain = if domain.is_empty() {
        "oast.example.com"
    } else {
        domain
    };
    vec![
        ("Dockerfile".into(), format!(
            "# Fumbo OAST self-host. Build from the fumbo repo root:\n\
             #   docker build -f deploy/oast/Dockerfile -t fumbo-oast .\n\
             FROM rust:1 AS build\nWORKDIR /src\nCOPY . .\nRUN cargo build --release\n\
             FROM debian:bookworm-slim\nCOPY --from=build /src/target/release/fumbo /usr/local/bin/fumbo\n\
             VOLUME /data\nEXPOSE 80 53/udp 25\n\
             # Set FUMBO_OAST_AUTH_TOKEN in the environment. It protects the\n\
             # management endpoints (mint token, list interactions).\n\
             ENTRYPOINT [\"fumbo\", \"--project\", \"/data/oast.fumbo\", \"oast\", \"serve\", \
             \"--http-addr\", \"0.0.0.0:80\", \"--dns-addr\", \"0.0.0.0:53\", \
             \"--smtp-addr\", \"0.0.0.0:25\", \"--domain\", \"{domain}\"]\n"
        )),
        ("docker-compose.yml".into(), format!(
            "services:\n  fumbo-oast:\n    build:\n      context: ../..\n      dockerfile: deploy/oast/Dockerfile\n    ports:\n      - \"80:80\"\n      - \"53:53/udp\"\n      - \"25:25\"\n    environment:\n      # Change this. Anyone with it can mint tokens and read callbacks.\n      FUMBO_OAST_AUTH_TOKEN: \"change-me-long-random\"\n    volumes:\n      - oast-data:/data\n    restart: unless-stopped\nvolumes:\n  oast-data:\n# Domain: {domain}\n"
        )),
        ("fumbo-oast.service".into(), format!(
            "[Unit]\nDescription=Fumbo OAST (self-hosted Collaborator equivalent)\nAfter=network.target\n\n\
             [Service]\n# Create /etc/fumbo-oast.env with FUMBO_OAST_AUTH_TOKEN=...\n\
             EnvironmentFile=/etc/fumbo-oast.env\n\
             ExecStart=/usr/local/bin/fumbo --project /var/lib/fumbo/oast.fumbo oast serve \
             --http-addr 0.0.0.0:80 --dns-addr 0.0.0.0:53 --smtp-addr 0.0.0.0:25 --domain {domain}\n\
             Restart=on-failure\n# Binding 80/53/25 needs root or CAP_NET_BIND_SERVICE:\n\
             AmbientCapabilities=CAP_NET_BIND_SERVICE\nDynamicUser=yes\nStateDirectory=fumbo\n\n\
             [Install]\nWantedBy=multi-user.target\n"
        )),
        ("install.sh".into(), format!(
            "#!/bin/sh\n# Fumbo OAST one-click self-host on a Debian/Ubuntu VPS you own.\n\
             # You still need: a VPS and a domain. Fumbo runs no public infra.\nset -eu\n\
             DOMAIN=\"${{1:-{domain}}}\"\n\
             if [ -z \"${{FUMBO_OAST_AUTH_TOKEN:-}}\" ]; then\n  echo \"Set FUMBO_OAST_AUTH_TOKEN first (long random value).\"; exit 1\nfi\n\
             sudo install -m 755 ./fumbo /usr/local/bin/fumbo\n\
             sudo mkdir -p /var/lib/fumbo\n\
             echo \"FUMBO_OAST_AUTH_TOKEN=$FUMBO_OAST_AUTH_TOKEN\" | sudo tee /etc/fumbo-oast.env >/dev/null\n\
             sudo chmod 600 /etc/fumbo-oast.env\n\
             sudo cp fumbo-oast.service /etc/systemd/system/fumbo-oast.service\n\
             sudo systemctl daemon-reload\nsudo systemctl enable --now fumbo-oast\n\
             echo \"OAST up for $DOMAIN. Delegate DNS as README.md describes.\"\n"
        )),
        ("Caddyfile".into(), format!(
            "# Optional HTTPS callbacks + management TLS via free Lets Encrypt.\n\
             # Point {domain} A record at this VPS first, then: caddy run\n\
             {domain} {{\n    reverse_proxy 127.0.0.1:18080\n}}\n\
             # Keep the OAST HTTP listener on 127.0.0.1:18080 when Caddy fronts it;\n\
             # DNS (53/udp) and SMTP (25) still bind directly.\n"
        )),
        ("DNS-CHECKLIST.md".into(), format!(
            "# DNS checklist for {domain}\n\n\
             - [ ] {domain}. NS ns1.{domain}.\n\
             - [ ] ns1.{domain}. A <vps-ip>\n\
             - [ ] {domain}. A <vps-ip>\n\
             - [ ] *.{domain}. A <vps-ip>\n\
             - [ ] {domain}. MX 10 mail.{domain}.\n\
             - [ ] mail.{domain}. A <vps-ip>\n\
             - [ ] Firewall: 80/tcp 443/tcp 53/udp 25/tcp open\n\
             - [ ] FUMBO_OAST_AUTH_TOKEN set (long random)\n\
             - [ ] Verify: fumbo oast doctor --domain {domain} --dns <vps-ip>:53\n"
        )),
        ("README.md".into(), format!(
            "# Self-hosted Fumbo OAST (Collaborator equivalent)\n\n\
             Fumbo runs no public Collaborator infrastructure. This bundle\n\
             puts the OAST server on a VPS and domain **you** own. That is\n\
             the honest deal: free software, your small server.\n\n\
             ## DNS you must set at your registrar\n\n\
             - `A` record: `{domain}` -> your VPS IP (HTTP callbacks, port 80)\n\
             - `NS` delegation: `ns.{domain}` -> your VPS, and delegate\n  \
             `{domain}` to `ns.{domain}` so DNS callbacks (UDP 53) reach Fumbo\n\
             - `MX` record: `{domain}` -> `{domain}` (SMTP callbacks, port 25)\n\n\
             ## Firewall\n\nOpen 80/tcp, 53/udp and 25/tcp. Nothing else.\n\n\
             ## Auth\n\nSet `FUMBO_OAST_AUTH_TOKEN` (long random). Management\n\
             endpoints require it: `POST /__fumbo/token` mints a callback\n\
             token, `GET /__fumbo/interactions` lists callbacks. Send it as\n\
             `Authorization: Bearer <redacted>`. Callback URLs themselves stay\n\
             open, because targets must reach them; only known token shapes\n\
             are recorded.\n\n\
             ## Run\n\nDocker: `docker compose up -d` in this folder (builds\n\
             from the repo). Or systemd: build fumbo, copy the binary next\n\
             to install.sh, set the token env var, run `./install.sh {domain}`.\n\n\
             ## HTTPS\n\nCallbacks are plain HTTP/DNS/SMTP by design (that is how\n\
             blind SSRF/XXE probes call back). Put a reverse proxy with a\n\
             free certificate in front only if you also want HTTPS callbacks;\n\
             the management endpoints should stay token-protected either way.\n"
        )),
    ]
}

pub fn oast_deploy_write(out_dir: &Path, domain: &str) -> Result<Vec<String>> {
    std::fs::create_dir_all(out_dir)?;
    let mut written = Vec::new();
    for (name, content) in oast_deploy_files(domain) {
        let path = out_dir.join(&name);
        std::fs::write(&path, content)?;
        written.push(path.display().to_string());
    }
    Ok(written)
}

// ------------------------------------------------------------ browser launcher

#[derive(Clone, Debug, Serialize)]
pub struct BrowserLaunch {
    pub browser: String,
    pub profile_dir: String,
    pub args: Vec<String>,
    pub note: String,
}

/// Detect Chrome/Chromium/Edge. Reuses the CDP finder, then Edge paths.
pub fn find_browser() -> Option<PathBuf> {
    if let Some(path) = crate::cdp::find_chrome() {
        return Some(path);
    }
    let candidates = [
        "/usr/bin/microsoft-edge",
        "/usr/bin/microsoft-edge-stable",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    ];
    for candidate in candidates {
        let path = PathBuf::from(candidate);
        if path.exists() {
            return Some(path);
        }
    }
    for name in ["microsoft-edge", "msedge", "brave-browser", "brave"] {
        if let Some(path) = which(name) {
            return Some(path);
        }
    }
    None
}

fn which(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        let exe = dir.join(format!("{name}.exe"));
        if exe.is_file() {
            return Some(exe);
        }
    }
    None
}

/// Build the launch command: isolated profile, proxy preconfigured.
/// CA trust is NOT silently weakened: --insecure-lab adds
/// --ignore-certificate-errors with a loud note; otherwise the user
/// trusts the Fumbo CA in the isolated profile once (or the OS store).
pub fn browser_launch_command(
    browser: &Path,
    url: &str,
    proxy_addr: &str,
    profile_dir: &Path,
    insecure_lab: bool,
) -> BrowserLaunch {
    let mut args = vec![
        format!("--user-data-dir={}", profile_dir.display()),
        format!("--proxy-server={proxy_addr}"),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
    ];
    if insecure_lab {
        args.push("--ignore-certificate-errors".to_string());
    }
    // DOM Invader extension, when the extension folder is present next
    // to the working directory or pointed to by FUMBO_EXTENSION_DIR.
    let ext_dir = std::env::var("FUMBO_EXTENSION_DIR").unwrap_or_else(|_| "extension".into());
    if std::path::Path::new(&ext_dir)
        .join("manifest.json")
        .exists()
    {
        args.push(format!("--load-extension={ext_dir}"));
    }
    args.push(url.to_string());
    BrowserLaunch {
        browser: browser.display().to_string(),
        profile_dir: profile_dir.display().to_string(),
        args,
        note: if insecure_lab {
            "LAB ONLY: certificate errors are ignored in this isolated profile. Never browse real accounts like this.".into()
        } else {
            "Trust the Fumbo CA in this isolated profile (Settings, Privacy, Certificates) or your OS store, then HTTPS interception works. The profile is separate from your normal browser.".into()
        },
    }
}

pub fn launch_browser(url: &str, proxy_addr: &str, insecure_lab: bool) -> Result<BrowserLaunch> {
    let browser = find_browser().ok_or_else(|| {
        anyhow!("no Chrome/Chromium/Edge found. Install Chromium (free) or set FUMBO_CHROME. Fumbo never downloads a browser.")
    })?;
    let profile = std::env::temp_dir().join(format!("fumbo-browser-{}", std::process::id()));
    std::fs::create_dir_all(&profile)?;
    let launch = browser_launch_command(&browser, url, proxy_addr, &profile, insecure_lab);
    std::process::Command::new(&browser)
        .args(&launch.args)
        .spawn()
        .with_context(|| format!("launching {}", browser.display()))?;
    Ok(launch)
}

// ------------------------------------------------------------ inspector editor

/// Edit query/form/JSON params of a captured request and return the
/// modified raw request. Other params and headers are preserved.
pub fn inspect_edit_raw(
    entry: &fumbo_core::HistoryEntry,
    edits: &[(String, String)],
    header_edits: &[(String, String)],
) -> Result<String> {
    let raw = if entry.req_head.ends_with("\r\n\r\n") || entry.req_head.ends_with("\n\n") {
        format!("{}{}", entry.req_head, entry.req_body)
    } else if entry.req_head.ends_with("\r\n") {
        format!("{}\r\n{}", entry.req_head, entry.req_body)
    } else {
        format!("{}\r\n\r\n{}", entry.req_head, entry.req_body)
    };
    let mut msg = fumbo_core::parse_raw_message(raw.as_bytes())?;
    // Query params.
    let target = msg.target().to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (
                fumbo_core::decoder("url-decode", k).unwrap_or_else(|_| k.to_string()),
                fumbo_core::decoder("url-decode", v).unwrap_or_else(|_| v.to_string()),
            )
        })
        .collect();
    let content_type = msg.header("content-type").unwrap_or("").to_lowercase();
    let mut form_pairs: Vec<(String, String)> = Vec::new();
    let mut json_body: Option<serde_json::Value> = None;
    if content_type.contains("application/x-www-form-urlencoded") {
        form_pairs = String::from_utf8_lossy(&msg.body)
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (
                    fumbo_core::decoder("url-decode", k).unwrap_or_else(|_| k.to_string()),
                    fumbo_core::decoder("url-decode", v).unwrap_or_else(|_| v.to_string()),
                )
            })
            .collect();
    } else if content_type.contains("json") {
        json_body = serde_json::from_slice(&msg.body).ok();
    }
    for (name, value) in edits {
        let mut applied = false;
        for pair in pairs.iter_mut() {
            if pair.0 == *name {
                pair.1 = value.clone();
                applied = true;
            }
        }
        for pair in form_pairs.iter_mut() {
            if pair.0 == *name {
                pair.1 = value.clone();
                applied = true;
            }
        }
        if let Some(json) = json_body.as_mut() {
            if let Some(obj) = json.as_object_mut() {
                if obj.contains_key(name) {
                    obj.insert(
                        name.clone(),
                        serde_json::from_str(value)
                            .unwrap_or_else(|_| serde_json::Value::String(value.clone())),
                    );
                    applied = true;
                }
            }
        }
        if !applied {
            // New param: query by default.
            pairs.push((name.clone(), value.clone()));
        }
    }
    let encode = |pairs: &[(String, String)]| -> String {
        pairs
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    fumbo_core::decoder("url-encode", k).unwrap_or_else(|_| k.clone()),
                    fumbo_core::decoder("url-encode", v).unwrap_or_else(|_| v.clone())
                )
            })
            .collect::<Vec<_>>()
            .join("&")
    };
    let new_target = if pairs.is_empty() {
        path
    } else {
        format!("{path}?{}", encode(&pairs))
    };
    msg.start_line = format!("{} {} HTTP/1.1", msg.method(), new_target);
    if !form_pairs.is_empty() {
        msg.body = encode(&form_pairs).into_bytes();
    } else if let Some(json) = json_body {
        msg.body = serde_json::to_vec(&json)?;
    }
    for (name, value) in header_edits {
        msg.set_header(name, value);
    }
    msg.set_header("Content-Length", &msg.body.len().to_string());
    Ok(String::from_utf8_lossy(&msg.to_bytes()).into_owned())
}

// ------------------------------------------------------------ project export/import

#[derive(Clone, Debug, Serialize)]
pub struct MergeOutcome {
    pub findings_added: usize,
    pub findings_merged: usize,
    pub comments_added: usize,
    pub endpoints_added: usize,
}

pub fn project_export(store: &Store, include_history: bool) -> Result<serde_json::Value> {
    let findings = store.findings(None, None, 100_000)?;
    let comments = store.comments(None)?;
    let endpoints = store.endpoints(None)?;
    let history = if include_history {
        store.history(&HistoryFilter {
            limit: Some(100_000),
            ..Default::default()
        })?
    } else {
        Vec::new()
    };
    Ok(serde_json::json!({
        "fumbo_project_export": 1,
        "exported_at": fumbo_core::now_secs(),
        "findings": findings,
        "comments": comments,
        "endpoints": endpoints,
        "history": history,
        "note": "History may contain cookies and tokens. Share only with your team.",
    }))
}

/// Merge an exported project: findings dedup by check/host/path/param
/// (existing local finding wins, count grows), comments append to the
/// matched finding, endpoints upsert. Local marks are never removed.
pub fn project_import_merge(store: &Store, bundle: &serde_json::Value) -> Result<MergeOutcome> {
    if bundle["fumbo_project_export"].as_i64() != Some(1) {
        return Err(anyhow!(
            "not a Fumbo project export (missing fumbo_project_export=1)"
        ));
    }
    let mut outcome = MergeOutcome {
        findings_added: 0,
        findings_merged: 0,
        comments_added: 0,
        endpoints_added: 0,
    };
    let mut id_map: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
    if let Some(findings) = bundle["findings"].as_array() {
        for item in findings {
            let finding: fumbo_core::findings::Finding = match serde_json::from_value(item.clone())
            {
                Ok(f) => f,
                Err(_) => continue,
            };
            let new = fumbo_core::findings::NewFinding {
                check_id: finding.check_id.clone(),
                title: finding.title.clone(),
                severity: finding.severity.clone(),
                confidence: finding.confidence.clone(),
                host: finding.host.clone(),
                path: finding.path.clone(),
                param: finding.param.clone(),
                evidence: finding.evidence.clone(),
                cwe: finding.cwe.clone(),
                remediation: finding.remediation.clone(),
                history_id: 0,
                source: format!("import:{}", finding.source),
            };
            let (id, inserted) = store.upsert_finding(&new)?;
            id_map.insert(finding.id, id);
            if inserted {
                outcome.findings_added += 1;
            } else {
                outcome.findings_merged += 1;
            }
        }
    }
    if let Some(comments) = bundle["comments"].as_array() {
        for item in comments {
            let old_id = item["finding_id"].as_i64().unwrap_or(0);
            if let Some(new_id) = id_map.get(&old_id) {
                let author = item["author"].as_str().unwrap_or("import");
                let body = item["body"].as_str().unwrap_or("");
                let assignee = item["assignee"].as_str().unwrap_or("");
                if !body.is_empty() && store.comment_add(*new_id, author, body, assignee).is_ok() {
                    outcome.comments_added += 1;
                }
            }
        }
    }
    if let Some(endpoints) = bundle["endpoints"].as_array() {
        for item in endpoints {
            let scheme = item["scheme"].as_str().unwrap_or("https");
            let host = item["host"].as_str().unwrap_or("");
            let port = item["port"].as_u64().unwrap_or(443) as u16;
            let path = item["path"].as_str().unwrap_or("/");
            let method = item["method"].as_str().unwrap_or("GET");
            let params: Vec<String> = item["params"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let status = item["status"].as_u64().map(|s| s as u16);
            if !host.is_empty()
                && store
                    .upsert_endpoint(
                        scheme, host, port, path, method, &params, status, false, "import",
                    )
                    .is_ok()
            {
                outcome.endpoints_added += 1;
            }
        }
    }
    Ok(outcome)
}

// ------------------------------------------------------------ profiles and schedules

#[derive(Clone, Debug, Serialize)]
pub struct ProfileRunOutcome {
    pub profile: String,
    pub seed: String,
    pub crawled: usize,
    pub passive_findings: usize,
    pub active_sent: usize,
    pub active_findings: usize,
}

pub async fn run_profile(
    state: &Arc<AppState>,
    profile_name: &str,
    seed: &str,
) -> Result<ProfileRunOutcome> {
    Box::pin(run_profile_inner(state, profile_name, seed)).await
}

async fn run_profile_inner(
    state: &Arc<AppState>,
    profile_name: &str,
    seed: &str,
) -> Result<ProfileRunOutcome> {
    let profile = state.store.lock().unwrap().profile(profile_name)?;
    let crawl = scanner::crawl(
        state,
        &CrawlOptions {
            seeds: vec![seed.to_string()],
            max_depth: profile.depth,
            max_pages: profile.max_pages,
            concurrency: 5,
            ignore_robots: false,
            delay_ms: profile.delay_ms,
        },
    )
    .await?;
    let passive = scanner::run_passive(state, 5000)?;
    let (active_sent, active_findings) = if profile.checks.is_empty() || profile.budget == 0 {
        (0, 0)
    } else {
        let outcome = scanner::run_active(
            state,
            &ActiveOptions {
                urls: Vec::new(),
                checks: profile.checks.clone(),
                budget: profile.budget,
                delay_ms: profile.delay_ms,
                param: None,
                oast_base: None,
            },
        )
        .await?;
        (outcome.requests_sent, outcome.findings.len())
    };
    Ok(ProfileRunOutcome {
        profile: profile.name,
        seed: seed.to_string(),
        crawled: crawl.fetched,
        passive_findings: passive.new_findings,
        active_sent,
        active_findings,
    })
}

pub async fn run_due_schedules(state: &Arc<AppState>) -> Result<Vec<ProfileRunOutcome>> {
    let due = state
        .store
        .lock()
        .unwrap()
        .schedule_due(fumbo_core::now_secs())?;
    let mut outcomes = Vec::new();
    for schedule in due {
        // Enabled schedule plus stored profile budget/scope is the
        // user approval. Mark first so a crash does not loop forever.
        let _ = state.store.lock().unwrap().schedule_mark_run(schedule.id);
        match run_profile(state, &schedule.profile, &schedule.seed).await {
            Ok(outcome) => outcomes.push(outcome),
            Err(e) => eprintln!("schedule {} ({}) failed: {e:#}", schedule.id, schedule.name),
        }
    }
    Ok(outcomes)
}

/// Background scheduler inside serve: checks every minute.
pub fn spawn_scheduler(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            if let Err(e) = run_due_schedules(&state).await {
                eprintln!("scheduler error: {e:#}");
            }
        }
    });
}

// ------------------------------------------------------------ update check

/// Update feed: explicit argument, else FUMBO_UPDATE_FEED, else the
/// GitHub releases API for the repo. A feed URL may point at a public
/// website mirror (for example https://algorethmpwd.github.io/fumbo/
/// releases/latest.json) with the same JSON shape as GitHub releases.
pub fn update_feed_url(repo: &str, feed: &str) -> String {
    if !feed.is_empty() {
        return feed.to_string();
    }
    if let Ok(env_feed) = std::env::var("FUMBO_UPDATE_FEED") {
        if !env_feed.trim().is_empty() {
            return env_feed.trim().to_string();
        }
    }
    // Default: the public website feed, so anyone can update without a
    // token while the code repo stays private. Naming a repo switches
    // to that repo's GitHub releases API (token via env if private).
    if repo.is_empty() || repo == "algorethmpwd/fumbo" {
        return "https://github.com/algorethmpwd/fumbo/releases/latest/download/latest.json"
            .to_string();
    }
    format!("https://api.github.com/repos/{repo}/releases/latest")
}

fn github_token() -> Option<String> {
    for key in ["FUMBO_GITHUB_TOKEN", "GITHUB_TOKEN"] {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// GET a URL (http or https), following up to 5 redirects. Sends the
/// GitHub token only to api.github.com / github.com hosts, so a private
/// code repo release can be read by its owner and the token never leaks
/// to a mirror or CDN redirect target.
pub async fn http_get(url: &str) -> Result<(u16, Vec<u8>)> {
    let mut current = url.to_string();
    for _ in 0..6 {
        let (scheme, host, port, path) = fumbo_core::parse_absolute_target(&current)
            .ok_or_else(|| anyhow!("not an absolute URL: {current}"))?;
        if scheme != "http" && scheme != "https" {
            return Err(anyhow!("unsupported update URL scheme {scheme}"));
        }
        let mut raw = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Fumbo/{}\r\nAccept: application/vnd.github+json, application/octet-stream\r\nConnection: close\r\n",
            env!("CARGO_PKG_VERSION")
        );
        if host == "api.github.com" || host == "github.com" {
            if let Some(token) = github_token() {
                raw.push_str(&format!("Authorization: Bearer {token}\r\n"));
            }
        }
        raw.push_str("\r\n");
        let resp = crate::client::send_raw(&scheme, &host, port, &raw, false).await?;
        let status = resp.status().unwrap_or(0);
        if [301, 302, 303, 307, 308].contains(&status) {
            if let Some(loc) = resp.header("location") {
                current = if loc.starts_with("http://") || loc.starts_with("https://") {
                    loc.to_string()
                } else {
                    format!("{scheme}://{host}:{port}{loc}")
                };
                continue;
            }
        }
        return Ok((status, resp.body.clone()));
    }
    Err(anyhow!("too many redirects fetching {url}"))
}

/// Opt-in update check. Only called when the user asks (CLI/API/UI
/// button). Never silent, never installs by itself.
pub async fn update_check(repo: &str) -> Result<v06::UpdateInfo> {
    update_check_feed(repo, "").await
}

pub async fn update_check_feed(repo: &str, feed: &str) -> Result<v06::UpdateInfo> {
    let url = update_feed_url(repo, feed);
    let (status, body) = http_get(&url).await?;
    if status != 200 {
        let hint = if url.contains("api.github.com") && github_token().is_none() {
            " The code repo is private: set FUMBO_GITHUB_TOKEN, or set FUMBO_UPDATE_FEED to the public website feed."
        } else {
            ""
        };
        return Err(anyhow!("update check returned {status} from {url}.{hint}"));
    }
    v06::parse_github_release(&String::from_utf8_lossy(&body), env!("CARGO_PKG_VERSION"))
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateInstallOutcome {
    pub latest: String,
    pub installer_name: String,
    pub saved_to: String,
    pub sha256: String,
    pub launched: bool,
    pub note: String,
}

/// Download the release installer, verify its SHA-256 (release digest or
/// SHA256SUMS asset; refuses when neither is available), then launch it.
/// Only ever called from an explicit user action: CLI `update install
/// --yes` or the Settings install button. Never silent.
pub async fn update_install(repo: &str, feed: &str, launch: bool) -> Result<UpdateInstallOutcome> {
    let info = update_check_feed(repo, feed).await?;
    if info.installer_url.is_empty() {
        return Err(anyhow!(
            "release {} has no installer asset for this OS. See {}",
            info.latest,
            info.download_url
        ));
    }
    let (status, bytes) = http_get(&info.installer_url).await?;
    if status != 200 {
        return Err(anyhow!(
            "installer download returned {status} from {}",
            info.installer_url
        ));
    }
    let mut expected = info.installer_sha256.clone();
    if expected.is_empty() && !info.checksums_url.is_empty() {
        let (s2, sums) = http_get(&info.checksums_url).await?;
        if s2 == 200 {
            expected = v06::checksum_for(&String::from_utf8_lossy(&sums), &info.installer_name)
                .unwrap_or_default();
        }
    }
    if expected.is_empty() {
        return Err(anyhow!(
            "no SHA-256 published for {} (no digest, no SHA256SUMS entry). Refusing to install unverified bytes.",
            info.installer_name
        ));
    }
    if !v06::verify_checksum(&bytes, &expected) {
        return Err(anyhow!(
            "checksum MISMATCH for {}. Do not run it.",
            info.installer_name
        ));
    }
    let dir = std::env::temp_dir().join("fumbo-update");
    std::fs::create_dir_all(&dir)?;
    let dest = dir.join(&info.installer_name);
    std::fs::write(&dest, &bytes)?;
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut launched = false;
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut note = format!("verified and saved to {}", dest.display());
    if launch {
        // Explicit user click only. Per-OS: Windows runs the setup exe,
        // macOS opens the dmg, Linux opens the deb/AppImage/tarball
        // with the system handler (software centre / archive manager).
        #[cfg(windows)]
        {
            std::process::Command::new(&dest).spawn()?;
            launched = true;
            note = "installer launched; finish the wizard, then restart Fumbo".to_string();
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open").arg(&dest).spawn()?;
            launched = true;
            note = "disk image opened; drag Fumbo to Applications, then restart Fumbo".to_string();
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            match std::process::Command::new("xdg-open").arg(&dest).spawn() {
                Ok(_) => {
                    launched = true;
                    note = format!(
                        "installer opened from {}; finish installing, then restart Fumbo",
                        dest.display()
                    );
                }
                Err(_) => {
                    note = format!(
                        "verified and saved to {}. Install it (sudo dpkg -i {} for the .deb), then restart Fumbo.",
                        dest.display(),
                        dest.display()
                    );
                }
            }
        }
    }
    Ok(UpdateInstallOutcome {
        latest: info.latest,
        installer_name: info.installer_name,
        saved_to: dest.display().to_string(),
        sha256: expected.to_lowercase(),
        launched,
        note,
    })
}

// ------------------------------------------------------------ analysis and Academy

pub fn analysis(state: &Arc<AppState>) -> Result<v06::TargetAnalysis> {
    let store = state.store.lock().unwrap();
    let _ = store.sync_endpoints_from_history(&state.scope());
    let endpoints = store.endpoints(None)?;
    let findings = store.findings(None, None, 5000)?;
    let history = store.history(&HistoryFilter {
        limit: Some(1000),
        ..Default::default()
    })?;
    Ok(v06::target_analysis(&endpoints, &findings, &history))
}

pub fn academy_progress(state: &Arc<AppState>) -> Result<serde_json::Value> {
    let findings = state.store.lock().unwrap().findings(None, None, 5000)?;
    let lessons: Vec<serde_json::Value> = v06::academy_lessons()
        .iter()
        .map(|lesson| {
            let done = findings.iter().any(|f| f.check_id == lesson.expected_check);
            serde_json::json!({
                "id": lesson.id, "title": lesson.title, "lab": lesson.lab,
                "goal": lesson.goal, "steps": lesson.steps,
                "expected_check": lesson.expected_check,
                "explain": lesson.explain, "done": done,
            })
        })
        .collect();
    Ok(serde_json::json!({ "lessons": lessons }))
}

/// Bundled What's New: top CHANGELOG section for this version, shown
/// on first launch after an update (UI remembers the seen version).
pub fn whats_new() -> serde_json::Value {
    let changelog = include_str!("../../../CHANGELOG.md");
    let mut notes = String::new();
    let mut in_section = false;
    for line in changelog.lines() {
        if line.starts_with("## ") {
            if in_section {
                break;
            }
            in_section = true;
            continue;
        }
        if in_section {
            notes.push_str(line);
            notes.push('\n');
        }
    }
    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "notes": notes.trim(),
    })
}
