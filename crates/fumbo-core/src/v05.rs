//! v0.5 additions: scanner brain (learning store), attack graph,
//! bounty report writer, deterministic hunt planner ranking, and
//! built-in lab definitions with scoreboards. No sockets here.

use crate::findings::Finding;
use crate::store2::Endpoint;
use crate::{now_secs, redact_for_ai, HistoryEntry, Store};
use anyhow::{anyhow, Result};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

// ------------------------------------------------------------ scanner brain

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrainStat {
    pub check_id: String,
    pub host: String,
    pub fingerprint: String,
    pub confirmed: i64,
    pub false_positives: i64,
    pub no_finding: i64,
    /// confirmed / (confirmed + false_positives), 1.0 when no verdicts.
    pub precision: f64,
    /// Ranking score: proven checks rise, FP-prone checks sink.
    pub score: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RankedCheck {
    pub check: String,
    pub score: f64,
    pub note: String,
}

/// Map a planner/active check name to the finding check_ids it produces.
pub fn finding_ids_for_check(check: &str) -> Vec<String> {
    match check {
        "xss" => vec!["reflected-xss".to_string()],
        "sqli" => vec!["sqli-error".to_string()],
        "sqli-bool" => vec!["sqli-boolean".to_string()],
        "sqli-time" => vec!["sqli-time".to_string()],
        "redirect" => vec!["open-redirect".to_string()],
        "traversal" => vec!["path-traversal".to_string()],
        "cors" => vec!["cors-reflected-origin".to_string()],
        "host-header" => vec!["host-header-injection".to_string()],
        "cache" => vec!["cache-poisoning-hint".to_string()],
        "upload" => vec!["file-upload-hint".to_string()],
        "ldap" => vec!["ldap-injection-hint".to_string()],
        "xpath" => vec!["xpath-injection-hint".to_string()],
        "crlf" => vec!["crlf-header-injection".to_string()],
        "ssrf" => vec!["ssrf-oast".to_string()],
        "xxe" => vec!["xxe-oast".to_string(), "xxe-file-read".to_string()],
        "stored-xss" => vec!["stored-xss".to_string()],
        "race" => vec!["race-condition".to_string()],
        "auth-bypass" => vec!["auth-bypass-hint".to_string()],
        "prototype-pollution" => vec!["prototype-pollution".to_string()],
        "graphql-batch" => vec!["graphql-batching-depth".to_string()],
        "hpp" => vec!["http-parameter-pollution".to_string()],
        "deserialization" => vec!["deserialization-hint".to_string()],
        "smuggling" => vec!["request-smuggling-hint".to_string()],
        "second-order" => vec!["second-order-hint".to_string()],
        other => vec![other.to_string()],
    }
}

/// Tech fingerprint for a host from captured response headers:
/// Server, X-Powered-By, and framework cookie names. Stable and short.
pub fn tech_fingerprint(entries: &[HistoryEntry], host: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for e in entries.iter().filter(|e| e.host == host) {
        for line in e.resp_head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim().to_lowercase();
                if k == "server" || k == "x-powered-by" || k == "x-generator" {
                    let part = format!("{k}={}", v.trim().to_lowercase());
                    if !parts.contains(&part) {
                        parts.push(part);
                    }
                }
                if k == "set-cookie" {
                    let name = v.split('=').next().unwrap_or("").trim().to_lowercase();
                    for marker in [
                        "phpsessid",
                        "jsessionid",
                        "asp.net",
                        "laravel",
                        "django",
                        "rails",
                    ] {
                        if name.contains(marker) {
                            let part = format!("cookie={marker}");
                            if !parts.contains(&part) {
                                parts.push(part);
                            }
                        }
                    }
                }
            }
        }
        if parts.len() >= 4 {
            break;
        }
    }
    if parts.is_empty() {
        "unknown".to_string()
    } else {
        parts.sort();
        parts.join(";")
    }
}

impl Store {
    /// Record one check outcome. outcome: confirmed | false_positive |
    /// no_finding. Learning only reorders and annotates; it never
    /// suppresses a finding.
    pub fn brain_record(
        &self,
        check_id: &str,
        host: &str,
        fingerprint: &str,
        outcome: &str,
        finding_id: i64,
    ) -> Result<()> {
        if !["confirmed", "false_positive", "no_finding"].contains(&outcome) {
            return Err(anyhow!("unknown brain outcome {outcome}"));
        }
        self.conn().execute(
            "INSERT INTO brain_outcomes (ts,check_id,host,fingerprint,outcome,finding_id) VALUES (?1,?2,?3,?4,?5,?6)",
            params![now_secs(), check_id, host, fingerprint, outcome, finding_id],
        )?;
        Ok(())
    }

    /// Mark a finding false positive (or clear the mark). The finding
    /// stays visible everywhere; only ranking and confidence notes move.
    pub fn brain_mark_finding(
        &self,
        finding_id: i64,
        false_positive: bool,
        note: &str,
    ) -> Result<()> {
        let finding = self
            .finding_one(finding_id)?
            .ok_or_else(|| anyhow!("finding {finding_id} not found"))?;
        if false_positive {
            self.conn().execute(
                "INSERT INTO finding_marks (finding_id,mark,note,ts) VALUES (?1,'false_positive',?2,?3)
                 ON CONFLICT(finding_id) DO UPDATE SET mark='false_positive', note=?2, ts=?3",
                params![finding_id, note, now_secs()],
            )?;
            let entries = self.history(&crate::HistoryFilter {
                host: Some(finding.host.clone()),
                limit: Some(200),
                ..Default::default()
            })?;
            let fp = tech_fingerprint(&entries, &finding.host);
            self.brain_record(
                &finding.check_id,
                &finding.host,
                &fp,
                "false_positive",
                finding_id,
            )?;
        } else {
            self.conn().execute(
                "DELETE FROM finding_marks WHERE finding_id = ?1",
                params![finding_id],
            )?;
        }
        Ok(())
    }

    pub fn brain_finding_mark(&self, finding_id: i64) -> Result<Option<String>> {
        let mark: Option<String> = self
            .conn()
            .query_row(
                "SELECT mark FROM finding_marks WHERE finding_id = ?1",
                params![finding_id],
                |r| r.get(0),
            )
            .ok();
        Ok(mark)
    }

    pub fn brain_stats(&self) -> Result<Vec<BrainStat>> {
        let mut stmt = self.conn().prepare(
            "SELECT check_id, host, fingerprint,
                    SUM(outcome='confirmed'), SUM(outcome='false_positive'), SUM(outcome='no_finding')
             FROM brain_outcomes GROUP BY check_id, host, fingerprint
             ORDER BY check_id, host",
        )?;
        let rows = stmt.query_map([], |row| {
            let confirmed: i64 = row.get(3)?;
            let false_positives: i64 = row.get(4)?;
            let no_finding: i64 = row.get(5)?;
            let verdicts = confirmed + false_positives;
            let precision = if verdicts > 0 {
                confirmed as f64 / verdicts as f64
            } else {
                1.0
            };
            Ok(BrainStat {
                check_id: row.get(0)?,
                host: row.get(1)?,
                fingerprint: row.get(2)?,
                confirmed,
                false_positives,
                no_finding,
                precision,
                score: brain_score(confirmed, false_positives, no_finding),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Rank planner checks for a host/fingerprint. Proven checks first,
    /// FP-prone demoted, unseen checks keep a neutral middle score.
    pub fn brain_rank(
        &self,
        checks: &[String],
        host: &str,
        fingerprint: &str,
    ) -> Result<Vec<RankedCheck>> {
        let stats = self.brain_stats()?;
        let mut ranked: Vec<RankedCheck> = checks
            .iter()
            .map(|check| {
                let ids = finding_ids_for_check(check);
                let mut score = 0.0f64;
                let mut notes = Vec::new();
                for stat in &stats {
                    if !ids.contains(&stat.check_id) && stat.check_id != *check {
                        continue;
                    }
                    // Same fingerprint counts full, same host half,
                    // global history quarter. Learning transfers, weakly.
                    let weight = if stat.fingerprint == fingerprint && fingerprint != "unknown" {
                        1.0
                    } else if stat.host == host {
                        0.5
                    } else {
                        0.25
                    };
                    score += stat.score * weight;
                    if stat.false_positives > 0 {
                        notes.push(format!(
                            "{} false positive(s) on {}",
                            stat.false_positives, stat.host
                        ));
                    }
                    if stat.confirmed > 0 {
                        notes.push(format!("{} confirmed on {}", stat.confirmed, stat.host));
                    }
                }
                RankedCheck {
                    check: check.clone(),
                    score,
                    note: if notes.is_empty() {
                        "no history yet".to_string()
                    } else {
                        notes.join(", ")
                    },
                }
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(ranked)
    }
}

pub fn brain_score(confirmed: i64, false_positives: i64, no_finding: i64) -> f64 {
    confirmed as f64 * 2.0 - false_positives as f64 * 3.0 - (no_finding as f64 * 0.05).min(1.0)
}

// ------------------------------------------------------------ attack graph

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    /// host | page | param | finding
    pub kind: String,
    pub label: String,
    pub severity: String,
    pub detail: String,
    /// History entry this node came from, 0 when none. Lets the UI
    /// jump from a graph node straight to request/response.
    #[serde(default)]
    pub history_id: i64,
    /// Finding id for finding nodes, 0 otherwise.
    #[serde(default)]
    pub issue_id: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    /// contains | has-param | finding-on | links-to
    pub kind: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AttackGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

/// Build the attack graph from site map endpoints, findings, and links
/// seen in captured response bodies.
pub fn build_graph(
    endpoints: &[Endpoint],
    findings: &[Finding],
    history: &[HistoryEntry],
) -> AttackGraph {
    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut edges: Vec<GraphEdge> = Vec::new();
    let mut edge_seen: HashSet<String> = HashSet::new();
    let mut add_edge = |from: &str, to: &str, kind: &str, edges: &mut Vec<GraphEdge>| {
        let key = format!("{from}|{to}|{kind}");
        if from != to && edge_seen.insert(key) {
            edges.push(GraphEdge {
                from: from.to_string(),
                to: to.to_string(),
                kind: kind.to_string(),
            });
        }
    };
    for ep in endpoints {
        let host_id = format!("host:{}", ep.host);
        nodes.entry(host_id.clone()).or_insert(GraphNode {
            id: host_id.clone(),
            kind: "host".into(),
            label: ep.host.clone(),
            severity: String::new(),
            detail: format!("{}://{}:{}", ep.scheme, ep.host, ep.port),
            history_id: 0,
            issue_id: 0,
        });
        let page_id = format!("page:{}:{}", ep.host, ep.path);
        nodes.entry(page_id.clone()).or_insert(GraphNode {
            id: page_id.clone(),
            kind: "page".into(),
            label: ep.path.clone(),
            severity: String::new(),
            detail: format!("{} {} status {:?}", ep.method, ep.path, ep.status),
            history_id: 0,
            issue_id: 0,
        });
        add_edge(&host_id, &page_id, "contains", &mut edges);
        for param in &ep.params {
            let param_id = format!("param:{}:{}:{}", ep.host, ep.path, param);
            nodes.entry(param_id.clone()).or_insert(GraphNode {
                id: param_id.clone(),
                kind: "param".into(),
                label: format!("?{param}"),
                severity: String::new(),
                detail: format!("parameter {param} on {}{}", ep.host, ep.path),
                history_id: 0,
                issue_id: 0,
            });
            add_edge(&page_id, &param_id, "has-param", &mut edges);
        }
    }
    for f in findings {
        let host_id = format!("host:{}", f.host);
        nodes.entry(host_id.clone()).or_insert(GraphNode {
            id: host_id.clone(),
            kind: "host".into(),
            label: f.host.clone(),
            severity: String::new(),
            detail: f.host.clone(),
            history_id: 0,
            issue_id: 0,
        });
        let path = f.path.split('?').next().unwrap_or(&f.path).to_string();
        let page_id = format!("page:{}:{}", f.host, path);
        nodes.entry(page_id.clone()).or_insert(GraphNode {
            id: page_id.clone(),
            kind: "page".into(),
            label: path.clone(),
            severity: String::new(),
            detail: format!("{}{}", f.host, path),
            history_id: 0,
            issue_id: 0,
        });
        add_edge(&host_id, &page_id, "contains", &mut edges);
        let finding_id = format!("finding:{}", f.id);
        nodes.insert(
            finding_id.clone(),
            GraphNode {
                id: finding_id.clone(),
                kind: "finding".into(),
                label: f.title.clone(),
                severity: f.severity.clone(),
                detail: format!(
                    "#{} {} {} confidence, {} - {}",
                    f.id, f.severity, f.confidence, f.check_id, f.evidence
                ),
                history_id: f.history_id,
                issue_id: f.id,
            },
        );
        if !f.param.is_empty() {
            let param_id = format!("param:{}:{}:{}", f.host, path, f.param);
            nodes.entry(param_id.clone()).or_insert(GraphNode {
                id: param_id.clone(),
                kind: "param".into(),
                label: format!("?{}", f.param),
                severity: String::new(),
                detail: format!("parameter {} on {}{}", f.param, f.host, path),
                history_id: 0,
                issue_id: 0,
            });
            add_edge(&page_id, &param_id, "has-param", &mut edges);
            add_edge(&param_id, &finding_id, "finding-on", &mut edges);
        } else {
            add_edge(&page_id, &finding_id, "finding-on", &mut edges);
        }
    }
    // Link edges from captured HTML bodies (same host, absolute paths).
    for entry in history {
        let from_page = format!(
            "page:{}:{}",
            entry.host,
            entry.path.split('?').next().unwrap_or(&entry.path)
        );
        if !nodes.contains_key(&from_page) {
            continue;
        }
        for href in extract_hrefs(&entry.resp_body) {
            let target_path = href.split('?').next().unwrap_or(&href).to_string();
            if !target_path.starts_with('/') {
                continue;
            }
            let to_page = format!("page:{}:{}", entry.host, target_path);
            if nodes.contains_key(&to_page) {
                add_edge(&from_page, &to_page, "links-to", &mut edges);
            }
        }
    }
    for entry in history {
        let page_id = format!(
            "page:{}:{}",
            entry.host,
            entry.path.split('?').next().unwrap_or(&entry.path)
        );
        if let Some(node) = nodes.get_mut(&page_id) {
            if node.history_id == 0 {
                node.history_id = entry.id;
            }
        }
    }
    AttackGraph {
        nodes: nodes.into_values().collect(),
        edges,
    }
}

fn extract_hrefs(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = body.to_lowercase();
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find("href=") {
        rest = &rest[pos + 5..];
        let rest_trim = rest.trim_start();
        let quote = rest_trim.chars().next().unwrap_or(' ');
        if quote == '"' || quote == '\'' {
            if let Some(end) = rest_trim[1..].find(quote) {
                out.push(rest_trim[1..1 + end].to_string());
                rest = &rest_trim[1 + end..];
                continue;
            }
        }
        break;
    }
    out
}

// ------------------------------------------------------------ bounty writer

pub fn cvss_estimate(severity: &str, check_id: &str) -> (&'static str, &'static str) {
    // Honest estimate only; the platform triager sets the real score.
    match (severity, check_id) {
        ("critical", _) => ("9.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
        ("high", c) if c.contains("xss") => ("7.4", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
        ("high", _) => ("7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
        ("medium", _) => ("5.3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
        ("low", _) => ("3.7", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
        _ => ("0.0", "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"),
    }
}

fn impact_for(check_id: &str) -> &'static str {
    if check_id.contains("xss") {
        "An attacker can run script in a victim browser in the target origin, which can steal session data, perform actions as the victim, and deface or redirect the page."
    } else if check_id.contains("sqli") {
        "An attacker can read or modify database contents through the vulnerable parameter, including data belonging to other users."
    } else if check_id.contains("redirect") {
        "An attacker can send victims from a trusted target link to an attacker site, which supports phishing and credential theft."
    } else if check_id.contains("traversal") || check_id.contains("xxe") {
        "An attacker can read files outside the web root, which can expose configuration, credentials, and source code."
    } else if check_id.contains("ssrf") {
        "An attacker can make the server fetch attacker-chosen URLs, which can reach internal services that are not exposed to the internet."
    } else if check_id.contains("idor") || check_id.contains("auth") {
        "An attacker can access data or functions belonging to other users without proper authorization."
    } else if check_id.contains("cors") {
        "A malicious site can read authenticated responses from the target in a victim browser."
    } else if check_id.contains("cmdi") {
        "An attacker can run operating system commands on the server."
    } else if check_id.contains("ssti") {
        "An attacker can inject template expressions, which often leads to remote code execution."
    } else {
        "The weakness reduces the security posture of the target and can support further attacks. See the evidence for the exact behavior."
    }
}

/// Render one finding as a platform-ready bounty report. Secrets in the
/// proof request/response are redacted before rendering.
pub fn bounty_report(
    finding: &Finding,
    history: Option<&HistoryEntry>,
    platform: &str,
) -> Result<String> {
    let platform = platform.to_lowercase();
    if platform != "hackerone" && platform != "bugcrowd" && platform != "intigriti" {
        return Err(anyhow!("platform must be hackerone, bugcrowd or intigriti"));
    }
    let (score, vector) = cvss_estimate(&finding.severity, &finding.check_id);
    let target = format!("{}{}", finding.host, finding.path);
    let title = if finding.param.is_empty() {
        format!("{} on {}", finding.title, target)
    } else {
        format!(
            "{} in `{}` parameter on {}",
            finding.title, finding.param, target
        )
    };
    let proof = match history {
        Some(e) => format!(
            "Request:\n\n```http\n{}\n{}\n```\n\nResponse (truncated):\n\n```http\n{}\n{}\n```",
            redact_for_ai(e.req_head.trim()),
            redact_for_ai(&e.req_body.chars().take(2000).collect::<String>()),
            redact_for_ai(e.resp_head.trim()),
            redact_for_ai(&e.resp_body.chars().take(3000).collect::<String>()),
        ),
        None => "No captured history entry is attached to this finding; reproduce with the steps above and attach the request/response.".to_string(),
    };
    let steps = if finding.param.is_empty() {
        format!(
            "1. Open `https://{target}`.\n2. Observe the behavior described in the evidence.\n3. Evidence recorded by the scanner: {}",
            redact_for_ai(&finding.evidence)
        )
    } else {
        format!(
            "1. Open `https://{target}` and note the `{}` parameter.\n2. Send the proof request below (baseline and control requests behaved normally; only the probe triggered the issue).\n3. Observe: {}",
            finding.param,
            redact_for_ai(&finding.evidence)
        )
    };
    let header = if platform == "intigriti" {
        format!(
            "# {title}\n\n**Type:** {} ({})\n**Severity:** {} (estimated CVSS {score}, `{vector}` - estimate only, Intigriti triage sets the final score)\n**Endpoint:** `{target}`\n**Parameter:** `{}`\n",
            finding.title,
            finding.cwe,
            finding.severity,
            if finding.param.is_empty() { "-" } else { &finding.param }
        )
    } else if platform == "hackerone" {
        format!(
            "# {title}\n\n**Severity:** {} (estimated CVSS {score}, `{vector}` - estimate only, please score on triage)\n**Weakness:** {} ({})\n**Asset:** `{}`\n",
            finding.severity, finding.title, finding.cwe, finding.host
        )
    } else {
        format!(
            "# {title}\n\n**Priority:** {} (estimated CVSS {score}, `{vector}` - estimate only)\n**VRT / weakness:** {} ({})\n**Target:** `{target}`\n",
            finding.severity.to_uppercase(),
            finding.title,
            finding.cwe
        )
    };
    Ok(format!(
        "{header}\n## Summary\n\n{} was found on `{target}`{} with {} confidence. {}\n\n## Steps to reproduce\n\n{steps}\n\n## Proof\n\n{proof}\n\n## Impact\n\n{}\n\n## Remediation\n\n{}\n\n---\nGenerated locally by Fumbo from finding #{} (check `{}`, source {}). Review before submitting; secrets in proof traffic are redacted automatically, but check once more by eye.\n",
        finding.title,
        if finding.param.is_empty() {
            String::new()
        } else {
            format!(" in the `{}` parameter", finding.param)
        },
        finding.confidence,
        redact_for_ai(&finding.evidence),
        impact_for(&finding.check_id),
        finding.remediation,
        finding.id,
        finding.check_id,
        finding.source,
    ))
}

// ------------------------------------------------------------ hunt planner

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlannedAttack {
    pub title: String,
    pub url: String,
    pub checks: Vec<String>,
    pub budget: i64,
    pub rationale: String,
    pub score: f64,
}

/// Checks worth proposing for one parameter name and path, best first.
/// Deterministic: same inventory, same plan, every time.
pub fn checks_for_param(path: &str, param: &str) -> Vec<&'static str> {
    let p = param.to_lowercase();
    let path_l = path.to_lowercase();
    let mut checks: Vec<&'static str> = Vec::new();
    let mut push = |c: &'static str| {
        if !checks.contains(&c) {
            checks.push(c);
        }
    };
    if [
        "next", "redirect", "url", "return", "callback", "dest", "goto", "continue", "target",
    ]
    .contains(&p.as_str())
    {
        push("redirect");
        push("ssrf");
        push("xss");
    }
    if [
        "file", "filename", "path", "page", "template", "include", "doc", "download", "image",
        "img", "name", "view", "load",
    ]
    .contains(&p.as_str())
    {
        push("traversal");
        push("ssti");
        push("xss");
    }
    if [
        "id", "uid", "user", "account", "order", "item", "product", "cat", "category", "num",
        "page_id",
    ]
    .contains(&p.as_str())
        || p.ends_with("_id")
        || p.ends_with("id") && p.len() > 2
    {
        push("sqli");
        push("sqli-bool");
        push("xss");
    }
    if [
        "q", "search", "query", "keyword", "term", "name", "title", "comment", "message", "text",
        "body", "content",
    ]
    .contains(&p.as_str())
    {
        push("xss");
        push("sqli");
        push("ssti");
        push("ldap");
        push("xpath");
    }
    if path_l.contains("graphql") {
        push("graphql-batch");
    }
    if path_l.contains("api") || path_l.contains("json") {
        push("prototype-pollution");
        push("cors");
        push("hpp");
    }
    if [
        "comment",
        "review",
        "post",
        "message",
        "guestbook",
        "feedback",
    ]
    .iter()
    .any(|w| path_l.contains(w))
    {
        push("stored-xss");
    }
    if [
        "admin",
        "account",
        "profile",
        "dashboard",
        "settings",
        "private",
    ]
    .iter()
    .any(|w| path_l.contains(w))
    {
        push("auth-bypass");
    }
    // Baseline coverage for every parameter, after the targeted checks.
    for c in ["xss", "sqli", "cors", "host-header", "crlf", "cache", "hpp"] {
        push(c);
    }
    checks
}

/// Rank planned attacks from the endpoint inventory. Brain scores move
/// proven checks up and FP-prone checks down; nothing is suppressed.
pub fn plan_attacks(
    endpoints: &[Endpoint],
    existing_findings: &[Finding],
    brain: &dyn Fn(&[String], &str) -> Vec<RankedCheck>,
    max_proposals: usize,
) -> Vec<PlannedAttack> {
    let already: HashSet<String> = existing_findings
        .iter()
        .map(|f| {
            format!(
                "{}|{}|{}",
                f.check_id,
                f.host,
                f.path.split('?').next().unwrap_or(&f.path)
            )
        })
        .collect();
    let mut plans: Vec<PlannedAttack> = Vec::new();
    for ep in endpoints
        .iter()
        .filter(|e| e.in_scope && !e.params.is_empty())
    {
        for param in &ep.params {
            let checks = checks_for_param(&ep.path, param);
            // Skip checks that already produced a finding here; the
            // next round should hunt new ground, not repeat proof.
            let fresh: Vec<String> = checks
                .iter()
                .filter(|c| {
                    !finding_ids_for_check(c)
                        .iter()
                        .any(|id| already.contains(&format!("{}|{}|{}", id, ep.host, ep.path)))
                })
                .map(|c| c.to_string())
                .collect();
            if fresh.is_empty() {
                continue;
            }
            let ranked = brain(&fresh, &ep.host);
            let top: Vec<String> = ranked.iter().take(4).map(|r| r.check.clone()).collect();
            let brain_score: f64 = ranked.iter().take(4).map(|r| r.score).sum();
            // Targeted checks (early in checks_for_param) score higher.
            let targeted_bonus = (checks.len() - fresh.len()) as f64 * -0.1
                + if checks
                    .first()
                    .map(|c| top.contains(&c.to_string()))
                    .unwrap_or(false)
                {
                    2.0
                } else {
                    0.0
                };
            let authority = if (ep.scheme == "https" && ep.port == 443)
                || (ep.scheme == "http" && ep.port == 80)
            {
                ep.host.clone()
            } else {
                format!("{}:{}", ep.host, ep.port)
            };
            let url = format!("{}://{}{}?{}=1", ep.scheme, authority, ep.path, param);
            plans.push(PlannedAttack {
                title: format!("Test ?{param} on {} with {}", ep.path, top.join(", ")),
                url,
                budget: 40,
                rationale: format!(
                    "parameter {param} on {} matches {} pattern; brain: {}",
                    ep.path,
                    top.join("/"),
                    ranked
                        .iter()
                        .take(2)
                        .map(|r| format!("{} ({})", r.check, r.note))
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
                checks: top,
                score: 10.0 + targeted_bonus + brain_score,
            });
        }
    }
    plans.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.url.cmp(&b.url))
    });
    plans.dedup_by(|a, b| a.url == b.url);
    plans.truncate(max_proposals.max(1));
    plans
}

// ------------------------------------------------------------ labs

#[derive(Clone, Debug, Serialize)]
pub struct LabDef {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub default_port: u16,
    /// Finding check_ids the scanner is expected to produce.
    pub expected: &'static [&'static str],
    pub seed_paths: &'static [&'static str],
}

pub fn lab_defs() -> Vec<LabDef> {
    vec![
        LabDef {
            id: "shop",
            name: "Vuln Shop",
            description: "Reflected XSS, error SQLi, open redirect, path traversal, weak headers and cookies.",
            default_port: 18081,
            expected: &[
                "reflected-xss",
                "sqli-error",
                "open-redirect",
                "path-traversal",
                "missing-csp",
                "cookie-no-httponly",
            ],
            seed_paths: &["/", "/search?q=hello", "/item?id=1", "/go?next=/home", "/file?name=readme.txt"],
        },
        LabDef {
            id: "api",
            name: "Vuln API",
            description: "IDOR user records, weak JWT, GraphQL introspection, CORS reflection.",
            default_port: 18082,
            expected: &[
                "idor-hint",
                "jwt-weak-secret",
                "graphql-introspection",
                "cors-reflected-origin",
            ],
            seed_paths: &["/", "/api/users?id=1", "/api/token", "/graphql?query={__typename}"],
        },
        LabDef {
            id: "auth",
            name: "Vuln Auth",
            description: "Login over HTTP, session cookie without flags, CSRF form without token, predictable session ids.",
            default_port: 18083,
            expected: &[
                "password-over-http",
                "cookie-no-httponly",
                "cookie-no-samesite",
                "form-no-csrf-hint",
            ],
            seed_paths: &["/", "/login", "/transfer?amount=10&to=alice"],
        },
    ]
}

pub fn lab_def(id: &str) -> Option<LabDef> {
    lab_defs().into_iter().find(|l| l.id == id)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LabScore {
    pub lab: String,
    pub expected: Vec<String>,
    pub found: Vec<String>,
    pub missing: Vec<String>,
    pub score_percent: u32,
}

/// Score findings against a lab expected list. Host filter keeps other
/// targets out of the score when given.
pub fn lab_score(lab_id: &str, findings: &[Finding], host: Option<&str>) -> Result<LabScore> {
    let def = lab_def(lab_id).ok_or_else(|| anyhow!("unknown lab {lab_id} (shop, api, auth)"))?;
    let present: HashSet<&str> = findings
        .iter()
        .filter(|f| host.map(|h| f.host == h).unwrap_or(true))
        .map(|f| f.check_id.as_str())
        .collect();
    let found: Vec<String> = def
        .expected
        .iter()
        .filter(|e| present.contains(**e))
        .map(|e| e.to_string())
        .collect();
    let missing: Vec<String> = def
        .expected
        .iter()
        .filter(|e| !present.contains(**e))
        .map(|e| e.to_string())
        .collect();
    let score_percent = if def.expected.is_empty() {
        100
    } else {
        (found.len() * 100 / def.expected.len()) as u32
    };
    Ok(LabScore {
        lab: def.id.to_string(),
        expected: def.expected.iter().map(|e| e.to_string()).collect(),
        found,
        missing,
        score_percent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::NewFinding;

    fn finding(check: &str, host: &str, path: &str, param: &str) -> Finding {
        Finding {
            id: 7,
            check_id: check.into(),
            title: "Reflected XSS".into(),
            severity: "high".into(),
            confidence: "certain".into(),
            host: host.into(),
            path: path.into(),
            param: param.into(),
            evidence: "marker reflected".into(),
            cwe: "CWE-79".into(),
            remediation: "Encode output.".into(),
            history_id: 3,
            source: "active".into(),
            first_seen: 0,
            last_seen: 0,
            count: 1,
        }
    }

    #[test]
    fn brain_fp_demotes_ranking_and_stats() {
        let store = Store::open_memory().unwrap();
        let (id, _) = store
            .upsert_finding(&NewFinding {
                check_id: "reflected-xss".into(),
                title: "Reflected XSS".into(),
                severity: "high".into(),
                confidence: "firm".into(),
                host: "lab.local".into(),
                path: "/search".into(),
                param: "q".into(),
                evidence: "x".into(),
                cwe: "CWE-79".into(),
                remediation: "encode".into(),
                history_id: 0,
                source: "active".into(),
            })
            .unwrap();
        store
            .brain_mark_finding(id, true, "encoded in browser")
            .unwrap();
        store
            .brain_record("sqli-error", "lab.local", "unknown", "confirmed", 0)
            .unwrap();
        // Finding is marked, never deleted or suppressed.
        assert!(store.finding_one(id).unwrap().is_some());
        assert_eq!(
            store.brain_finding_mark(id).unwrap().as_deref(),
            Some("false_positive")
        );
        let stats = store.brain_stats().unwrap();
        let xss = stats
            .iter()
            .find(|s| s.check_id == "reflected-xss")
            .unwrap();
        assert_eq!(xss.false_positives, 1);
        assert_eq!(xss.precision, 0.0);
        let ranked = store
            .brain_rank(&["xss".into(), "sqli".into()], "lab.local", "unknown")
            .unwrap();
        assert_eq!(
            ranked[0].check, "sqli",
            "proven check must rank first: {ranked:?}"
        );
        assert!(ranked[1].score < 0.0);
    }

    #[test]
    fn graph_has_host_page_param_finding_and_links() {
        let ep = Endpoint {
            id: 1,
            scheme: "http".into(),
            host: "lab.local".into(),
            port: 80,
            path: "/search".into(),
            method: "GET".into(),
            params: vec!["q".into()],
            status: Some(200),
            in_scope: true,
            source: "crawler".into(),
            last_seen: 0,
        };
        let ep2 = Endpoint {
            path: "/item".into(),
            params: vec!["id".into()],
            ..ep.clone()
        };
        let entry = HistoryEntry {
            id: 1,
            ts: 0,
            source: "crawler".into(),
            method: "GET".into(),
            scheme: "http".into(),
            host: "lab.local".into(),
            port: 80,
            path: "/search?q=x".into(),
            status: Some(200),
            req_head: String::new(),
            req_body: String::new(),
            resp_head: String::new(),
            resp_body: "<a href=\"/item?id=1\">item</a>".into(),
            duration_ms: 0,
            note: String::new(),
        };
        let graph = build_graph(
            &[ep, ep2],
            &[finding("reflected-xss", "lab.local", "/search", "q")],
            &[entry],
        );
        let kinds: HashSet<&str> = graph.nodes.iter().map(|n| n.kind.as_str()).collect();
        assert!(
            kinds.contains("host")
                && kinds.contains("page")
                && kinds.contains("param")
                && kinds.contains("finding")
        );
        assert!(graph.edges.iter().any(|e| e.kind == "links-to"));
        assert!(graph.edges.iter().any(|e| e.kind == "finding-on"));
        assert!(graph.nodes.iter().any(|n| n.severity == "high"));
    }

    #[test]
    fn bounty_redacts_secrets_and_has_sections() {
        let f = finding("reflected-xss", "lab.local", "/search", "q");
        let entry = HistoryEntry {
            id: 3,
            ts: 0,
            source: "active".into(),
            method: "GET".into(),
            scheme: "https".into(),
            host: "lab.local".into(),
            port: 443,
            path: "/search?q=x".into(),
            status: Some(200),
            req_head: "GET /search?q=x HTTP/1.1\r\nHost: lab.local\r\nCookie: session=topsecretvalue\r\nAuthorization: Bearer abcdef123456".into(),
            req_body: String::new(),
            resp_head: "HTTP/1.1 200 OK\r\nSet-Cookie: session=anothersecret".into(),
            resp_body: "Results for x token=supersecretvalue".into(),
            duration_ms: 0,
            note: String::new(),
        };
        for platform in ["hackerone", "bugcrowd"] {
            let report = bounty_report(&f, Some(&entry), platform).unwrap();
            assert!(report.contains("Steps to reproduce"));
            assert!(report.contains("Impact"));
            assert!(report.contains("Remediation"));
            assert!(report.contains("marker reflected"));
            assert!(
                !report.contains("topsecretvalue"),
                "{platform} leaked cookie"
            );
            assert!(!report.contains("anothersecret"));
            assert!(!report.contains("abcdef123456"));
            assert!(!report.contains("supersecretvalue"));
        }
        assert!(bounty_report(&f, None, "other").is_err());
    }

    #[test]
    fn planner_ranks_targeted_params_and_skips_proven() {
        let ep = Endpoint {
            id: 1,
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: 18081,
            path: "/go".into(),
            method: "GET".into(),
            params: vec!["next".into()],
            status: Some(200),
            in_scope: true,
            source: "crawler".into(),
            last_seen: 0,
        };
        let brain = |checks: &[String], _host: &str| {
            checks
                .iter()
                .map(|c| RankedCheck {
                    check: c.clone(),
                    score: 0.0,
                    note: "none".into(),
                })
                .collect::<Vec<_>>()
        };
        let plans = plan_attacks(std::slice::from_ref(&ep), &[], &brain, 10);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].checks[0], "redirect");
        assert!(plans[0].url.contains("next=1"));
        // After redirect is proven there, next round drops it.
        let proven = finding("open-redirect", "127.0.0.1", "/go", "next");
        let plans2 = plan_attacks(&[ep], &[proven], &brain, 10);
        assert!(!plans2[0].checks.contains(&"redirect".to_string()));
    }

    #[test]
    fn lab_score_counts_expected() {
        let findings = vec![
            finding("reflected-xss", "127.0.0.1", "/search", "q"),
            finding("sqli-error", "127.0.0.1", "/item", "id"),
        ];
        let score = lab_score("shop", &findings, Some("127.0.0.1")).unwrap();
        assert_eq!(score.found.len(), 2);
        assert!(score.missing.contains(&"open-redirect".to_string()));
        assert_eq!(score.score_percent, 33);
    }
}
