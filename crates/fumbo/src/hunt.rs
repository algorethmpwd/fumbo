//! Agent hunt mode. The BYOK AI (or any MCP agent) proposes batches of
//! active checks; a human approves each batch before anything is sent.
//! Per-hunt request budget, kill switch, and an audit log of every
//! proposal, approval, rejection and run. Nothing auto-sends: approval
//! is the only path from proposal to traffic, and scope plus budget
//! still gate the actual scan.

use crate::ai;
use crate::scanner::{self, ActiveOptions};
use crate::state::AppState;
use anyhow::{anyhow, Result};
use serde::Serialize;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize)]
pub struct HuntStatus {
    pub hunt: fumbo_core::store4::Hunt,
    pub proposals: Vec<fumbo_core::store4::HuntProposal>,
    pub remaining_budget: i64,
}

/// Ask the configured BYOK AI for hunt proposals and queue them as
/// pending. Traffic sent to the provider is redacted first, like every
/// AI call. Returns the proposal ids created. Sends nothing to targets.
pub async fn hunt_propose_ai(state: &Arc<AppState>, hunt_id: i64) -> Result<Vec<i64>> {
    let hunt = state
        .store
        .lock()
        .unwrap()
        .hunt_one(hunt_id)?
        .ok_or_else(|| anyhow!("hunt {hunt_id} not found"))?;
    if hunt.status != "running" {
        return Err(anyhow!("hunt {hunt_id} is {}, not running", hunt.status));
    }
    state
        .store
        .lock()
        .unwrap()
        .sync_endpoints_from_history(&state.scope())?;
    let issues = state.store.lock().unwrap().findings(None, None, 100)?;
    let tree = state.store.lock().unwrap().sitemap_tree()?;
    let prompt = format!(
        "Goal: {}\nRemaining request budget: {}\nScope: {}\n\nIssues so far:\n{}\n\nSite map:\n{}\n\nReply with ONLY a JSON array of proposals, each {{\"title\": string, \"url\": string with query parameter, \"checks\": [check names], \"budget\": number, \"rationale\": string}}. Check names: xss, sqli, sqli-bool, sqli-time, ssti, cmdi, ssrf, xxe, ldap, xpath, crlf, cors, host-header, cache, upload, redirect, traversal, deserialization, smuggling, race, stored-xss, auth-bypass, prototype-pollution, graphql-batch, hpp, second-order. A human must approve each proposal before anything is sent.",
        hunt.goal,
        hunt.budget - hunt.spent,
        state.scope().patterns.join(", "),
        serde_json::to_string(&issues)?,
        tree
    );
    let prompt = fumbo_core::redact_for_ai(&prompt);
    let reply = ai::chat(&ai::load_config(), ai::SYSTEM_PROMPT, &prompt).await?;
    let drafts = fumbo_core::phase4::parse_hunt_proposals(&reply)?;
    let mut ids = Vec::new();
    for draft in drafts {
        let id = state.store.lock().unwrap().hunt_propose(
            hunt_id,
            &draft.title,
            &draft.url,
            &draft.checks,
            draft.budget as i64,
            &draft.rationale,
            "ai",
        )?;
        ids.push(id);
    }
    Ok(ids)
}

/// Approve one pending proposal and run it now, inside the hunt budget
/// and the normal scope gate. This is the only hunt path that sends
/// traffic, and it requires an explicit human (or human-delegated MCP)
/// approval call.
pub async fn hunt_approve(
    state: &Arc<AppState>,
    proposal_id: i64,
    actor: &str,
) -> Result<serde_json::Value> {
    // Boxed: the scan future is large and callers may be on a small
    // stack (CLI main, tests).
    Box::pin(hunt_approve_inner(state, proposal_id, actor)).await
}

async fn hunt_approve_inner(
    state: &Arc<AppState>,
    proposal_id: i64,
    actor: &str,
) -> Result<serde_json::Value> {
    let proposal = state
        .store
        .lock()
        .unwrap()
        .hunt_proposal_one(proposal_id)?
        .ok_or_else(|| anyhow!("proposal {proposal_id} not found"))?;
    if proposal.status != "pending" {
        return Err(anyhow!(
            "proposal {proposal_id} is {}, not pending",
            proposal.status
        ));
    }
    let hunt = state
        .store
        .lock()
        .unwrap()
        .hunt_one(proposal.hunt_id)?
        .ok_or_else(|| anyhow!("hunt {} not found", proposal.hunt_id))?;
    if hunt.status != "running" {
        return Err(anyhow!(
            "hunt {} is {} (kill switch or done); proposal not run",
            hunt.id,
            hunt.status
        ));
    }
    let remaining = hunt.budget - hunt.spent;
    if remaining <= 0 {
        return Err(anyhow!("hunt {} budget exhausted", hunt.id));
    }
    let budget = (proposal.budget.max(1)).min(remaining) as usize;
    state.store.lock().unwrap().audit(
        hunt.id,
        actor,
        "proposal_approve",
        &format!("proposal {proposal_id} approved with budget {budget}"),
    )?;
    state
        .store
        .lock()
        .unwrap()
        .hunt_proposal_set(proposal_id, "approved", "", actor)?;
    let options = ActiveOptions {
        urls: vec![proposal.url.clone()],
        checks: proposal.checks.clone(),
        budget,
        delay_ms: 0,
        param: None,
        oast_base: None,
    };
    // Spawned so the large scan future lives on the heap, not the
    // caller's stack (CLI main and tests have small stacks).
    let scan_state = state.clone();
    let scan = tokio::spawn(async move { scanner::run_active(&scan_state, &options).await }).await;
    let scan = match scan {
        Ok(inner) => inner,
        Err(error) => Err(anyhow::anyhow!("hunt scan task failed: {error}")),
    };
    match scan {
        Ok(outcome) => {
            let spent = state
                .store
                .lock()
                .unwrap()
                .hunt_spend(hunt.id, outcome.requests_sent as i64)?;
            let result = format!(
                "sent {} requests, {} findings: {}",
                outcome.requests_sent,
                outcome.findings.len(),
                outcome
                    .findings
                    .iter()
                    .map(|f| f.check_id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            state
                .store
                .lock()
                .unwrap()
                .hunt_proposal_set(proposal_id, "done", &result, actor)?;
            if spent >= hunt.budget {
                state
                    .store
                    .lock()
                    .unwrap()
                    .hunt_set_status(hunt.id, "done", actor)?;
            }
            Ok(serde_json::json!({
                "proposal_id": proposal_id,
                "hunt_id": hunt.id,
                "requests_sent": outcome.requests_sent,
                "findings": outcome.findings,
                "spent": spent,
                "budget": hunt.budget,
            }))
        }
        Err(e) => {
            state.store.lock().unwrap().hunt_proposal_set(
                proposal_id,
                "failed",
                &format!("{e:#}"),
                actor,
            )?;
            Err(e)
        }
    }
}

pub fn hunt_reject(state: &Arc<AppState>, proposal_id: i64, actor: &str) -> Result<()> {
    state.store.lock().unwrap().hunt_proposal_set(
        proposal_id,
        "rejected",
        "rejected by human",
        actor,
    )
}

pub fn hunt_kill(state: &Arc<AppState>, hunt_id: i64, actor: &str) -> Result<()> {
    state
        .store
        .lock()
        .unwrap()
        .hunt_set_status(hunt_id, "killed", actor)
}

pub fn hunt_status(state: &Arc<AppState>, hunt_id: i64) -> Result<HuntStatus> {
    let store = state.store.lock().unwrap();
    let hunt = store
        .hunt_one(hunt_id)?
        .ok_or_else(|| anyhow!("hunt {hunt_id} not found"))?;
    let proposals = store.hunt_proposals(hunt_id)?;
    Ok(HuntStatus {
        remaining_budget: hunt.budget - hunt.spent,
        hunt,
        proposals,
    })
}

// ------------------------------------------------------------ planner loop

#[derive(Clone, Debug, Serialize)]
pub struct HuntPlanOutcome {
    pub hunt_id: i64,
    pub crawled_pages: usize,
    pub passive_total_findings: i64,
    pub proposals: Vec<serde_json::Value>,
    pub requests_sent_to_targets: usize,
}

/// Deterministic planner round: optional crawl + passive, then ranked
/// attack proposals from the site map, parameters, tech fingerprint
/// and scanner-brain history. Proposals queue as pending; planning
/// itself sends no active traffic. Any MCP agent or BYOK AI can add
/// its own proposals on top; neither is required.
pub async fn hunt_plan(
    state: &Arc<AppState>,
    hunt_id: i64,
    seed: Option<&str>,
    max_proposals: usize,
    actor: &str,
) -> Result<HuntPlanOutcome> {
    Box::pin(hunt_plan_inner(state, hunt_id, seed, max_proposals, actor)).await
}

async fn hunt_plan_inner(
    state: &Arc<AppState>,
    hunt_id: i64,
    seed: Option<&str>,
    max_proposals: usize,
    actor: &str,
) -> Result<HuntPlanOutcome> {
    let hunt = state
        .store
        .lock()
        .unwrap()
        .hunt_one(hunt_id)?
        .ok_or_else(|| anyhow!("hunt {hunt_id} not found"))?;
    if hunt.status != "running" {
        return Err(anyhow!("hunt {hunt_id} is {}, not running", hunt.status));
    }
    let mut crawled_pages = 0usize;
    if let Some(seed) = seed {
        let normalized = if seed.contains("://") {
            seed.to_string()
        } else {
            format!("https://{seed}")
        };
        let outcome = scanner::crawl(
            state,
            &scanner::CrawlOptions {
                seeds: vec![normalized],
                ..Default::default()
            },
        )
        .await?;
        crawled_pages = outcome.fetched;
    }
    let passive = scanner::run_passive(state, 5000)?;
    let (endpoints, findings) = {
        let store = state.store.lock().unwrap();
        store.sync_endpoints_from_history(&state.scope())?;
        (store.endpoints(None)?, store.findings(None, None, 5000)?)
    };
    let history = state
        .store
        .lock()
        .unwrap()
        .history(&fumbo_core::HistoryFilter {
            limit: Some(1000),
            ..Default::default()
        })?;
    let store_ref = state.store.clone();
    let brain = |checks: &[String], host: &str| {
        let fp = fumbo_core::v05::tech_fingerprint(&history, host);
        store_ref
            .lock()
            .unwrap()
            .brain_rank(checks, host, &fp)
            .unwrap_or_else(|_| {
                checks
                    .iter()
                    .map(|c| fumbo_core::v05::RankedCheck {
                        check: c.clone(),
                        score: 0.0,
                        note: "no history yet".into(),
                    })
                    .collect()
            })
    };
    let plans = fumbo_core::v05::plan_attacks(&endpoints, &findings, &brain, max_proposals);
    let remaining = (hunt.budget - hunt.spent).max(0);
    let mut proposals = Vec::new();
    for plan in &plans {
        let budget = plan.budget.min(remaining.max(1));
        let id = state.store.lock().unwrap().hunt_propose(
            hunt_id,
            &plan.title,
            &plan.url,
            &plan.checks,
            budget,
            &plan.rationale,
            actor,
        )?;
        proposals.push(serde_json::json!({
            "proposal_id": id,
            "title": plan.title,
            "url": plan.url,
            "checks": plan.checks,
            "budget": budget,
            "rationale": plan.rationale,
            "score": plan.score,
            "status": "pending",
        }));
    }
    state.store.lock().unwrap().audit(
        hunt_id,
        actor,
        "hunt_plan",
        &format!(
            "planner queued {} proposals (crawled {crawled_pages} pages, {} passive findings)",
            proposals.len(),
            passive.total_findings
        ),
    )?;
    Ok(HuntPlanOutcome {
        hunt_id,
        crawled_pages,
        passive_total_findings: passive.total_findings,
        proposals,
        requests_sent_to_targets: crawled_pages,
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct HuntRunOutcome {
    pub hunt_id: i64,
    pub planned: usize,
    pub approved_and_run: usize,
    pub requests_sent: usize,
    pub findings: Vec<serde_json::Value>,
    pub next_round_proposals: usize,
    pub remaining_budget: i64,
}

/// One full hunt round. Planning queues proposals; only the top
/// `approve_top` proposals run, and only because the caller (human at
/// CLI/UI, or a human-delegated agent) explicitly approved that many.
/// approve_top = 0 sends zero active traffic. After execution the
/// planner queues the next round from fresh evidence.
pub async fn hunt_run(
    state: &Arc<AppState>,
    hunt_id: i64,
    seed: Option<&str>,
    max_proposals: usize,
    approve_top: usize,
    actor: &str,
) -> Result<HuntRunOutcome> {
    Box::pin(hunt_run_inner(
        state,
        hunt_id,
        seed,
        max_proposals,
        approve_top,
        actor,
    ))
    .await
}

async fn hunt_run_inner(
    state: &Arc<AppState>,
    hunt_id: i64,
    seed: Option<&str>,
    max_proposals: usize,
    approve_top: usize,
    actor: &str,
) -> Result<HuntRunOutcome> {
    let plan = hunt_plan(state, hunt_id, seed, max_proposals, actor).await?;
    let mut requests_sent = 0usize;
    let mut findings = Vec::new();
    let mut run_count = 0usize;
    for proposal in plan.proposals.iter().take(approve_top) {
        let proposal_id = proposal["proposal_id"].as_i64().unwrap_or(0);
        let result = hunt_approve(state, proposal_id, actor).await?;
        run_count += 1;
        requests_sent += result["requests_sent"].as_u64().unwrap_or(0) as usize;
        if let Some(found) = result["findings"].as_array() {
            findings.extend(found.iter().cloned());
        }
    }
    // Next round proposals from the updated evidence, still pending.
    let next = if run_count > 0 {
        hunt_plan(state, hunt_id, None, max_proposals, actor)
            .await
            .map(|p| p.proposals.len())
            .unwrap_or(0)
    } else {
        0
    };
    let status = hunt_status(state, hunt_id)?;
    Ok(HuntRunOutcome {
        hunt_id,
        planned: plan.proposals.len(),
        approved_and_run: run_count,
        requests_sent,
        findings,
        next_round_proposals: next,
        remaining_budget: status.remaining_budget,
    })
}
