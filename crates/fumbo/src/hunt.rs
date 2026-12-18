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
