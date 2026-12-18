//! Phase 4 store: agent hunts with approval queue and audit log, session
//! users and token rules, saved searches. Same SQLite project file.
//! Cookie values for session users live in the project file like the
//! login macro does; listings never show them. Protect the .fumbo file.

use crate::phase4::TokenRule;
use crate::{now_secs, Store};
use anyhow::{anyhow, Result};
use rusqlite::params;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hunt {
    pub id: i64,
    pub goal: String,
    pub budget: i64,
    pub spent: i64,
    /// running, killed, done
    pub status: String,
    pub created: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HuntProposal {
    pub id: i64,
    pub hunt_id: i64,
    pub title: String,
    pub url: String,
    pub checks: Vec<String>,
    pub budget: i64,
    pub rationale: String,
    /// pending, approved, rejected, done, failed
    pub status: String,
    pub result: String,
    pub created: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub hunt_id: i64,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionUser {
    pub id: i64,
    pub name: String,
    pub note: String,
    pub created: i64,
    /// Cookie header value. Engine only, never serialized to UI/API.
    #[serde(skip_serializing)]
    pub cookie: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedSearch {
    pub id: i64,
    pub name: String,
    pub query: String,
    pub created: i64,
}

impl Store {
    // ------------------------------------------------------------ hunts
    pub fn hunt_create(&self, goal: &str, budget: i64) -> Result<i64> {
        if budget <= 0 {
            return Err(anyhow!("hunt budget must be above zero"));
        }
        self.conn().execute(
            "INSERT INTO hunts (goal,budget,spent,status,created) VALUES (?1,?2,0,'running',?3)",
            params![goal, budget, now_secs()],
        )?;
        let id = self.conn().last_insert_rowid();
        self.audit(
            id,
            "human",
            "hunt_start",
            &format!("goal={goal} budget={budget}"),
        )?;
        Ok(id)
    }

    pub fn hunt_one(&self, id: i64) -> Result<Option<Hunt>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT id,goal,budget,spent,status,created FROM hunts WHERE id = ?1")?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            return Ok(Some(Hunt {
                id: row.get(0)?,
                goal: row.get(1)?,
                budget: row.get(2)?,
                spent: row.get(3)?,
                status: row.get(4)?,
                created: row.get(5)?,
            }));
        }
        Ok(None)
    }

    pub fn hunts(&self, limit: i64) -> Result<Vec<Hunt>> {
        let mut stmt = self.conn().prepare(
            "SELECT id,goal,budget,spent,status,created FROM hunts ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 200)], |row| {
            Ok(Hunt {
                id: row.get(0)?,
                goal: row.get(1)?,
                budget: row.get(2)?,
                spent: row.get(3)?,
                status: row.get(4)?,
                created: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn hunt_set_status(&self, id: i64, status: &str, actor: &str) -> Result<()> {
        let changed = self.conn().execute(
            "UPDATE hunts SET status = ?1 WHERE id = ?2",
            params![status, id],
        )?;
        if changed == 0 {
            return Err(anyhow!("hunt {id} not found"));
        }
        self.audit(id, actor, &format!("hunt_{status}"), "")?;
        Ok(())
    }

    pub fn hunt_spend(&self, id: i64, requests: i64) -> Result<i64> {
        self.conn().execute(
            "UPDATE hunts SET spent = spent + ?1 WHERE id = ?2",
            params![requests, id],
        )?;
        let spent: i64 =
            self.conn()
                .query_row("SELECT spent FROM hunts WHERE id = ?1", params![id], |r| {
                    r.get(0)
                })?;
        Ok(spent)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn hunt_propose(
        &self,
        hunt_id: i64,
        title: &str,
        url: &str,
        checks: &[String],
        budget: i64,
        rationale: &str,
        actor: &str,
    ) -> Result<i64> {
        let hunt = self
            .hunt_one(hunt_id)?
            .ok_or_else(|| anyhow!("hunt {hunt_id} not found"))?;
        if hunt.status != "running" {
            return Err(anyhow!("hunt {hunt_id} is {}, not running", hunt.status));
        }
        self.conn().execute(
            "INSERT INTO hunt_proposals (hunt_id,title,url,checks,budget,rationale,status,result,created)
             VALUES (?1,?2,?3,?4,?5,?6,'pending','',?7)",
            params![
                hunt_id,
                title,
                url,
                serde_json::to_string(checks)?,
                budget,
                rationale,
                now_secs()
            ],
        )?;
        let id = self.conn().last_insert_rowid();
        self.audit(
            hunt_id,
            actor,
            "proposal_add",
            &format!(
                "proposal {id}: {title} {url} checks={} budget={budget}",
                checks.join(",")
            ),
        )?;
        Ok(id)
    }

    pub fn hunt_proposals(&self, hunt_id: i64) -> Result<Vec<HuntProposal>> {
        let mut stmt = self.conn().prepare(
            "SELECT id,hunt_id,title,url,checks,budget,rationale,status,result,created
             FROM hunt_proposals WHERE hunt_id = ?1 ORDER BY id",
        )?;
        let rows = stmt.query_map(params![hunt_id], |row| {
            let checks_text: String = row.get(4)?;
            Ok(HuntProposal {
                id: row.get(0)?,
                hunt_id: row.get(1)?,
                title: row.get(2)?,
                url: row.get(3)?,
                checks: serde_json::from_str(&checks_text).unwrap_or_default(),
                budget: row.get(5)?,
                rationale: row.get(6)?,
                status: row.get(7)?,
                result: row.get(8)?,
                created: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn hunt_proposal_one(&self, proposal_id: i64) -> Result<Option<HuntProposal>> {
        let mut stmt = self.conn().prepare(
            "SELECT id,hunt_id,title,url,checks,budget,rationale,status,result,created
             FROM hunt_proposals WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![proposal_id])?;
        if let Some(row) = rows.next()? {
            let checks_text: String = row.get(4)?;
            return Ok(Some(HuntProposal {
                id: row.get(0)?,
                hunt_id: row.get(1)?,
                title: row.get(2)?,
                url: row.get(3)?,
                checks: serde_json::from_str(&checks_text).unwrap_or_default(),
                budget: row.get(5)?,
                rationale: row.get(6)?,
                status: row.get(7)?,
                result: row.get(8)?,
                created: row.get(9)?,
            }));
        }
        Ok(None)
    }

    pub fn hunt_proposal_set(
        &self,
        proposal_id: i64,
        status: &str,
        result: &str,
        actor: &str,
    ) -> Result<()> {
        let proposal = self
            .hunt_proposal_one(proposal_id)?
            .ok_or_else(|| anyhow!("proposal {proposal_id} not found"))?;
        self.conn().execute(
            "UPDATE hunt_proposals SET status = ?1, result = ?2 WHERE id = ?3",
            params![status, result, proposal_id],
        )?;
        self.audit(
            proposal.hunt_id,
            actor,
            &format!("proposal_{status}"),
            &format!(
                "proposal {proposal_id}: {}",
                result.chars().take(300).collect::<String>()
            ),
        )?;
        Ok(())
    }

    // ------------------------------------------------------------ audit
    pub fn audit(&self, hunt_id: i64, actor: &str, action: &str, detail: &str) -> Result<i64> {
        self.conn().execute(
            "INSERT INTO audit_log (ts,hunt_id,actor,action,detail) VALUES (?1,?2,?3,?4,?5)",
            params![now_secs(), hunt_id, actor, action, detail],
        )?;
        Ok(self.conn().last_insert_rowid())
    }

    pub fn audit_log(&self, hunt_id: Option<i64>, limit: i64) -> Result<Vec<AuditEntry>> {
        let mut stmt = self.conn().prepare(
            "SELECT id,ts,hunt_id,actor,action,detail FROM audit_log
             WHERE (?1 IS NULL OR hunt_id = ?1) ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![hunt_id, limit.clamp(1, 1000)], |row| {
            Ok(AuditEntry {
                id: row.get(0)?,
                ts: row.get(1)?,
                hunt_id: row.get(2)?,
                actor: row.get(3)?,
                action: row.get(4)?,
                detail: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------ session users
    pub fn session_user_add(&self, name: &str, cookie: &str, note: &str) -> Result<i64> {
        self.conn().execute(
            "INSERT INTO session_users (name,cookie,note,created) VALUES (?1,?2,?3,?4)
             ON CONFLICT(name) DO UPDATE SET cookie = excluded.cookie, note = excluded.note",
            params![name, cookie, note, now_secs()],
        )?;
        let id: i64 = self.conn().query_row(
            "SELECT id FROM session_users WHERE name = ?1",
            params![name],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    pub fn session_users(&self) -> Result<Vec<SessionUser>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT id,name,cookie,note,created FROM session_users ORDER BY name")?;
        let rows = stmt.query_map([], |row| {
            Ok(SessionUser {
                id: row.get(0)?,
                name: row.get(1)?,
                cookie: row.get(2)?,
                note: row.get(3)?,
                created: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn session_user_remove(&self, name: &str) -> Result<()> {
        self.conn()
            .execute("DELETE FROM session_users WHERE name = ?1", params![name])?;
        Ok(())
    }

    // ------------------------------------------------------------ token rules
    pub fn token_rule_add(&self, rule: &TokenRule) -> Result<i64> {
        self.conn().execute(
            "INSERT INTO token_rules (name,kind,pattern,header_name,header_template,created)
             VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(name) DO UPDATE SET kind = excluded.kind, pattern = excluded.pattern,
               header_name = excluded.header_name, header_template = excluded.header_template",
            params![
                rule.name,
                rule.kind,
                rule.pattern,
                rule.header_name,
                rule.header_template,
                now_secs()
            ],
        )?;
        let id: i64 = self.conn().query_row(
            "SELECT id FROM token_rules WHERE name = ?1",
            params![rule.name],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    pub fn token_rules(&self) -> Result<Vec<TokenRule>> {
        let mut stmt = self.conn().prepare(
            "SELECT name,kind,pattern,header_name,header_template FROM token_rules ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TokenRule {
                name: row.get(0)?,
                kind: row.get(1)?,
                pattern: row.get(2)?,
                header_name: row.get(3)?,
                header_template: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn token_value_set(&self, name: &str, value: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO token_values (name,value,updated) VALUES (?1,?2,?3)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated = excluded.updated",
            params![name, value, now_secs()],
        )?;
        Ok(())
    }

    pub fn token_value(&self, name: &str) -> Result<Option<String>> {
        let value: Option<String> = self
            .conn()
            .query_row(
                "SELECT value FROM token_values WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .ok();
        Ok(value)
    }

    // ------------------------------------------------------------ saved searches
    pub fn saved_search_add(&self, name: &str, query: &str) -> Result<i64> {
        self.conn().execute(
            "INSERT INTO saved_searches (name,query,created) VALUES (?1,?2,?3)
             ON CONFLICT(name) DO UPDATE SET query = excluded.query",
            params![name, query, now_secs()],
        )?;
        let id: i64 = self.conn().query_row(
            "SELECT id FROM saved_searches WHERE name = ?1",
            params![name],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    pub fn saved_searches(&self) -> Result<Vec<SavedSearch>> {
        let mut stmt = self
            .conn()
            .prepare("SELECT id,name,query,created FROM saved_searches ORDER BY name")?;
        let rows = stmt.query_map([], |row| {
            Ok(SavedSearch {
                id: row.get(0)?,
                name: row.get(1)?,
                query: row.get(2)?,
                created: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}
