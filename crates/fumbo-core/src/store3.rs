//! Phase 3 store: OAST tokens/interactions, WebSocket frames, DOM reports.

use crate::{now_secs, Store};
use anyhow::Result;
use rusqlite::params;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct OastInteraction {
    pub id: i64,
    pub ts: i64,
    pub token: String,
    pub protocol: String, // http or dns
    pub source_ip: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WsFrame {
    pub id: i64,
    pub ts: i64,
    pub history_id: i64,
    pub direction: String, // client or server
    pub opcode: i64,
    pub payload: String,
    pub length: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DomReport {
    pub id: i64,
    pub ts: i64,
    pub page_url: String,
    pub sink: String,
    pub source: String,
    pub detail: String,
}

/// Unguessable-enough token for a self-hosted collaborator: time, pid and
/// a counter hashed. Not a secret, just unique per probe.
pub fn oast_token(seed: &str) -> String {
    use sha2::{Digest, Sha256};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let digest = Sha256::digest(format!("{seed}-{nanos}-{}", std::process::id()).as_bytes());
    digest.iter().take(10).map(|b| format!("{b:02x}")).collect()
}

impl Store {
    pub fn oast_register(&self, token: &str, note: &str) -> Result<()> {
        self.conn().execute(
            "INSERT OR IGNORE INTO oast_tokens (token, note, created) VALUES (?1,?2,?3)",
            params![token, note, now_secs()],
        )?;
        Ok(())
    }

    pub fn oast_record(
        &self,
        token: &str,
        protocol: &str,
        source_ip: &str,
        detail: &str,
    ) -> Result<i64> {
        self.conn().execute(
            "INSERT INTO oast_interactions (ts,token,protocol,source_ip,detail) VALUES (?1,?2,?3,?4,?5)",
            params![now_secs(), token, protocol, source_ip, detail.chars().take(1000).collect::<String>()],
        )?;
        Ok(self.conn().last_insert_rowid())
    }

    pub fn oast_interactions(
        &self,
        token: Option<&str>,
        limit: i64,
    ) -> Result<Vec<OastInteraction>> {
        let mut stmt = self.conn().prepare(
            "SELECT id,ts,token,protocol,source_ip,detail FROM oast_interactions
             WHERE (?1 IS NULL OR token = ?1) ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![token, limit.clamp(1, 1000)], |row| {
            Ok(OastInteraction {
                id: row.get(0)?,
                ts: row.get(1)?,
                token: row.get(2)?,
                protocol: row.get(3)?,
                source_ip: row.get(4)?,
                detail: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn oast_has_interaction(&self, token: &str) -> Result<bool> {
        let count: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM oast_interactions WHERE token = ?1",
            params![token],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn ws_add_frame(
        &self,
        history_id: i64,
        direction: &str,
        opcode: i64,
        payload: &[u8],
    ) -> Result<i64> {
        let text = String::from_utf8_lossy(payload)
            .chars()
            .take(4000)
            .collect::<String>();
        self.conn().execute(
            "INSERT INTO ws_frames (ts,history_id,direction,opcode,payload,length) VALUES (?1,?2,?3,?4,?5,?6)",
            params![now_secs(), history_id, direction, opcode, text, payload.len() as i64],
        )?;
        Ok(self.conn().last_insert_rowid())
    }

    pub fn ws_frames(&self, history_id: Option<i64>, limit: i64) -> Result<Vec<WsFrame>> {
        let mut stmt = self.conn().prepare(
            "SELECT id,ts,history_id,direction,opcode,payload,length FROM ws_frames
             WHERE (?1 IS NULL OR history_id = ?1) ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![history_id, limit.clamp(1, 1000)], |row| {
            Ok(WsFrame {
                id: row.get(0)?,
                ts: row.get(1)?,
                history_id: row.get(2)?,
                direction: row.get(3)?,
                opcode: row.get(4)?,
                payload: row.get(5)?,
                length: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn dom_add_report(
        &self,
        page_url: &str,
        sink: &str,
        source: &str,
        detail: &str,
    ) -> Result<i64> {
        self.conn().execute(
            "INSERT INTO dom_reports (ts,page_url,sink,source,detail) VALUES (?1,?2,?3,?4,?5)",
            params![
                now_secs(),
                page_url,
                sink,
                source,
                detail.chars().take(1000).collect::<String>()
            ],
        )?;
        Ok(self.conn().last_insert_rowid())
    }

    pub fn dom_reports(&self, limit: i64) -> Result<Vec<DomReport>> {
        let mut stmt = self.conn().prepare(
            "SELECT id,ts,page_url,sink,source,detail FROM dom_reports ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 1000)], |row| {
            Ok(DomReport {
                id: row.get(0)?,
                ts: row.get(1)?,
                page_url: row.get(2)?,
                sink: row.get(3)?,
                source: row.get(4)?,
                detail: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}
