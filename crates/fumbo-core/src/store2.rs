//! Phase 2 store extensions: findings, site map endpoints, Organizer,
//! cookie jar and session configuration. Same SQLite project file.

use crate::findings::{Finding, NewFinding};
use crate::{now_secs, HistoryFilter, Scope, Store};
use anyhow::Result;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Endpoint {
    pub id: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub method: String,
    pub params: Vec<String>,
    pub status: Option<u16>,
    pub in_scope: bool,
    pub source: String,
    pub last_seen: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OrganizerCollection {
    pub id: i64,
    pub name: String,
    pub created: i64,
    pub item_count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OrganizerItem {
    pub id: i64,
    pub collection_id: i64,
    pub collection: String,
    pub history_id: i64,
    pub note: String,
    pub color: String,
    pub tags: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cookie {
    pub name: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub host_only: bool,
    pub updated: i64,
    /// Value is only returned to the scanner engine, never listed in UI/API.
    #[serde(skip_serializing)]
    pub value: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SessionConfig {
    pub login_history_ids: Vec<i64>,
    pub check_url: String,
    pub expected_text: String,
}

impl Store {
    // ------------------------------------------------------------ findings
    /// Insert a finding, or bump count/last_seen if the dedup key exists.
    /// Returns (finding id, true when newly created).
    pub fn upsert_finding(&self, f: &NewFinding) -> Result<(i64, bool)> {
        let key = f.dedup_key();
        let existing: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM findings WHERE dedup_key = ?1",
                params![key],
                |r| r.get(0),
            )
            .ok();
        let now = now_secs();
        if let Some(id) = existing {
            self.conn.execute(
                "UPDATE findings SET last_seen = ?1, count = count + 1, evidence = ?2, history_id = ?3 WHERE id = ?4",
                params![now, f.evidence, f.history_id, id],
            )?;
            return Ok((id, false));
        }
        self.conn.execute(
            "INSERT INTO findings (check_id,title,severity,confidence,host,path,param,evidence,cwe,remediation,history_id,source,dedup_key,first_seen,last_seen,count)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?14,1)",
            params![
                f.check_id, f.title, f.severity, f.confidence, f.host, f.path, f.param,
                f.evidence, f.cwe, f.remediation, f.history_id, f.source, key, now
            ],
        )?;
        Ok((self.conn.last_insert_rowid(), true))
    }

    pub fn findings(
        &self,
        severity: Option<&str>,
        host: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Finding>> {
        let mut sql = String::from(
            "SELECT id,check_id,title,severity,confidence,host,path,param,evidence,cwe,remediation,history_id,source,first_seen,last_seen,count FROM findings WHERE 1=1",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(s) = severity {
            sql.push_str(" AND severity = ?");
            args.push(s.to_lowercase().into());
        }
        if let Some(h) = host {
            sql.push_str(" AND host LIKE ?");
            args.push(format!("%{h}%").into());
        }
        sql.push_str(
            " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id DESC LIMIT ?",
        );
        args.push(limit.clamp(1, 5000).into());
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |row| {
            Ok(Finding {
                id: row.get(0)?,
                check_id: row.get(1)?,
                title: row.get(2)?,
                severity: row.get(3)?,
                confidence: row.get(4)?,
                host: row.get(5)?,
                path: row.get(6)?,
                param: row.get(7)?,
                evidence: row.get(8)?,
                cwe: row.get(9)?,
                remediation: row.get(10)?,
                history_id: row.get(11)?,
                source: row.get(12)?,
                first_seen: row.get(13)?,
                last_seen: row.get(14)?,
                count: row.get(15)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn finding_one(&self, id: i64) -> Result<Option<Finding>> {
        Ok(self
            .findings(None, None, 5000)?
            .into_iter()
            .find(|f| f.id == id))
    }

    pub fn findings_count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))?)
    }

    // ------------------------------------------------------------ endpoints / site map
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_endpoint(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        path: &str,
        method: &str,
        params_list: &[String],
        status: Option<u16>,
        in_scope: bool,
        source: &str,
    ) -> Result<()> {
        let path = path.split('?').next().unwrap_or(path).to_string();
        let existing: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT id, params FROM endpoints WHERE scheme=?1 AND host=?2 AND port=?3 AND path=?4 AND method=?5",
                params![scheme, host, port, path, method.to_uppercase()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        let now = now_secs();
        if let Some((id, old_params)) = existing {
            let mut merged: Vec<String> = serde_json::from_str(&old_params).unwrap_or_default();
            for p in params_list {
                if !merged.contains(p) {
                    merged.push(p.clone());
                }
            }
            merged.sort();
            self.conn.execute(
                "UPDATE endpoints SET params=?1, status=COALESCE(?2,status), in_scope=?3, source=?4, last_seen=?5 WHERE id=?6",
                params![serde_json::to_string(&merged)?, status.map(|s| s as i64), in_scope as i64, source, now, id],
            )?;
        } else {
            let mut params_sorted = params_list.to_vec();
            params_sorted.sort();
            params_sorted.dedup();
            self.conn.execute(
                "INSERT INTO endpoints (scheme,host,port,path,method,params,status,in_scope,source,last_seen)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    scheme, host, port, path, method.to_uppercase(),
                    serde_json::to_string(&params_sorted)?,
                    status.map(|s| s as i64), in_scope as i64, source, now
                ],
            )?;
        }
        Ok(())
    }

    pub fn endpoints(&self, host: Option<&str>) -> Result<Vec<Endpoint>> {
        let mut sql = String::from(
            "SELECT id,scheme,host,port,path,method,params,status,in_scope,source,last_seen FROM endpoints",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(h) = host {
            sql.push_str(" WHERE host LIKE ?");
            args.push(format!("%{h}%").into());
        }
        sql.push_str(" ORDER BY host, path, method LIMIT 5000");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |row| {
            let params_json: String = row.get(6)?;
            Ok(Endpoint {
                id: row.get(0)?,
                scheme: row.get(1)?,
                host: row.get(2)?,
                port: row.get::<_, i64>(3)? as u16,
                path: row.get(4)?,
                method: row.get(5)?,
                params: serde_json::from_str(&params_json).unwrap_or_default(),
                status: row.get::<_, Option<i64>>(7)?.map(|s| s as u16),
                in_scope: row.get::<_, i64>(8)? != 0,
                source: row.get(9)?,
                last_seen: row.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Fold history into the endpoint inventory so proxied traffic shows in
    /// the site map even before a crawl.
    pub fn sync_endpoints_from_history(&self, scope: &Scope) -> Result<usize> {
        let entries = self.history(&HistoryFilter {
            limit: Some(5000),
            ..Default::default()
        })?;
        let mut count = 0;
        for e in &entries {
            // Discovery guesses stay out of the site map unless found;
            // found ones were upserted by the discovery run itself.
            if e.source == "discovery" {
                continue;
            }
            let params_list = crate::web::Url::parse(&format!(
                "{}://{}{}",
                e.scheme,
                e.host,
                if e.path.starts_with('/') {
                    e.path.clone()
                } else {
                    format!("/{}", e.path)
                }
            ))
            .map(|u| u.param_names())
            .unwrap_or_default();
            self.upsert_endpoint(
                &e.scheme,
                &e.host,
                e.port,
                &e.path,
                &e.method,
                &params_list,
                e.status,
                scope.is_empty() || scope.allows(&e.host),
                &e.source,
            )?;
            count += 1;
        }
        Ok(count)
    }

    /// Site map tree: host -> nested path segments, leaves carry endpoint
    /// detail (methods, params, statuses, in-scope).
    pub fn sitemap_tree(&self) -> Result<serde_json::Value> {
        let endpoints = self.endpoints(None)?;
        // host -> path -> Vec<Endpoint>
        let mut by_host: BTreeMap<String, BTreeMap<String, Vec<Endpoint>>> = BTreeMap::new();
        for ep in endpoints {
            by_host
                .entry(ep.host.clone())
                .or_default()
                .entry(ep.path.clone())
                .or_default()
                .push(ep);
        }
        let mut hosts = Vec::new();
        for (host, paths) in by_host {
            let in_scope = paths.values().flatten().any(|e| e.in_scope);
            let mut root = serde_json::json!({"name": "/", "children": [], "endpoints": []});
            for (path, eps) in &paths {
                insert_path(&mut root, path, eps);
            }
            hosts.push(serde_json::json!({
                "host": host,
                "in_scope": in_scope,
                "endpoint_count": paths.len(),
                "tree": root,
            }));
        }
        Ok(serde_json::json!({"hosts": hosts}))
    }

    // ------------------------------------------------------------ organizer
    pub fn organizer_create(&self, name: &str) -> Result<i64> {
        self.conn.execute(
            "INSERT OR IGNORE INTO organizer_collections (name, created) VALUES (?1, ?2)",
            params![name, now_secs()],
        )?;
        let id: i64 = self.conn.query_row(
            "SELECT id FROM organizer_collections WHERE name = ?1",
            params![name],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    pub fn organizer_collections(&self) -> Result<Vec<OrganizerCollection>> {
        let mut stmt = self.conn.prepare(
            "SELECT c.id, c.name, c.created, COUNT(i.id) FROM organizer_collections c
             LEFT JOIN organizer_items i ON i.collection_id = c.id
             GROUP BY c.id ORDER BY c.name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(OrganizerCollection {
                id: row.get(0)?,
                name: row.get(1)?,
                created: row.get(2)?,
                item_count: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn organizer_add(
        &self,
        collection: &str,
        history_id: i64,
        note: &str,
        color: &str,
        tags: &str,
    ) -> Result<i64> {
        let collection_id = self.organizer_create(collection)?;
        self.conn.execute(
            "INSERT INTO organizer_items (collection_id,history_id,note,color,tags,created)
             VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(collection_id,history_id) DO UPDATE SET note=?3, color=?4, tags=?5",
            params![collection_id, history_id, note, color, tags, now_secs()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn organizer_items(&self, collection: Option<&str>) -> Result<Vec<OrganizerItem>> {
        let mut sql = String::from(
            "SELECT i.id, i.collection_id, c.name, i.history_id, i.note, i.color, i.tags,
                    COALESCE(h.method,''), COALESCE(h.host,''), COALESCE(h.path,''), h.status
             FROM organizer_items i
             JOIN organizer_collections c ON c.id = i.collection_id
             LEFT JOIN history h ON h.id = i.history_id",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(name) = collection {
            sql.push_str(" WHERE c.name = ?");
            args.push(name.to_string().into());
        }
        sql.push_str(" ORDER BY c.name, i.id DESC LIMIT 1000");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |row| {
            Ok(OrganizerItem {
                id: row.get(0)?,
                collection_id: row.get(1)?,
                collection: row.get(2)?,
                history_id: row.get(3)?,
                note: row.get(4)?,
                color: row.get(5)?,
                tags: row.get(6)?,
                method: row.get(7)?,
                host: row.get(8)?,
                path: row.get(9)?,
                status: row.get::<_, Option<i64>>(10)?.map(|s| s as u16),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn organizer_remove(&self, item_id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM organizer_items WHERE id = ?1",
            params![item_id],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------ cookie jar
    /// Store cookies from Set-Cookie response headers for a host.
    pub fn store_cookies(&self, host: &str, set_cookie_headers: &[String]) -> Result<usize> {
        let mut stored = 0;
        for header in set_cookie_headers {
            let mut parts = header.split(';');
            let Some(first) = parts.next() else { continue };
            let Some((name, value)) = first.split_once('=') else {
                continue;
            };
            let name = name.trim().to_string();
            let value = value.trim().to_string();
            if name.is_empty() {
                continue;
            }
            let mut domain = host.to_lowercase();
            let mut host_only = true;
            let mut path = "/".to_string();
            let mut secure = false;
            let mut http_only = false;
            for attr in parts {
                let attr = attr.trim();
                let lower = attr.to_lowercase();
                if let Some(d) = lower.strip_prefix("domain=") {
                    domain = d.trim_start_matches('.').to_string();
                    host_only = false;
                } else if let Some(p) = attr
                    .strip_prefix("path=")
                    .or_else(|| attr.strip_prefix("Path="))
                {
                    path = p.to_string();
                } else if lower == "secure" {
                    secure = true;
                } else if lower == "httponly" {
                    http_only = true;
                }
            }
            if value.is_empty() {
                self.conn.execute(
                    "DELETE FROM cookies WHERE name=?1 AND domain=?2 AND path=?3",
                    params![name, domain, path],
                )?;
                continue;
            }
            self.conn.execute(
                "INSERT INTO cookies (name,value,domain,path,secure,http_only,host_only,updated)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT(name,domain,path) DO UPDATE SET value=?2, secure=?5, http_only=?6, host_only=?7, updated=?8",
                params![name, value, domain, path, secure as i64, http_only as i64, host_only as i64, now_secs()],
            )?;
            stored += 1;
        }
        Ok(stored)
    }

    pub fn cookies(&self) -> Result<Vec<Cookie>> {
        let mut stmt = self.conn.prepare(
            "SELECT name,value,domain,path,secure,http_only,host_only,updated FROM cookies ORDER BY domain,name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Cookie {
                name: row.get(0)?,
                value: row.get(1)?,
                domain: row.get(2)?,
                path: row.get(3)?,
                secure: row.get::<_, i64>(4)? != 0,
                http_only: row.get::<_, i64>(5)? != 0,
                host_only: row.get::<_, i64>(6)? != 0,
                updated: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Cookie header value for a request, honoring domain, path and Secure.
    pub fn cookie_header(&self, scheme: &str, host: &str, path: &str) -> Result<Option<String>> {
        let host = host.to_lowercase();
        let pairs: Vec<String> = self
            .cookies()?
            .into_iter()
            .filter(|c| {
                let domain_ok = if c.host_only {
                    host == c.domain
                } else {
                    host == c.domain || host.ends_with(&format!(".{}", c.domain))
                };
                let path_ok = path.starts_with(&c.path);
                let secure_ok = !c.secure || scheme.eq_ignore_ascii_case("https");
                domain_ok && path_ok && secure_ok
            })
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        if pairs.is_empty() {
            Ok(None)
        } else {
            Ok(Some(pairs.join("; ")))
        }
    }

    pub fn clear_cookies(&self) -> Result<()> {
        self.conn.execute("DELETE FROM cookies", [])?;
        Ok(())
    }

    // ------------------------------------------------------------ session config
    pub fn session_config(&self) -> Result<SessionConfig> {
        let row = self.conn.query_row(
            "SELECT login_history_ids, check_url, expected_text FROM session_config WHERE id = 1",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        );
        match row {
            Ok((ids, check_url, expected_text)) => Ok(SessionConfig {
                login_history_ids: serde_json::from_str(&ids).unwrap_or_default(),
                check_url,
                expected_text,
            }),
            Err(_) => Ok(SessionConfig::default()),
        }
    }

    pub fn set_session_config(&self, config: &SessionConfig) -> Result<()> {
        self.conn.execute(
            "INSERT INTO session_config (id,login_history_ids,check_url,expected_text)
             VALUES (1,?1,?2,?3)
             ON CONFLICT(id) DO UPDATE SET login_history_ids=?1, check_url=?2, expected_text=?3",
            params![
                serde_json::to_string(&config.login_history_ids)?,
                config.check_url,
                config.expected_text
            ],
        )?;
        Ok(())
    }
}

fn insert_path(node: &mut serde_json::Value, path: &str, endpoints: &[Endpoint]) {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    insert_segments(node, &segments, endpoints);
}

fn insert_segments(node: &mut serde_json::Value, segments: &[&str], endpoints: &[Endpoint]) {
    if segments.is_empty() {
        let list: Vec<serde_json::Value> = endpoints
            .iter()
            .map(|e| {
                serde_json::json!({
                    "scheme": e.scheme, "port": e.port, "method": e.method,
                    "params": e.params, "status": e.status,
                    "in_scope": e.in_scope, "source": e.source,
                })
            })
            .collect();
        node["endpoints"] = serde_json::Value::Array(list);
        return;
    }
    let name = segments[0];
    let children = node["children"].as_array_mut().unwrap();
    let idx = match children.iter().position(|c| c["name"] == name) {
        Some(i) => i,
        None => {
            children.push(serde_json::json!({"name": name, "children": [], "endpoints": []}));
            children.len() - 1
        }
    };
    insert_segments(&mut children[idx], &segments[1..], endpoints);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::NewFinding;

    fn sample_finding() -> NewFinding {
        NewFinding {
            check_id: "missing-csp".into(),
            title: "Missing CSP".into(),
            severity: "low".into(),
            confidence: "firm".into(),
            host: "h.test".into(),
            path: "/a?x=1".into(),
            param: String::new(),
            evidence: "none".into(),
            cwe: "CWE-693".into(),
            remediation: "add it".into(),
            history_id: 1,
            source: "passive".into(),
        }
    }

    #[test]
    fn findings_dedup_and_filter() {
        let store = Store::open_memory().unwrap();
        let (id, created) = store.upsert_finding(&sample_finding()).unwrap();
        assert!(created);
        let (id2, created2) = store.upsert_finding(&sample_finding()).unwrap();
        assert!(!created2);
        assert_eq!(id, id2);
        let all = store.findings(None, None, 10).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].count, 2);
        assert_eq!(store.findings(Some("low"), None, 10).unwrap().len(), 1);
        assert_eq!(store.findings(Some("high"), None, 10).unwrap().len(), 0);
    }

    #[test]
    fn endpoints_sitemap_organizer_cookies_session() {
        let store = Store::open_memory().unwrap();
        store
            .upsert_endpoint(
                "http",
                "h.test",
                80,
                "/a/b",
                "GET",
                &["id".into()],
                Some(200),
                true,
                "crawler",
            )
            .unwrap();
        store
            .upsert_endpoint(
                "http",
                "h.test",
                80,
                "/a/b",
                "GET",
                &["q".into()],
                Some(200),
                true,
                "crawler",
            )
            .unwrap();
        store
            .upsert_endpoint(
                "http",
                "h.test",
                80,
                "/a/c",
                "POST",
                &["user".into()],
                Some(302),
                true,
                "form",
            )
            .unwrap();
        let eps = store.endpoints(None).unwrap();
        assert_eq!(eps.len(), 2);
        assert_eq!(eps[0].params, vec!["id".to_string(), "q".to_string()]);
        let tree = store.sitemap_tree().unwrap();
        assert_eq!(tree["hosts"][0]["host"], "h.test");
        assert_eq!(tree["hosts"][0]["endpoint_count"], 2);

        let req = crate::parse_raw_message(b"GET /a/b HTTP/1.1\r\nHost: h.test\r\n\r\n").unwrap();
        let resp = crate::parse_raw_message(b"HTTP/1.1 200 OK\r\n\r\nok").unwrap();
        let hid = store
            .add_history("proxy", "http", "h.test", 80, &req, Some(&resp), 1, "")
            .unwrap();
        store
            .organizer_add("interesting", hid, "look here", "red", "auth")
            .unwrap();
        let items = store.organizer_items(Some("interesting")).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].note, "look here");
        assert_eq!(items[0].host, "h.test");

        store
            .store_cookies(
                "h.test",
                &[
                    "session=abc123; Path=/; HttpOnly".into(),
                    "pref=dark; Domain=h.test; Secure".into(),
                ],
            )
            .unwrap();
        assert_eq!(
            store
                .cookie_header("http", "h.test", "/a")
                .unwrap()
                .unwrap(),
            "session=abc123"
        );
        let https_header = store
            .cookie_header("https", "sub.h.test", "/a")
            .unwrap()
            .unwrap();
        assert!(https_header.contains("pref=dark"));
        assert!(
            !https_header.contains("session="),
            "host-only cookie must not leak to subdomain check is domain-based: {https_header}"
        );

        let cfg = SessionConfig {
            login_history_ids: vec![hid],
            check_url: "http://h.test/me".into(),
            expected_text: "logout".into(),
        };
        store.set_session_config(&cfg).unwrap();
        assert_eq!(store.session_config().unwrap().login_history_ids, vec![hid]);
    }
}
