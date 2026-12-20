use crate::ca::Ca;
use fumbo_core::{MatchReplaceRule, Scope, Store};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::oneshot;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutOfScope {
    /// Tunnel or forward without intercepting or storing.
    Passthrough,
    /// Refuse the connection with 403.
    Refuse,
}

pub enum InterceptDecision {
    Forward(Option<String>),
    Drop,
}

/// WebSocket hold-and-edit: one held frame awaiting forward/edit/drop.
#[derive(Clone, Serialize)]
pub struct PendingWsFrame {
    pub id: u64,
    pub history_id: i64,
    pub direction: String,
    pub opcode: u8,
    pub payload: String,
}

#[derive(Clone, Serialize)]
pub struct PendingIntercept {
    pub id: u64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub raw: String,
    pub held_at_ms: i64,
}

/// Live intercept diagnostics, so the Intercept page can say WHY
/// nothing is held: no traffic reached the proxy (FoxyProxy off or
/// bypassing localhost), last host out of scope, or TLS failed
/// (usually the Fumbo CA is not trusted yet).
#[derive(Clone, Default, Serialize)]
pub struct InterceptDiag {
    pub proxy_requests: u64,
    pub connect_requests: u64,
    pub tls_handshakes: u64,
    pub tls_errors: u64,
    pub held_total: u64,
    pub forwarded: u64,
    pub dropped: u64,
    pub out_of_scope: u64,
    pub last_scheme: String,
    pub last_host: String,
    pub last_in_scope: bool,
    pub last_reason: String,
    pub last_seen_ms: i64,
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub struct AppState {
    pub store: Arc<Mutex<Store>>,
    pub scope: RwLock<Scope>,
    pub rules: RwLock<Vec<MatchReplaceRule>>,
    pub intercept_on: RwLock<bool>,
    pub out_of_scope: OutOfScope,
    pub insecure_upstream: bool,
    pub ca: Arc<Ca>,
    pub pending: Mutex<HashMap<u64, (PendingIntercept, oneshot::Sender<InterceptDecision>)>>,
    pub diag: Mutex<InterceptDiag>,
    pub next_pending: Mutex<u64>,
    /// Built-in labs started from the UI/API: id -> (url, state).
    pub labs: Mutex<HashMap<String, (String, crate::labs::LabState)>>,
    /// WebSocket hold-and-edit toggle and held frames.
    pub ws_hold_on: RwLock<bool>,
    pub ws_pending: Mutex<HashMap<u64, (PendingWsFrame, oneshot::Sender<InterceptDecision>)>>,
    pub next_ws_pending: Mutex<u64>,
    /// Collaborator (OAST) listener addresses, set by serve when started.
    pub oast_listeners: RwLock<Vec<(String, String)>>,
}

impl AppState {
    pub fn new(
        store: Store,
        ca: Arc<Ca>,
        out_of_scope: OutOfScope,
        insecure_upstream: bool,
    ) -> anyhow::Result<Arc<Self>> {
        let scope = store.scope()?;
        let rules = store.rules()?;
        // Intercept toggle persists in the project, so reopening
        // Fumbo does not silently turn it off.
        let intercept_on = store
            .setting_get("intercept")
            .ok()
            .flatten()
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if let Ok(settings) = store.tls_settings() {
            crate::client::set_tls_settings(settings);
        }
        Ok(Arc::new(AppState {
            store: Arc::new(Mutex::new(store)),
            scope: RwLock::new(scope),
            rules: RwLock::new(rules),
            intercept_on: RwLock::new(intercept_on),
            out_of_scope,
            insecure_upstream,
            ca,
            pending: Mutex::new(HashMap::new()),
            diag: Mutex::new(InterceptDiag::default()),
            next_pending: Mutex::new(1),
            labs: Mutex::new(HashMap::new()),
            ws_hold_on: RwLock::new(false),
            ws_pending: Mutex::new(HashMap::new()),
            next_ws_pending: Mutex::new(1),
            oast_listeners: RwLock::new(Vec::new()),
        }))
    }

    pub fn scope(&self) -> Scope {
        self.scope.read().unwrap().clone()
    }
    pub fn set_scope(&self, scope: Scope) -> anyhow::Result<()> {
        self.store.lock().unwrap().set_scope(&scope)?;
        *self.scope.write().unwrap() = scope;
        Ok(())
    }
    pub fn refresh_rules(&self) -> anyhow::Result<()> {
        let rules = self.store.lock().unwrap().rules()?;
        *self.rules.write().unwrap() = rules;
        Ok(())
    }
    pub fn rules(&self) -> Vec<MatchReplaceRule> {
        self.rules.read().unwrap().clone()
    }
    pub fn intercept_on(&self) -> bool {
        *self.intercept_on.read().unwrap()
    }

    /// Set + persist the toggle. Turning intercept OFF forwards
    /// everything currently held, so the browser never hangs.
    /// Returns how many held requests were released.
    pub fn set_intercept(&self, on: bool) -> usize {
        *self.intercept_on.write().unwrap() = on;
        let _ = self
            .store
            .lock()
            .unwrap()
            .setting_set("intercept", if on { "1" } else { "0" });
        if on {
            0
        } else {
            self.decide_all(InterceptDecision::Forward(None))
        }
    }

    pub fn pending_sorted(&self) -> Vec<PendingIntercept> {
        let mut pending: Vec<PendingIntercept> = self
            .pending
            .lock()
            .unwrap()
            .values()
            .map(|(p, _)| p.clone())
            .collect();
        pending.sort_by_key(|p| p.id);
        pending
    }

    /// Forward/drop one held request. False if id already gone.
    pub fn decide(&self, id: u64, decision: InterceptDecision) -> bool {
        let entry = self.pending.lock().unwrap().remove(&id);
        match entry {
            Some((_, tx)) => {
                let mut diag = self.diag.lock().unwrap();
                match decision {
                    InterceptDecision::Drop => diag.dropped += 1,
                    InterceptDecision::Forward(_) => diag.forwarded += 1,
                }
                drop(diag);
                let _ = tx.send(decision);
                true
            }
            None => false,
        }
    }

    pub fn decide_all(&self, decision: InterceptDecision) -> usize {
        let ids: Vec<u64> = self.pending_sorted().iter().map(|p| p.id).collect();
        let mut released = 0;
        for id in ids {
            // Forward(None)/Drop are not Clone; rebuild per request.
            let d = match &decision {
                InterceptDecision::Drop => InterceptDecision::Drop,
                InterceptDecision::Forward(_) => InterceptDecision::Forward(None),
            };
            if self.decide(id, d) {
                released += 1;
            }
        }
        released
    }

    pub fn note_proxy(&self, scheme: &str, host: &str, in_scope: bool, reason: &str) {
        let mut diag = self.diag.lock().unwrap();
        diag.proxy_requests += 1;
        if scheme == "connect" {
            diag.connect_requests += 1;
        }
        if !in_scope {
            diag.out_of_scope += 1;
        }
        diag.last_scheme = scheme.to_string();
        diag.last_host = host.to_string();
        diag.last_in_scope = in_scope;
        diag.last_reason = reason.to_string();
        diag.last_seen_ms = now_ms();
    }

    pub fn diag(&self) -> InterceptDiag {
        self.diag.lock().unwrap().clone()
    }

    /// Proxy decision: empty scope intercepts everything (learning mode).
    pub fn proxy_in_scope(&self, host: &str) -> bool {
        let scope = self.scope();
        scope.is_empty() || scope.allows(host)
    }
}
