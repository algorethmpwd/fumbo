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
        if let Ok(settings) = store.tls_settings() {
            crate::client::set_tls_settings(settings);
        }
        Ok(Arc::new(AppState {
            store: Arc::new(Mutex::new(store)),
            scope: RwLock::new(scope),
            rules: RwLock::new(rules),
            intercept_on: RwLock::new(false),
            out_of_scope,
            insecure_upstream,
            ca,
            pending: Mutex::new(HashMap::new()),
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
    /// Proxy decision: empty scope intercepts everything (learning mode).
    pub fn proxy_in_scope(&self, host: &str) -> bool {
        let scope = self.scope();
        scope.is_empty() || scope.allows(host)
    }
}
