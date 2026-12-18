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
