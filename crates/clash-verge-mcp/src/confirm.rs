//! Single-use, expiring confirmation tokens for destructive operations.
//!
//! A destructive tool call does not execute: it returns a token describing
//! the exact pending action. `confirm_action` with that token executes it
//! once; the token is then gone. Tokens expire after a short TTL.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A destructive action waiting for explicit confirmation.
#[derive(Debug, Clone)]
pub enum PendingAction {
    /// Close every live connection (`DELETE /connections`).
    CloseAllConnections,
    /// Close one connection by id (`DELETE /connections/:id`).
    CloseConnection(String),
    /// Flush the fake-ip cache: active connections re-resolve DNS.
    FlushFakeip,
    /// Flush the DNS cache.
    FlushDns,
    /// Restart the core: every connection drops.
    RestartCore,
    /// Switch the active profile (app-level re-render + core reload).
    SwitchProfile(String),
    /// Re-fetch a subscription profile from its URL.
    RefreshProfile(String),
    /// Apply a named scene: set mode and re-select nodes in every stored group.
    ApplyScene(String),
    /// Enable/disable the OS system proxy (app settings path, persisted).
    SetSystemProxy(bool),
    /// Enable/disable TUN mode (needs the service / admin rights).
    SetTunMode(bool),
    /// Change the mixed proxy port (restarts the core; persisted).
    SetMixedPort(u16),
    /// Import a subscription profile from a URL.
    ImportProfile { url: String, name: Option<String> },
    /// Create a local profile from inline YAML.
    CreateProfile { name: String, content: Option<String> },
    /// Delete a profile by uid.
    DeleteProfile(String),
    /// Add a custom rule to the global Merge profile and apply it.
    AddCustomRule { rule: String, position: String },
    /// Remove a custom rule from the global Merge profile and apply it.
    DeleteCustomRule(String),
}

impl PendingAction {
    pub fn describe(&self) -> String {
        match self {
            Self::CloseAllConnections => "close ALL live connections through the core".to_string(),
            Self::CloseConnection(id) => format!("close connection {id}"),
            Self::FlushFakeip => "flush the fake-ip cache (active connections re-resolve DNS)".to_string(),
            Self::FlushDns => "flush the DNS cache".to_string(),
            Self::RestartCore => "restart the core (every connection drops)".to_string(),
            Self::SwitchProfile(uid) => format!("switch the active profile to {uid}"),
            Self::RefreshProfile(uid) => format!("re-fetch subscription profile {uid} from its URL"),
            Self::ApplyScene(name) => format!("apply scene {name}: set its mode and re-select its stored nodes"),
            Self::SetSystemProxy(enabled) => {
                format!("{} the OS system proxy", if *enabled { "enable" } else { "disable" })
            }
            Self::SetTunMode(enabled) => format!(
                "{} TUN mode (needs the service / admin rights)",
                if *enabled { "enable" } else { "disable" }
            ),
            Self::SetMixedPort(port) => format!("set the mixed proxy port to {port} (restarts the core)"),
            Self::ImportProfile { url, .. } => format!("import a subscription profile from {url}"),
            Self::CreateProfile { name, .. } => format!("create a local profile named {name}"),
            Self::DeleteProfile(uid) => format!("delete profile {uid}"),
            Self::AddCustomRule { rule, position } => {
                format!("add custom rule {rule} at the {position} of the ruleset")
            }
            Self::DeleteCustomRule(rule) => format!("delete custom rule {rule}"),
        }
    }
}

struct Entry {
    action: PendingAction,
    expires_at: Instant,
}

#[derive(Default)]
pub struct ConfirmationStore {
    pending: Mutex<HashMap<String, Entry>>,
}

impl ConfirmationStore {
    /// Register a pending action and return its single-use token.
    pub fn register(&self, action: PendingAction, ttl: Duration) -> String {
        self.sweep();
        let token = uuid::Uuid::new_v4().simple().to_string();
        let entry = Entry {
            action,
            expires_at: Instant::now() + ttl,
        };
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token.clone(), entry);
        token
    }

    /// Take the action for a token if present and unexpired. Single-use:
    /// a successful take removes the token.
    pub fn take(&self, token: &str) -> Option<PendingAction> {
        self.sweep();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(token)
            .map(|e| e.action)
    }

    /// Drop expired entries.
    fn sweep(&self) {
        let now = Instant::now();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, e| e.expires_at > now);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_single_use() {
        let store = ConfirmationStore::default();
        let token = store.register(PendingAction::CloseAllConnections, Duration::from_secs(60));
        assert!(store.take(&token).is_some());
        assert!(store.take(&token).is_none(), "second use must fail");
    }

    #[test]
    fn expired_tokens_do_not_execute() {
        let store = ConfirmationStore::default();
        let token = store.register(PendingAction::CloseAllConnections, Duration::from_millis(0));
        std::thread::sleep(Duration::from_millis(5));
        assert!(store.take(&token).is_none(), "expired token must not execute");
    }
}
