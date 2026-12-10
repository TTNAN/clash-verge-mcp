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
    /// Delete a saved scene by name.
    DeleteScene(String),
    /// Revoke a dynamically registered OAuth client and all its tokens.
    RevokeOAuthClient(String),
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
            Self::DeleteScene(name) => format!("delete the saved scene {name}"),
            Self::RevokeOAuthClient(client_id) => {
                format!("revoke OAuth client {client_id} and invalidate all its tokens")
            }
        }
    }
}

struct Entry {
    action: PendingAction,
    expires_at: Instant,
    /// MCP session the token was minted on. `confirm_action` / `cancel_action`
    /// from a different session cannot spend it, so a token leaked into
    /// another client's context stays unusable there.
    session_id: Option<String>,
}

/// Result of spending a confirmation token.
#[derive(Debug)]
pub enum TakeOutcome {
    /// Token existed, matched the session and was consumed.
    Taken(PendingAction),
    /// Token exists but was minted on a different MCP session; NOT consumed.
    WrongSession,
    /// Token unknown, already used or expired.
    Missing,
}

#[derive(Default)]
pub struct ConfirmationStore {
    pending: Mutex<HashMap<String, Entry>>,
}

impl ConfirmationStore {
    /// Register a pending action and return its single-use token, bound to
    /// the calling MCP session when one is known.
    pub fn register(&self, action: PendingAction, ttl: Duration, session_id: Option<String>) -> String {
        self.sweep();
        let token = uuid::Uuid::new_v4().simple().to_string();
        let entry = Entry {
            action,
            expires_at: Instant::now() + ttl,
            session_id,
        };
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token.clone(), entry);
        token
    }

    /// Take the action for a token if present, unexpired and bound to this
    /// session. Single-use: a successful take removes the token. A session
    /// mismatch does NOT consume the token, so probing from another session
    /// cannot burn someone else's pending action. Unbound tokens (minted
    /// before binding existed, or on a sessionless transport) stay spendable
    /// from any session.
    pub fn take_for_session(&self, token: &str, session_id: Option<&str>) -> TakeOutcome {
        self.sweep();
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let mismatch = match (pending.get(token).and_then(|e| e.session_id.as_deref()), session_id) {
            (Some(bound), Some(current)) => bound != current,
            // A bound token cannot be spent without its session; an unbound
            // token imposes no constraint.
            (Some(_), None) => true,
            (None, _) => false,
        };
        if mismatch {
            return TakeOutcome::WrongSession;
        }
        match pending.remove(token) {
            Some(e) => TakeOutcome::Taken(e.action),
            None => TakeOutcome::Missing,
        }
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

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_single_use() {
        let store = ConfirmationStore::default();
        let token = store.register(PendingAction::CloseAllConnections, Duration::from_secs(60), None);
        assert!(matches!(store.take_for_session(&token, None), TakeOutcome::Taken(_)));
        assert!(
            matches!(store.take_for_session(&token, None), TakeOutcome::Missing),
            "second use must fail"
        );
    }

    #[test]
    fn expired_tokens_do_not_execute() {
        let store = ConfirmationStore::default();
        let token = store.register(PendingAction::CloseAllConnections, Duration::from_millis(0), None);
        std::thread::sleep(Duration::from_millis(5));
        assert!(
            matches!(store.take_for_session(&token, None), TakeOutcome::Missing),
            "expired token must not execute"
        );
    }

    #[test]
    fn tokens_are_bound_to_their_session() {
        let store = ConfirmationStore::default();
        let token = store.register(
            PendingAction::CloseAllConnections,
            Duration::from_secs(60),
            Some("session-a".to_string()),
        );
        // Another session cannot spend it, and the probe does not consume it.
        assert!(matches!(
            store.take_for_session(&token, Some("session-b")),
            TakeOutcome::WrongSession
        ));
        assert!(matches!(
            store.take_for_session(&token, None),
            TakeOutcome::WrongSession
        ));
        // The owning session still can, exactly once.
        assert!(matches!(
            store.take_for_session(&token, Some("session-a")),
            TakeOutcome::Taken(_)
        ));
        assert!(matches!(
            store.take_for_session(&token, Some("session-a")),
            TakeOutcome::Missing
        ));
    }
}

/// One human-confirmation request shown outside the MCP client (the app's
/// native dialog). `id` is random and answerable exactly once.
#[derive(Debug, Clone)]
pub struct HumanConfirmRequest {
    /// Random id of this prompt; answers reference it and are honored once.
    pub id: String,
    /// Tool that wants to run (e.g. "restart_core").
    pub tool: String,
    /// Raw JSON arguments the client sent.
    pub args: String,
    /// Human-readable description of the pending action.
    pub description: String,
    /// The MCP client's self-reported name (clientInfo), when known.
    pub client: Option<String>,
    /// Caller identity: `static-token` or `oauth:<client_id>`.
    pub caller: String,
    /// True when the request arrived on a non-loopback Host (reverse tunnel).
    pub remote: bool,
    /// Seconds before the prompt times out to a rejection (the server's
    /// elicitation timeout); the dialog shows it as a countdown.
    pub timeout_secs: u64,
}

/// How a native human-confirmation prompt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmOutcome {
    /// The user explicitly allowed the action.
    Allowed,
    /// The user explicitly denied it (including dismissing the dialog).
    Denied,
    /// No answer before the timeout.
    Timeout,
    /// The prompting side went away: MCP session dropped or server stopped.
    Cancelled,
}

/// A human-approval channel outside the MCP client: the app's native
/// confirmation dialog. Implemented by the host application; headless
/// builds (CLI) have none and fall back to explicit token mode only.
#[async_trait::async_trait]
pub trait HumanConfirmer: Send + Sync {
    /// Ask the human once, resolving to how the prompt ended. Implementations
    /// must resolve every request exactly once.
    async fn confirm(&self, request: HumanConfirmRequest) -> ConfirmOutcome;
    /// The prompting task went away before an answer (session disconnect,
    /// server restart, server-side timeout): close the prompt for `id` if it
    /// is still open. Default no-op for confirmers without visible UI.
    fn cancel(&self, _id: &str) {}
}
