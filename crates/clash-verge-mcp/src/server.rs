//! The MCP tool surface, backed by a [`CoreApi`].
//!
//! Guardrails, per the agreed architecture:
//! - destructive operations do not execute on first call: they register a
//!   single-use confirmation token that `confirm_action` must redeem;
//! - config writes go through snapshot → apply → health-check → rollback;
//! - every tool call is recorded in the audit log (summaries only).

use std::sync::Arc;

use anyhow::Result;
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler,
};
use serde_json::json;

use crate::{AuditLog, ConfirmationStore, CoreApi, PendingAction};

const VALID_MODES: [&str; 3] = ["rule", "global", "direct"];

/// State shared by every MCP session on this server.
pub struct SharedState {
    pub core: Arc<dyn CoreApi>,
    pub confirmations: ConfirmationStore,
    pub audit: Option<AuditLog>,
    pub require_confirmation: bool,
    pub confirmation_ttl: std::time::Duration,
}

impl SharedState {
    fn audit(&self, tool: &str, args: &str, outcome: &str, detail: Option<&str>) {
        if let Some(log) = &self.audit {
            log.record(tool, args, outcome, detail);
        }
    }
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SwitchModeRequest {
    /// Outbound mode: "rule" (follow rules), "global" (use GLOBAL group), "direct" (no proxy)
    pub mode: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct DelayGroupRequest {
    /// Name of the proxy group to latency-test
    pub group: String,
    /// URL used for the latency test (default: https://www.gstatic.com/generate_204)
    pub test_url: Option<String>,
    /// Per-node timeout in milliseconds (default: 5000)
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SelectNodeRequest {
    /// Name of the proxy group (e.g. "PROXY")
    pub group: String,
    /// Name of the node to select inside that group
    pub node: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CloseConnectionRequest {
    /// Connection id from get_connections
    pub id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ConfirmRequest {
    /// Single-use confirmation token returned by a destructive tool call
    pub token: String,
}

#[derive(Clone)]
pub struct ClashVergeMcp {
    state: Arc<SharedState>,
    // Read through the `#[tool_handler]`-generated dispatch; clippy cannot see it.
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

fn internal(context: &str, error: anyhow::Error) -> McpError {
    McpError::internal_error(format!("{context}: {error:#}"), None)
}

#[allow(clippy::unnecessary_wraps)] // uniform return shape with `err` keeps tool bodies terse
fn ok(value: serde_json::Value) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]))
}

#[allow(clippy::unnecessary_wraps)] // uniform return shape with `ok` keeps tool bodies terse
fn err(message: impl Into<String>) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::error(vec![ContentBlock::text(message.into())]))
}

/// Snapshot → apply → health-check → rollback on failure.
///
/// Returns `(result_value, rolled_back)`.
async fn guarded_patch(core: &Arc<dyn CoreApi>, patch: serde_json::Value) -> Result<(serde_json::Value, bool)> {
    let snapshot = core.base_config().await?;
    core.patch_base_config(patch.clone()).await?;
    match core.version().await {
        Ok(_) => {
            let mode = core
                .base_config()
                .await
                .ok()
                .and_then(|c| c.get("mode").cloned())
                .unwrap_or(serde_json::Value::Null);
            Ok((json!({ "ok": true, "mode": mode, "rolled_back": false }), false))
        }
        Err(health) => {
            let rollback = core.patch_base_config(snapshot).await;
            let healthy = core.version().await.is_ok();
            anyhow::bail!(
                "health check failed after applying config ({health:#}); \
                 rollback: {}, core healthy after rollback: {healthy}",
                match rollback {
                    Ok(()) => "restored previous config".to_string(),
                    Err(e) => format!("FAILED: {e:#}"),
                }
            )
        }
    }
}

#[tool_router]
impl ClashVergeMcp {
    pub fn new(state: Arc<SharedState>) -> Self {
        Self {
            state,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(description = "Get the Mihomo (Clash.Meta) core version and build info")]
    async fn get_version(&self) -> Result<CallToolResult, McpError> {
        match self.state.core.version().await {
            Ok(value) => {
                self.state.audit("get_version", "{}", "ok", None);
                ok(value)
            }
            Err(e) => {
                self.state.audit("get_version", "{}", "error", Some(&e.to_string()));
                Err(internal("get core version", e))
            }
        }
    }

    #[tool(
        description = "List all proxies and proxy groups with their types, current selections and last delay results"
    )]
    async fn get_proxies(&self) -> Result<CallToolResult, McpError> {
        match self.state.core.proxies().await {
            Ok(value) => {
                self.state.audit("get_proxies", "{}", "ok", None);
                ok(value)
            }
            Err(e) => {
                self.state.audit("get_proxies", "{}", "error", Some(&e.to_string()));
                Err(internal("list proxies", e))
            }
        }
    }

    #[tool(description = "Get the current outbound mode of the core: rule, global or direct")]
    async fn get_mode(&self) -> Result<CallToolResult, McpError> {
        match self.state.core.base_config().await {
            Ok(config) => {
                self.state.audit("get_mode", "{}", "ok", None);
                let mode = config.get("mode").cloned().unwrap_or(serde_json::Value::Null);
                ok(json!({ "mode": mode }))
            }
            Err(e) => {
                self.state.audit("get_mode", "{}", "error", Some(&e.to_string()));
                Err(internal("read base config", e))
            }
        }
    }

    #[tool(
        description = "Switch the core outbound mode (rule | global | direct). Applied with snapshot + health check; automatically rolled back if the core fails to stay healthy."
    )]
    async fn switch_mode(&self, Parameters(req): Parameters<SwitchModeRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "mode": req.mode }).to_string();
        let mode = req.mode.trim().to_ascii_lowercase();
        if !VALID_MODES.contains(&mode.as_str()) {
            self.state.audit("switch_mode", &args, "rejected", Some("invalid mode"));
            return err(format!(
                "invalid mode {:?}; expected one of: rule, global, direct",
                req.mode
            ));
        }
        match guarded_patch(&self.state.core, json!({ "mode": mode })).await {
            Ok((value, _)) => {
                self.state.audit("switch_mode", &args, "ok", None);
                ok(value)
            }
            Err(e) => {
                self.state
                    .audit("switch_mode", &args, "rolled_back", Some(&e.to_string()));
                Err(internal("switch mode", e))
            }
        }
    }

    #[tool(description = "List live connections through the core: chains, rules that matched, traffic per connection")]
    async fn get_connections(&self) -> Result<CallToolResult, McpError> {
        match self.state.core.connections().await {
            Ok(value) => {
                self.state.audit("get_connections", "{}", "ok", None);
                ok(value)
            }
            Err(e) => {
                self.state.audit("get_connections", "{}", "error", Some(&e.to_string()));
                Err(internal("list connections", e))
            }
        }
    }

    #[tool(description = "List all active proxy rules in order (first match wins)")]
    async fn get_rules(&self) -> Result<CallToolResult, McpError> {
        match self.state.core.rules().await {
            Ok(value) => {
                self.state.audit("get_rules", "{}", "ok", None);
                ok(value)
            }
            Err(e) => {
                self.state.audit("get_rules", "{}", "error", Some(&e.to_string()));
                Err(internal("list rules", e))
            }
        }
    }

    #[tool(description = "List rule providers with their vehicle types and rule counts")]
    async fn get_rule_providers(&self) -> Result<CallToolResult, McpError> {
        match self.state.core.rule_providers().await {
            Ok(value) => {
                self.state.audit("get_rule_providers", "{}", "ok", None);
                ok(value)
            }
            Err(e) => {
                self.state
                    .audit("get_rule_providers", "{}", "error", Some(&e.to_string()));
                Err(internal("list rule providers", e))
            }
        }
    }

    #[tool(description = "List proxy providers with their nodes and health-check status")]
    async fn get_proxy_providers(&self) -> Result<CallToolResult, McpError> {
        match self.state.core.proxy_providers().await {
            Ok(value) => {
                self.state.audit("get_proxy_providers", "{}", "ok", None);
                ok(value)
            }
            Err(e) => {
                self.state
                    .audit("get_proxy_providers", "{}", "error", Some(&e.to_string()));
                Err(internal("list proxy providers", e))
            }
        }
    }

    #[tool(description = "Latency-test every node in a proxy group and return per-node delays in milliseconds")]
    async fn test_group_delay(
        &self,
        Parameters(req): Parameters<DelayGroupRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "group": req.group }).to_string();
        if req.group.trim().is_empty() {
            self.state
                .audit("test_group_delay", &args, "rejected", Some("empty group"));
            return err("group name must not be empty");
        }
        let test_url = req
            .test_url
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string());
        let timeout_ms = req.timeout_ms.unwrap_or(5000);
        match self
            .state
            .core
            .delay_group(req.group.trim(), &test_url, timeout_ms)
            .await
        {
            Ok(value) => {
                self.state.audit("test_group_delay", &args, "ok", None);
                ok(value)
            }
            Err(e) => {
                self.state
                    .audit("test_group_delay", &args, "error", Some(&e.to_string()));
                Err(internal("test group delay", e))
            }
        }
    }

    #[tool(description = "Select a node inside a proxy group (the same action as clicking a node in the GUI)")]
    async fn select_node(&self, Parameters(req): Parameters<SelectNodeRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "group": req.group, "node": req.node }).to_string();
        let group = req.group.trim();
        let node = req.node.trim();
        if group.is_empty() || node.is_empty() {
            self.state
                .audit("select_node", &args, "rejected", Some("empty group or node"));
            return err("group and node must not be empty");
        }
        match self.state.core.select_node(group, node).await {
            Ok(()) => {
                self.state.audit("select_node", &args, "ok", None);
                ok(json!({ "ok": true, "group": group, "node": node }))
            }
            Err(e) => {
                self.state.audit("select_node", &args, "error", Some(&e.to_string()));
                Err(internal("select node", e))
            }
        }
    }

    #[tool(
        description = "DESTRUCTIVE: close every live connection through the core. Does not execute immediately — returns a single-use confirmation token; call confirm_action with that token to execute."
    )]
    async fn close_all_connections(&self) -> Result<CallToolResult, McpError> {
        self.state.audit("close_all_connections", "{}", "requested", None);
        if !self.state.require_confirmation {
            match self.state.core.close_all_connections().await {
                Ok(()) => {
                    self.state.audit(
                        "close_all_connections",
                        "{}",
                        "ok",
                        Some("without confirmation (disabled)"),
                    );
                    return ok(json!({ "ok": true, "closed": "all" }));
                }
                Err(e) => {
                    self.state
                        .audit("close_all_connections", "{}", "error", Some(&e.to_string()));
                    return Err(internal("close all connections", e));
                }
            }
        }
        let token = self
            .state
            .confirmations
            .register(PendingAction::CloseAllConnections, self.state.confirmation_ttl);
        ok(json!({
            "confirmation_required": true,
            "action": PendingAction::CloseAllConnections.describe(),
            "token": token,
            "expires_in_secs": self.state.confirmation_ttl.as_secs(),
            "how_to_confirm": "call confirm_action with this token",
        }))
    }

    #[tool(
        description = "DESTRUCTIVE: close one live connection by id. Does not execute immediately — returns a single-use confirmation token; call confirm_action with that token to execute."
    )]
    async fn close_connection(
        &self,
        Parameters(req): Parameters<CloseConnectionRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "id": req.id }).to_string();
        if req.id.trim().is_empty() {
            self.state
                .audit("close_connection", &args, "rejected", Some("empty id"));
            return err("connection id must not be empty");
        }
        let action = PendingAction::CloseConnection(req.id.trim().to_string());
        self.state.audit("close_connection", &args, "requested", None);
        if !self.state.require_confirmation {
            match self.state.core.close_connection(req.id.trim()).await {
                Ok(()) => {
                    self.state
                        .audit("close_connection", &args, "ok", Some("without confirmation (disabled)"));
                    return ok(json!({ "ok": true, "closed": req.id.trim() }));
                }
                Err(e) => {
                    self.state
                        .audit("close_connection", &args, "error", Some(&e.to_string()));
                    return Err(internal("close connection", e));
                }
            }
        }
        let token = self
            .state
            .confirmations
            .register(action.clone(), self.state.confirmation_ttl);
        ok(json!({
            "confirmation_required": true,
            "action": action.describe(),
            "token": token,
            "expires_in_secs": self.state.confirmation_ttl.as_secs(),
            "how_to_confirm": "call confirm_action with this token",
        }))
    }

    #[tool(
        description = "Execute a destructive action previously registered by a destructive tool, using its single-use confirmation token."
    )]
    async fn confirm_action(&self, Parameters(req): Parameters<ConfirmRequest>) -> Result<CallToolResult, McpError> {
        let Some(action) = self.state.confirmations.take(req.token.trim()) else {
            self.state.audit(
                "confirm_action",
                "{token:…}",
                "rejected",
                Some("unknown, used or expired token"),
            );
            return err("unknown, already used or expired confirmation token");
        };
        let description = action.describe();
        let result = match &action {
            PendingAction::CloseAllConnections => self.state.core.close_all_connections().await,
            PendingAction::CloseConnection(id) => self.state.core.close_connection(id).await,
        };
        match result {
            Ok(()) => {
                self.state.audit("confirm_action", &description, "ok", None);
                ok(json!({ "ok": true, "executed": description }))
            }
            Err(e) => {
                self.state
                    .audit("confirm_action", &description, "error", Some(&e.to_string()));
                Err(internal("execute confirmed action", e))
            }
        }
    }

    #[tool(description = "Cancel a pending destructive action, invalidating its confirmation token.")]
    async fn cancel_action(&self, Parameters(req): Parameters<ConfirmRequest>) -> Result<CallToolResult, McpError> {
        match self.state.confirmations.take(req.token.trim()) {
            Some(action) => {
                self.state.audit("cancel_action", &action.describe(), "ok", None);
                ok(json!({ "ok": true, "cancelled": action.describe() }))
            }
            None => {
                self.state.audit(
                    "cancel_action",
                    "{token:…}",
                    "rejected",
                    Some("unknown, used or expired token"),
                );
                err("unknown, already used or expired confirmation token")
            }
        }
    }
}

#[tool_handler]
impl ServerHandler for ClashVergeMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("clash-verge-mcp", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Control the Clash Verge Mihomo core: inspect proxies, connections and rules; \
                 read and switch the outbound mode; test delays; select nodes. Destructive \
                 operations (closing connections) return a single-use confirmation token and \
                 only execute via confirm_action. Config writes are snapshotted, health-checked \
                 and rolled back on failure. Every call is recorded in the audit log."
                    .to_string(),
            )
    }
}
