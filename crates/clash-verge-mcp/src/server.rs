//! The MCP tool surface, backed by a [`CoreApi`].

use std::sync::Arc;

use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler,
};
use serde_json::json;

use crate::CoreApi;

const VALID_MODES: [&str; 3] = ["rule", "global", "direct"];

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

#[derive(Clone)]
pub struct ClashVergeMcp {
    core: Arc<dyn CoreApi>,
    // Read through the `#[tool_handler]`-generated dispatch; clippy cannot see it.
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

fn internal(context: &str, error: anyhow::Error) -> McpError {
    McpError::internal_error(format!("{context}: {error:#}"), None)
}

#[tool_router]
impl ClashVergeMcp {
    pub fn new(core: Arc<dyn CoreApi>) -> Self {
        Self {
            core,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(description = "Get the Mihomo (Clash.Meta) core version and build info")]
    async fn get_version(&self) -> Result<CallToolResult, McpError> {
        let value = self.core.version().await.map_err(|e| internal("get core version", e))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]))
    }

    #[tool(
        description = "List all proxies and proxy groups with their types, current selections and last delay results"
    )]
    async fn get_proxies(&self) -> Result<CallToolResult, McpError> {
        let value = self.core.proxies().await.map_err(|e| internal("list proxies", e))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]))
    }

    #[tool(description = "Get the current outbound mode of the core: rule, global or direct")]
    async fn get_mode(&self) -> Result<CallToolResult, McpError> {
        let config = self
            .core
            .base_config()
            .await
            .map_err(|e| internal("read base config", e))?;
        let mode = config.get("mode").cloned().unwrap_or(serde_json::Value::Null);
        Ok(CallToolResult::success(vec![ContentBlock::text(
            json!({ "mode": mode }).to_string(),
        )]))
    }

    #[tool(
        description = "Switch the core outbound mode. mode: \"rule\" (follow rules), \"global\" (everything through the GLOBAL group), \"direct\" (no proxy)"
    )]
    async fn switch_mode(&self, Parameters(req): Parameters<SwitchModeRequest>) -> Result<CallToolResult, McpError> {
        let mode = req.mode.trim().to_ascii_lowercase();
        if !VALID_MODES.contains(&mode.as_str()) {
            return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "invalid mode {:?}; expected one of: rule, global, direct",
                req.mode
            ))]));
        }
        self.core
            .patch_base_config(json!({ "mode": mode }))
            .await
            .map_err(|e| internal("switch mode", e))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            json!({ "ok": true, "mode": mode }).to_string(),
        )]))
    }

    #[tool(description = "List live connections through the core: chains, rules that matched, traffic per connection")]
    async fn get_connections(&self) -> Result<CallToolResult, McpError> {
        let value = self
            .core
            .connections()
            .await
            .map_err(|e| internal("list connections", e))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]))
    }

    #[tool(description = "List all active proxy rules in order (first match wins)")]
    async fn get_rules(&self) -> Result<CallToolResult, McpError> {
        let value = self.core.rules().await.map_err(|e| internal("list rules", e))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]))
    }

    #[tool(description = "List rule providers with their vehicle types and rule counts")]
    async fn get_rule_providers(&self) -> Result<CallToolResult, McpError> {
        let value = self
            .core
            .rule_providers()
            .await
            .map_err(|e| internal("list rule providers", e))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]))
    }

    #[tool(description = "List proxy providers with their nodes and health-check status")]
    async fn get_proxy_providers(&self) -> Result<CallToolResult, McpError> {
        let value = self
            .core
            .proxy_providers()
            .await
            .map_err(|e| internal("list proxy providers", e))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]))
    }

    #[tool(description = "Latency-test every node in a proxy group and return per-node delays in milliseconds")]
    async fn test_group_delay(
        &self,
        Parameters(req): Parameters<DelayGroupRequest>,
    ) -> Result<CallToolResult, McpError> {
        if req.group.trim().is_empty() {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "group name must not be empty",
            )]));
        }
        let test_url = req
            .test_url
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string());
        let timeout_ms = req.timeout_ms.unwrap_or(5000);
        let value = self
            .core
            .delay_group(req.group.trim(), &test_url, timeout_ms)
            .await
            .map_err(|e| internal("test group delay", e))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]))
    }

    #[tool(description = "Select a node inside a proxy group (the same action as clicking a node in the GUI)")]
    async fn select_node(&self, Parameters(req): Parameters<SelectNodeRequest>) -> Result<CallToolResult, McpError> {
        let group = req.group.trim();
        let node = req.node.trim();
        if group.is_empty() || node.is_empty() {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "group and node must not be empty",
            )]));
        }
        self.core
            .select_node(group, node)
            .await
            .map_err(|e| internal("select node", e))?;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            json!({ "ok": true, "group": group, "node": node }).to_string(),
        )]))
    }
}

#[tool_handler]
impl ServerHandler for ClashVergeMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("clash-verge-mcp", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Control the Clash Verge Mihomo core: inspect proxies, read and switch the outbound mode. \
                 Destructive operations (closing connections, system proxy or TUN changes, profile edits) \
                 are gated behind explicit confirmation and will appear in later tool batches."
                    .to_string(),
            )
    }
}
