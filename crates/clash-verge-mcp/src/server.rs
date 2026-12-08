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
