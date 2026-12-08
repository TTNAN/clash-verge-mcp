//! Embedded MCP server startup, gated behind the `mcp` cargo feature.
//!
//! Config lives in `mcp.json` under the app home dir and is created with a
//! fresh bearer token on first run. Startup never blocks or fails app boot:
//! any error is logged and the app continues without MCP.

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context as _, Result};
use clash_verge_logging::{Type, logging};
use clash_verge_mcp::{CoreApi, McpConfig};

use crate::{core::handle::Handle, process::AsyncHandler, utils::dirs};

/// Bridges the MCP crate's core-facing trait onto the running Mihomo core.
struct MihomoCoreApi;

#[async_trait::async_trait]
impl CoreApi for MihomoCoreApi {
    async fn version(&self) -> Result<serde_json::Value> {
        let version = Handle::mihomo().get_version().await?;
        Ok(serde_json::to_value(version)?)
    }

    async fn proxies(&self) -> Result<serde_json::Value> {
        let proxies = Handle::mihomo().get_proxies().await?;
        Ok(serde_json::to_value(proxies)?)
    }

    async fn base_config(&self) -> Result<serde_json::Value> {
        let config = Handle::mihomo().get_base_config().await?;
        Ok(serde_json::to_value(config)?)
    }

    async fn patch_base_config(&self, patch: serde_json::Value) -> Result<()> {
        Handle::mihomo().patch_base_config(&patch).await?;
        Ok(())
    }
}

fn config_path() -> Result<PathBuf> {
    Ok(dirs::app_home_dir()?.join("mcp.json"))
}

/// Load mcp.json, creating it with a fresh bearer token on first run.
fn load_or_create_config() -> Result<McpConfig> {
    let path = config_path()?;
    if path.exists() {
        let raw = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let config: McpConfig =
            serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))?;
        return Ok(config);
    }
    let config = McpConfig::default();
    let raw = serde_json::to_string_pretty(&config)?;
    std::fs::write(&path, raw).with_context(|| format!("write {}", path.display()))?;
    Ok(config)
}

/// Start the MCP server in the background when enabled in mcp.json.
pub fn init_mcp_server() {
    AsyncHandler::spawn(|| async move {
        match load_or_create_config() {
            Ok(config) if config.enabled => {
                let port = config.port;
                match clash_verge_mcp::start(Arc::new(MihomoCoreApi), config).await {
                    Ok(handle) => {
                        logging!(
                            info,
                            Type::Setup,
                            "MCP server ready on http://{} (bearer token in mcp.json)",
                            handle.addr
                        );
                        // The server runs for the app's lifetime; dropping the
                        // handle would not stop it, so leak it deliberately.
                        std::mem::forget(handle);
                    }
                    Err(e) => {
                        logging!(error, Type::Setup, "MCP server failed to start on port {port}: {e:#}");
                    }
                }
            }
            Ok(_) => logging!(info, Type::Setup, "MCP server disabled in mcp.json"),
            Err(e) => logging!(error, Type::Setup, "MCP config error: {e:#}"),
        }
    });
}
