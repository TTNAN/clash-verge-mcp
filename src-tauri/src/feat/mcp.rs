//! Embedded MCP server startup, gated behind the `mcp` cargo feature.
//!
//! Config lives in `mcp.json` under the app home dir and is created with a
//! fresh bearer token on first run. Startup never blocks or fails app boot:
//! any error is logged and the app continues without MCP.

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context as _, Result};
use clash_verge_logging::{Type, logging};
use clash_verge_mcp::{CoreApi, McpConfig, VergeApi};

use crate::{config::Config, core::handle::Handle, process::AsyncHandler, utils::dirs};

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

    async fn connections(&self) -> Result<serde_json::Value> {
        let connections = Handle::mihomo().get_connections().await?;
        Ok(serde_json::to_value(connections)?)
    }

    async fn rules(&self) -> Result<serde_json::Value> {
        let rules = Handle::mihomo().get_rules().await?;
        Ok(serde_json::to_value(rules)?)
    }

    async fn rule_providers(&self) -> Result<serde_json::Value> {
        let providers = Handle::mihomo().get_rule_providers().await?;
        Ok(serde_json::to_value(providers)?)
    }

    async fn proxy_providers(&self) -> Result<serde_json::Value> {
        let providers = Handle::mihomo().get_proxy_providers().await?;
        Ok(serde_json::to_value(providers)?)
    }

    async fn delay_group(&self, group: &str, test_url: &str, timeout_ms: u32) -> Result<serde_json::Value> {
        let delays = Handle::mihomo().delay_group(group, test_url, timeout_ms).await?;
        Ok(serde_json::to_value(delays)?)
    }

    async fn select_node(&self, group: &str, node: &str) -> Result<()> {
        Handle::mihomo().select_node_for_group(group, node).await?;
        Ok(())
    }

    async fn close_all_connections(&self) -> Result<()> {
        Handle::mihomo().close_all_connections().await?;
        Ok(())
    }

    async fn close_connection(&self, id: &str) -> Result<()> {
        Handle::mihomo().close_connection(id).await?;
        Ok(())
    }

    async fn flush_fakeip(&self) -> Result<()> {
        Handle::mihomo().flush_fakeip().await?;
        Ok(())
    }

    async fn flush_dns(&self) -> Result<()> {
        Handle::mihomo().flush_dns().await?;
        Ok(())
    }

    async fn restart(&self) -> Result<()> {
        Handle::mihomo().restart().await?;
        Ok(())
    }

    async fn update_proxy_provider(&self, name: &str) -> Result<()> {
        Handle::mihomo().update_proxy_provider(name).await?;
        Ok(())
    }

    async fn healthcheck_proxy_provider(&self, name: &str) -> Result<()> {
        Handle::mihomo().healthcheck_proxy_provider(name).await?;
        Ok(())
    }

    async fn update_rule_provider(&self, name: &str) -> Result<()> {
        Handle::mihomo().update_rule_provider(name).await?;
        Ok(())
    }

    async fn sample_traffic(&self, seconds: u32) -> Result<serde_json::Value> {
        let collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
        let sink = std::sync::Arc::clone(&collected);
        let ws = Handle::mihomo()
            .ws_traffic(move |text| {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
                    let up = v.get("up").and_then(|x| x.as_u64()).unwrap_or(0);
                    let down = v.get("down").and_then(|x| x.as_u64()).unwrap_or(0);
                    if let Ok(mut guard) = sink.lock() {
                        guard.push((up, down));
                    }
                }
            })
            .await?;
        tokio::time::sleep(std::time::Duration::from_secs(u64::from(seconds))).await;
        let _ = Handle::mihomo().disconnect(ws, Some(2)).await;
        let samples = collected.lock().map(|g| g.clone()).unwrap_or_default();
        let n = samples.len() as u64;
        let (sum_up, sum_down) = samples.iter().fold((0u64, 0u64), |(a, b), (u, d)| (a + u, b + d));
        let peak_up = samples.iter().map(|s| s.0).max().unwrap_or(0);
        let peak_down = samples.iter().map(|s| s.1).max().unwrap_or(0);
        Ok(serde_json::json!({
            "seconds": seconds,
            "samples": n,
            "avg_up_bps": sum_up.checked_div(n).unwrap_or(0),
            "avg_down_bps": sum_down.checked_div(n).unwrap_or(0),
            "peak_up_bps": peak_up,
            "peak_down_bps": peak_down,
        }))
    }

    async fn update_geo(&self) -> Result<()> {
        Handle::mihomo().update_geo().await?;
        Ok(())
    }
}

/// Bridges the MCP crate's app-level trait onto Verge's own state/commands.
struct VergeAppApi;

#[async_trait::async_trait]
impl VergeApi for VergeAppApi {
    async fn profiles(&self) -> Result<serde_json::Value> {
        let profiles = Config::profiles().await.data_arc();
        Ok(serde_json::to_value(&*profiles)?)
    }

    async fn verge_config(&self) -> Result<serde_json::Value> {
        let verge = Config::verge().await.data_arc();
        serde_json::to_value(&*verge).map_err(|e| anyhow::anyhow!(e.to_string()))
    }

    async fn runtime_yaml(&self) -> Result<String> {
        crate::cmd::runtime::get_runtime_yaml()
            .await
            .map_err(|e| anyhow::anyhow!(format!("{e:?}")))
    }

    async fn runtime_logs(&self) -> Result<serde_json::Value> {
        let logs = crate::cmd::runtime::get_runtime_logs()
            .await
            .map_err(|e| anyhow::anyhow!(format!("{e:?}")))?;
        serde_json::to_value(logs).map_err(|e| anyhow::anyhow!(e.to_string()))
    }

    async fn profile_content(&self, uid: &str) -> Result<String> {
        crate::cmd::profile::read_profile_file(uid.into())
            .await
            .map_err(|e| anyhow::anyhow!(format!("{e:?}")))
    }

    async fn refresh_profile(&self, uid: &str) -> Result<serde_json::Value> {
        crate::cmd::profile::update_profile(uid.into(), None)
            .await
            .map_err(|e| anyhow::anyhow!(format!("{e:?}")))?;
        Ok(serde_json::json!({"refreshed": uid}))
    }

    async fn switch_profile(&self, uid: &str) -> Result<serde_json::Value> {
        let outcome = crate::cmd::profile::patch_profiles_config_by_profile_index(uid.into())
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        Ok(serde_json::to_value(outcome)?)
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
        let config: McpConfig = serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))?;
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
            Ok(mut config) if config.enabled => {
                let port = config.port;
                let audit_path = dirs::app_home_dir().ok().map(|dir| dir.join("mcp-audit.jsonl"));
                if config.scenes_path.is_none() {
                    config.scenes_path = dirs::app_home_dir().ok().map(|dir| dir.join("mcp-scenes.json"));
                }
                match clash_verge_mcp::start(
                    Arc::new(MihomoCoreApi),
                    Some(Arc::new(VergeAppApi)),
                    config,
                    audit_path.as_deref(),
                )
                .await
                {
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
