//! Embedded MCP server startup, gated behind the `mcp` cargo feature.
//!
//! Config lives in `mcp.json` under the app home dir and is created with a
//! fresh bearer token on first run. Startup never blocks or fails app boot:
//! any error is logged and the app continues without MCP.

use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
};

use tokio::sync::Mutex;

use anyhow::{Context as _, Result};
use clash_verge_logging::{Type, logging, logging_error};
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
        let _ = Handle::mihomo().disconnect(ws, Some(1000)).await;
        let samples = collected.lock().map_or_default(|g| g.clone());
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

    async fn change_mode(&self, mode: &str) -> Result<()> {
        // clash.rs aliases String to tristr::TriStr.
        crate::feat::change_clash_mode(mode.to_string().into())
            .await
            .map_err(|e| anyhow::anyhow!(e))
    }

    async fn set_log_level(&self, level: &str) -> Result<()> {
        crate::feat::change_clash_log_level(level.to_string().into())
            .await
            .map_err(|e| anyhow::anyhow!(e))
    }

    async fn set_system_proxy(&self, enabled: bool) -> Result<serde_json::Value> {
        let patch = crate::config::IVerge {
            enable_system_proxy: Some(enabled),
            ..Default::default()
        };
        crate::feat::patch_verge(&patch, false).await?;
        Ok(serde_json::json!({ "system_proxy": enabled, "persisted": true }))
    }

    async fn set_tun_mode(&self, enabled: bool) -> Result<serde_json::Value> {
        let patch = crate::config::IVerge {
            enable_tun_mode: Some(enabled),
            ..Default::default()
        };
        crate::feat::patch_verge(&patch, false).await?;
        Ok(serde_json::json!({ "tun_mode": enabled, "persisted": true }))
    }

    async fn set_mixed_port(&self, port: u16) -> Result<serde_json::Value> {
        let patch = crate::config::IVerge {
            verge_mixed_port: Some(port),
            ..Default::default()
        };
        crate::feat::patch_verge(&patch, false).await?;
        Ok(serde_json::json!({ "mixed_port": port, "persisted": true }))
    }

    async fn import_profile(&self, url: &str, name: Option<&str>) -> Result<serde_json::Value> {
        let name_tri = name.map(tristr::alias::String::from);
        let item = &mut crate::config::build_remote_profile(url, name_tri.as_ref(), None, None).await?;
        crate::config::profiles::append_profile(item).await?;
        crate::config::profiles::save_committed_profiles().await?;
        logging_error!(Type::Timer, crate::core::timer::Timer::global().refresh().await);
        if let Some(uid) = &item.uid {
            Handle::notify_profile_changed(uid);
        }
        Ok(serde_json::json!({
            "imported": item.uid.as_deref().unwrap_or_default(),
            "name": item.name.as_deref().unwrap_or_default(),
        }))
    }

    async fn create_profile(&self, name: &str, content: Option<String>) -> Result<serde_json::Value> {
        let item = crate::cmd::profile::ProfileCreate {
            name: Some(name.to_string().into()),
            ..Default::default()
        };
        crate::cmd::profile::create_profile(item, content)
            .await
            .map_err(|e| anyhow::anyhow!(format!("{e:?}")))?;
        Ok(serde_json::json!({ "created": name }))
    }

    async fn delete_profile(&self, uid: &str) -> Result<serde_json::Value> {
        crate::cmd::profile::delete_profile(uid.to_string())
            .await
            .map_err(|e| anyhow::anyhow!(format!("{e:?}")))?;
        Ok(serde_json::json!({ "deleted": uid }))
    }

    async fn list_custom_rules(&self) -> Result<serde_json::Value> {
        let mapping = read_merge_mapping().await?;
        Ok(serde_json::json!({
            "prepend": merge_rule_list(&mapping, "prepend-rules"),
            "append": merge_rule_list(&mapping, "append-rules"),
            "source": "global Merge profile",
        }))
    }

    async fn add_custom_rule(&self, rule: &str, position: &str) -> Result<serde_json::Value> {
        let mut mapping = read_merge_mapping().await?;
        let key = if position == "last" {
            "append-rules"
        } else {
            "prepend-rules"
        };
        let mut rules = merge_rule_list(&mapping, key);
        if rules.iter().any(|r| r == rule) {
            return Ok(serde_json::json!({ "added": false, "reason": "rule already exists", "rules": rules }));
        }
        if position == "last" {
            rules.push(rule.to_string());
        } else {
            rules.insert(0, rule.to_string());
        }
        write_merge_rules(&mut mapping, key, rules).await
    }

    async fn delete_custom_rule(&self, rule: &str) -> Result<serde_json::Value> {
        let mut mapping = read_merge_mapping().await?;
        let mut removed = false;
        // Edit both lists in memory first, then persist once: two separate
        // writes could leave one list updated and the other not when the
        // second write failed, while the tool reported an error.
        for key in ["prepend-rules", "append-rules"] {
            let mut rules = merge_rule_list(&mapping, key);
            let before = rules.len();
            rules.retain(|r| r != rule);
            if rules.len() < before {
                removed = true;
                mapping.insert(
                    serde_yaml_ng::Value::from(key),
                    serde_yaml_ng::Value::Sequence(rules.into_iter().map(serde_yaml_ng::Value::from).collect()),
                );
            }
        }
        if !removed {
            anyhow::bail!("rule not found in custom rules: {rule}");
        }
        save_merge_mapping(&mapping).await?;
        Ok(serde_json::json!({ "deleted": rule }))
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
    // save_config creates the file 0600 from the first write (it holds the
    // bearer token), with no world-readable window.
    save_config(&config)?;
    Ok(config)
}

/// Live server handle plus the token it was launched with; `None` while stopped.
static MCP_HANDLE: OnceLock<Mutex<Option<(String, clash_verge_mcp::McpServerHandle)>>> = OnceLock::new();

fn handle_slot() -> &'static Mutex<Option<(String, clash_verge_mcp::McpServerHandle)>> {
    MCP_HANDLE.get_or_init(|| Mutex::new(None))
}

/// Delete persisted OAuth state; every token it holds was issued under a
/// static token that no longer exists.
fn revoke_oauth_state() {
    if let Ok(dir) = dirs::app_home_dir() {
        let _ = std::fs::remove_file(dir.join("oauth.json"));
    }
}

async fn launch(mut config: McpConfig) -> Result<clash_verge_mcp::McpServerHandle> {
    let audit_path = dirs::app_home_dir().ok().map(|dir| dir.join("mcp-audit.jsonl"));
    if config.scenes_path.is_none() {
        config.scenes_path = dirs::app_home_dir().ok().map(|dir| dir.join("mcp-scenes.json"));
    }
    clash_verge_mcp::start_with_confirmer(
        Arc::new(MihomoCoreApi),
        Some(Arc::new(VergeAppApi)),
        config,
        audit_path.as_deref(),
        Some(Arc::new(NativeConfirmer)),
    )
    .await
}

fn save_config(config: &McpConfig) -> Result<()> {
    let path = config_path()?;
    let raw = serde_json::to_string_pretty(config)?;
    // Create the file 0600 from the start (it holds the bearer token); the
    // previous write-then-chmod left a window where a fresh file was
    // world-readable.
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("write {}", path.display()))?;
        file.write_all(raw.as_bytes())
            .with_context(|| format!("write {}", path.display()))?;
    }
    #[cfg(not(unix))]
    std::fs::write(&path, raw).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Start the MCP server in the background when enabled in mcp.json.
pub fn init_mcp_server() {
    AsyncHandler::spawn(|| async move {
        match load_or_create_config() {
            Ok(config) if config.enabled => {
                let port = config.port;
                let token = config.token.clone();
                match launch(config).await {
                    Ok(handle) => {
                        logging!(
                            info,
                            Type::Setup,
                            "MCP server ready on http://{} (bearer token in mcp.json)",
                            handle.addr
                        );
                        *handle_slot().lock().await = Some((token, handle));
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

/// MCP status snapshot for the settings page.
#[derive(Debug, Clone, serde::Serialize, specta::Type)]
pub struct McpStateView {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub token: String,
    pub running: bool,
    pub bind_addr: Option<String>,
    pub tool_count: u32,
    pub tools: Vec<String>,
    pub audit_path: Option<String>,
    pub oauth_enabled: bool,
    pub require_confirmation: bool,
    pub read_only: bool,
    /// Refuse destructive actions when the client cannot confirm in-band.
    pub require_human_confirmation: bool,
    /// Tool groups disabled in mcp.json ("query" | "write" | "destructive" | "network").
    pub disabled_tool_groups: Vec<String>,
    /// Reverse-tunnel domains the server accepts in the Host header.
    pub allowed_hosts: Vec<String>,
    /// Allow AI clients to self-confirm via one-time tokens when no human confirmation channel answered.
    pub allow_self_confirm: bool,
}

/// One parsed line of the JSONL audit log.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct McpAuditEntryView {
    /// Seconds since Unix epoch (f64 keeps the specta export a TS `number`).
    pub ts_unix: f64,
    pub tool: String,
    pub args: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

async fn state_with(config: McpConfig) -> McpStateView {
    let guard = handle_slot().lock().await;
    McpStateView {
        enabled: config.enabled,
        host: config.host,
        port: config.port,
        token: config.token,
        running: guard.is_some(),
        bind_addr: guard.as_ref().map(|(_, handle)| handle.addr.to_string()),
        tool_count: clash_verge_mcp::TOOL_NAMES.len() as u32,
        tools: clash_verge_mcp::TOOL_NAMES.iter().map(|s| (*s).to_string()).collect(),
        audit_path: dirs::app_home_dir()
            .ok()
            .map(|d| d.join("mcp-audit.jsonl").to_string_lossy().into_owned()),
        oauth_enabled: config.oauth_enabled,
        require_confirmation: config.require_confirmation,
        read_only: config.read_only,
        require_human_confirmation: config.require_human_confirmation,
        disabled_tool_groups: config.disabled_tool_groups.clone(),
        allowed_hosts: config.allowed_hosts.clone(),
        allow_self_confirm: config.allow_self_confirm,
    }
}

/// Current MCP state for the settings page.
pub async fn mcp_state() -> Result<McpStateView> {
    let config = load_or_create_config()?;
    Ok(state_with(config).await)
}

/// Apply enable/port changes from the settings page: persist, then restart
/// (or stop) the server so the change takes effect without an app restart.
pub async fn apply_mcp_config(enabled: bool, port: u16) -> Result<McpStateView> {
    let old_config = load_or_create_config()?;
    let mut config = old_config.clone();
    config.enabled = enabled;
    config.port = port;
    save_config(&config)?;

    let mut guard = handle_slot().lock().await;
    // A token change (e.g. a manual mcp.json edit) invalidates every OAuth
    // token issued under the previous one.
    let old_token = guard.as_ref().map(|(token, _)| token.clone());
    if let Some((_, handle)) = guard.take() {
        handle.stop().await;
        cancel_all_pending();
    }
    if enabled {
        if old_token.as_deref() != Some(config.token.as_str()) {
            if old_token.is_some() {
                logging!(info, Type::Setup, "MCP token changed; revoking all OAuth tokens");
            }
            revoke_oauth_state();
        }
        let token = config.token.clone();
        match launch(config).await {
            Ok(handle) => {
                *guard = Some((token, handle));
            }
            Err(e) => {
                // Never leave the service stopped on a failed change: restore
                // the previous config and relaunch it before surfacing the
                // error (when it had the server enabled).
                if let Err(se) = save_config(&old_config) {
                    logging!(error, Type::Setup, "MCP rollback failed to restore config: {se:#}");
                }
                if old_config.enabled {
                    match launch(old_config.clone()).await {
                        Ok(handle) => {
                            *guard = Some((old_config.token.clone(), handle));
                            logging!(
                                warn,
                                Type::Setup,
                                "MCP restart failed ({e:#}); rolled back to previous config"
                            );
                        }
                        Err(re) => {
                            logging!(
                                error,
                                Type::Setup,
                                "MCP restart failed ({e:#}); rollback relaunch failed: {re:#}"
                            );
                        }
                    }
                } else {
                    logging!(error, Type::Setup, "MCP server failed to start on port {port}: {e:#}");
                }
                return Err(e);
            }
        }
    }
    drop(guard);
    mcp_state().await
}

/// Apply the oauth/confirmation/read-only switches; restarts the server when
/// it is running (all three are consumed at server start).
pub async fn apply_mcp_options(
    oauth_enabled: bool,
    require_confirmation: bool,
    read_only: bool,
    require_human_confirmation: bool,
    disabled_tool_groups: Vec<String>,
    allowed_hosts: Vec<String>,
    allow_self_confirm: bool,
) -> Result<McpStateView> {
    let old_config = load_or_create_config()?;
    let mut config = old_config.clone();
    // Users paste full tunnel URLs here; store only the bare host the guard
    // compares against, and reject entries that cannot be parsed.
    let allowed_hosts = allowed_hosts
        .iter()
        .map(|entry| clash_verge_mcp::normalize_allowed_host(entry))
        .collect::<Result<Vec<_>, _>>()
        .map_err(anyhow::Error::msg)?;
    config.oauth_enabled = oauth_enabled;
    config.require_confirmation = require_confirmation;
    config.read_only = read_only;
    config.require_human_confirmation = require_human_confirmation;
    config.disabled_tool_groups = disabled_tool_groups;
    config.allowed_hosts = allowed_hosts;
    config.allow_self_confirm = allow_self_confirm;
    save_config(&config)?;

    let token = config.token.clone();
    let mut guard = handle_slot().lock().await;
    if let Some((_, handle)) = guard.take() {
        handle.stop().await;
        cancel_all_pending();
        match launch(config).await {
            Ok(handle) => {
                *guard = Some((token, handle));
            }
            Err(e) => {
                // Never leave the service stopped on a failed change: restore
                // the previous config and relaunch it before surfacing the
                // error.
                if let Err(se) = save_config(&old_config) {
                    logging!(error, Type::Setup, "MCP rollback failed to restore config: {se:#}");
                }
                match launch(old_config.clone()).await {
                    Ok(handle) => {
                        *guard = Some((old_config.token.clone(), handle));
                        logging!(
                            warn,
                            Type::Setup,
                            "MCP options change failed ({e:#}); rolled back to previous config"
                        );
                    }
                    Err(re) => {
                        logging!(
                            error,
                            Type::Setup,
                            "MCP options change failed ({e:#}); rollback relaunch failed: {re:#}"
                        );
                    }
                }
                return Err(e);
            }
        }
    }
    drop(guard);
    mcp_state().await
}

/// Generate a fresh bearer token, persist it and restart the server if running.
///
/// Revokes all OAuth state (codes, access and refresh tokens): they were issued
/// under the old static token and the consent gate trusts the new one only.
pub async fn regenerate_mcp_token() -> Result<McpStateView> {
    let mut config = load_or_create_config()?;
    config.token = clash_verge_mcp::generate_token();
    save_config(&config)?;
    revoke_oauth_state();

    // Hold the slot lock across stop + relaunch so the server never ends up
    // down when a concurrent enable/disable runs.
    let token = config.token.clone();
    let mut guard = handle_slot().lock().await;
    if let Some((_, handle)) = guard.take() {
        handle.stop().await;
        cancel_all_pending();
        let handle = launch(config).await?;
        *guard = Some((token, handle));
    }
    drop(guard);
    mcp_state().await
}

/// Newest `lines` audit entries, oldest first. With a `tool` (substring,
/// case-insensitive) or `outcome` (exact) filter, rotated backups
/// (`mcp-audit.1.jsonl` and up, three kept) are searched too, so older
/// matches stay visible after rotation.
pub fn mcp_audit_tail(lines: usize, tool: Option<String>, outcome: Option<String>) -> Vec<McpAuditEntryView> {
    let Some(path) = dirs::app_home_dir().ok().map(|d| d.join("mcp-audit.jsonl")) else {
        return Vec::new();
    };
    #[derive(serde::Deserialize)]
    struct AuditLine {
        ts_unix: u64,
        tool: String,
        args: String,
        outcome: String,
        detail: Option<String>,
    }
    let to_entry = |line: AuditLine| McpAuditEntryView {
        ts_unix: line.ts_unix as f64,
        tool: line.tool,
        args: line.args,
        outcome: line.outcome,
        detail: line.detail,
    };
    let tool_filter = tool.map(|t| t.to_lowercase());
    let matches = |e: &McpAuditEntryView| {
        tool_filter
            .as_ref()
            .is_none_or(|f| e.tool.to_lowercase().contains(f.as_str()))
            && outcome.as_ref().is_none_or(|o| e.outcome == *o)
    };
    let filtered = tool_filter.is_some() || outcome.is_some();

    // Newest file first: the live log, then rotated backups (only when
    // filters are active; the unfiltered tail never needs history).
    let mut files = vec![path.clone()];
    if filtered {
        for index in 1..=3 {
            let backup = path.with_extension(format!("{index}.jsonl"));
            if backup.exists() {
                files.push(backup);
            }
        }
    }
    let mut entries: Vec<McpAuditEntryView> = Vec::new();
    for file in files {
        let Ok(raw) = std::fs::read_to_string(&file) else {
            continue;
        };
        for line in raw.lines().rev() {
            if entries.len() >= lines {
                break;
            }
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(parsed) = serde_json::from_str::<AuditLine>(line) {
                let entry = to_entry(parsed);
                if matches(&entry) {
                    entries.push(entry);
                }
            }
        }
        if entries.len() >= lines {
            break;
        }
    }
    entries.reverse();
    entries
}

/// Uid of the global Merge profile that custom rules live in.
const MERGE_UID: &str = "Merge";

/// Read the global Merge profile as a YAML mapping (empty mapping when unset).
async fn read_merge_mapping() -> Result<serde_yaml_ng::Mapping> {
    let content = crate::cmd::profile::read_profile_file(MERGE_UID.into())
        .await
        .map_err(|e| anyhow::anyhow!(format!("{e:?}")))?;
    if content.trim().is_empty() {
        return Ok(serde_yaml_ng::Mapping::new());
    }
    let value: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&content).context("parse the global Merge profile as YAML")?;
    Ok(value.as_mapping().cloned().unwrap_or_default())
}

fn merge_rule_list(mapping: &serde_yaml_ng::Mapping, key: &str) -> Vec<std::string::String> {
    mapping
        .get(serde_yaml_ng::Value::from(key))
        .and_then(|v| v.as_sequence())
        .map_or_else(Vec::new, |seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(std::string::String::from))
                .collect()
        })
}

/// Replace one rule list in the Merge mapping and persist it through the same
/// save pipeline the GUI editor uses: validate, apply to the running core, and
/// restore the previous file on any failure.
async fn write_merge_rules(
    mapping: &mut serde_yaml_ng::Mapping,
    key: &str,
    rules: Vec<std::string::String>,
) -> Result<serde_json::Value> {
    mapping.insert(
        serde_yaml_ng::Value::from(key),
        serde_yaml_ng::Value::Sequence(rules.into_iter().map(serde_yaml_ng::Value::from).collect()),
    );
    save_merge_mapping(mapping).await
}

async fn save_merge_mapping(mapping: &serde_yaml_ng::Mapping) -> Result<serde_json::Value> {
    let yaml = serde_yaml_ng::to_string(mapping).context("serialize the Merge profile")?;
    let outcome = crate::cmd::save_profile::save_profile_file(MERGE_UID.into(), Some(yaml))
        .await
        .map_err(|e| anyhow::anyhow!(format!("{e:?}")))?;
    if !outcome.is_valid() {
        anyhow::bail!("core rejected the updated rules and the file was rolled back: {outcome}");
    }
    Ok(serde_json::json!({ "applied": true, "persisted": true }))
}

// ---- Native confirmation dialog (HumanConfirmer over a Tauri window) ----

/// One pending native confirmation prompt, shown in the confirm window.
#[derive(Debug, Clone, serde::Serialize, specta::Type)]
pub struct McpConfirmRequestView {
    pub id: String,
    pub tool: String,
    pub args: String,
    pub description: String,
    pub client: Option<String>,
    pub caller: String,
    pub remote: bool,
    pub timeout_secs: u64,
}

impl From<&clash_verge_mcp::HumanConfirmRequest> for McpConfirmRequestView {
    fn from(req: &clash_verge_mcp::HumanConfirmRequest) -> Self {
        Self {
            id: req.id.clone(),
            tool: req.tool.clone(),
            args: req.args.clone(),
            description: req.description.clone(),
            client: req.client.clone(),
            caller: req.caller.clone(),
            remote: req.remote,
            timeout_secs: req.timeout_secs,
        }
    }
}

type PendingConfirmMap = std::collections::HashMap<String, (McpConfirmRequestView, tokio::sync::oneshot::Sender<bool>)>;

/// Answers awaited by in-flight confirm() calls, keyed by request id. Every
/// id is answerable exactly once: answering removes the entry.
static CONFIRM_PENDING: OnceLock<Arc<std::sync::Mutex<PendingConfirmMap>>> = OnceLock::new();

fn confirm_pending() -> &'static Arc<std::sync::Mutex<PendingConfirmMap>> {
    CONFIRM_PENDING.get_or_init(|| Arc::new(std::sync::Mutex::new(PendingConfirmMap::new())))
}

const CONFIRM_WINDOW_LABEL: &str = "mcp-confirm";

/// The app's native confirmation dialog: shows one prompt (the server
/// serializes them) in a dedicated always-on-top window and waits for the
/// answer that window sends through respond_mcp_confirmation. No HTTP/MCP
/// path can answer a prompt.
pub struct NativeConfirmer;

#[async_trait::async_trait]
impl clash_verge_mcp::HumanConfirmer for NativeConfirmer {
    async fn confirm(&self, request: clash_verge_mcp::HumanConfirmRequest) -> clash_verge_mcp::ConfirmOutcome {
        use clash_verge_mcp::ConfirmOutcome;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let view = McpConfirmRequestView::from(&request);
        confirm_pending()
            .lock()
            .unwrap()
            .insert(request.id.clone(), (view.clone(), tx));
        if let Err(e) = show_confirm_window(&view) {
            confirm_pending().lock().unwrap().remove(&request.id);
            logging!(error, Type::Setup, "show MCP confirmation window: {e:#}");
            return ConfirmOutcome::Cancelled;
        }
        match rx.await {
            Ok(true) => ConfirmOutcome::Allowed,
            Ok(false) => ConfirmOutcome::Denied,
            // Sender dropped: cancelled (restart) without an answer.
            Err(_) => ConfirmOutcome::Cancelled,
        }
    }

    fn cancel(&self, id: &str) {
        use tauri::Emitter as _;
        if confirm_pending().lock().unwrap().remove(id).is_some() {
            let app = Handle::app_handle();
            let _ = app.emit_to(CONFIRM_WINDOW_LABEL, "mcp:confirm-cancel", id);
            hide_confirm_window_when_idle();
        }
    }
}

/// Show (creating on first use) the confirmation window and deliver the
/// request. Pops to the front even when the main window is hidden/in tray.
fn show_confirm_window(view: &McpConfirmRequestView) -> Result<()> {
    use tauri::{Emitter as _, Manager as _};
    let app = Handle::app_handle();
    if let Some(window) = app.get_webview_window(CONFIRM_WINDOW_LABEL) {
        window.show()?;
        let _ = window.unminimize();
        window.set_focus()?;
    } else {
        let window =
            tauri::WebviewWindowBuilder::new(app, CONFIRM_WINDOW_LABEL, tauri::WebviewUrl::App("index.html".into()))
                .title("MCP Confirmation")
                .inner_size(480.0, 400.0)
                .resizable(false)
                .always_on_top(true)
                .center()
                .visible(false)
                .build()
                .context("create MCP confirmation window")?;
        // Closing the window denies every pending prompt and hides it.
        window.on_window_event(move |event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                deny_all_pending();
            }
        });
        let window = app
            .get_webview_window(CONFIRM_WINDOW_LABEL)
            .context("confirmation window missing after build")?;
        window.show()?;
        window.set_focus()?;
    }
    // The freshly created window also pulls pending prompts on load
    // (get_pending_mcp_confirmations), so a fast emit cannot be lost.
    app.emit_to(CONFIRM_WINDOW_LABEL, "mcp:confirm-request", view)?;
    Ok(())
}

/// Deny every pending prompt and hide the window (window close path).
fn deny_all_pending() {
    let senders: Vec<_> = confirm_pending()
        .lock()
        .unwrap()
        .drain()
        .map(|(_, (_, tx))| tx)
        .collect();
    for tx in senders {
        let _ = tx.send(false);
    }
    hide_confirm_window_when_idle();
}

/// Drop every pending answer channel (outcome: cancelled) and hide the
/// window; used when the MCP server stops or restarts.
pub fn cancel_all_pending() {
    confirm_pending().lock().unwrap().clear();
    hide_confirm_window_when_idle();
}

fn hide_confirm_window_when_idle() {
    use tauri::Manager as _;
    if !confirm_pending().lock().unwrap().is_empty() {
        return;
    }
    if let Some(window) = Handle::app_handle().get_webview_window(CONFIRM_WINDOW_LABEL) {
        let _ = window.hide();
    }
}

/// Current pending prompts, pulled by the confirmation window on load so a
/// prompt emitted before its listener registered is never lost. The server
/// serializes prompts one at a time, so at most one entry is visible.
pub fn pending_confirm_requests() -> Vec<McpConfirmRequestView> {
    confirm_pending()
        .lock()
        .unwrap()
        .values()
        .map(|(view, _)| view.clone())
        .collect()
}

/// Answer a pending prompt; only the confirmation window may call this (the
/// command enforces the window label). Each id answers exactly once: the
/// entry is removed before the answer is delivered. Returns false for
/// unknown or already-answered ids.
pub fn answer_pending(id: &str, approved: bool) -> bool {
    let Some((_, tx)) = confirm_pending().lock().unwrap().remove(id) else {
        return false;
    };
    let _ = tx.send(approved);
    hide_confirm_window_when_idle();
    true
}
