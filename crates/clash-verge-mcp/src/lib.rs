//! Embedded MCP server for Clash Verge Rev.
//!
//! Self-contained crate: the app hands it a [`CoreApi`] implementation backed
//! by the running Mihomo core, and this crate serves MCP over Streamable HTTP
//! on 127.0.0.1 with bearer-token authentication.

mod audit;
mod auth;
mod confirm;
mod oauth;
mod scenes;
mod server;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use axum::{middleware, routing::get, Router};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use tokio_util::sync::CancellationToken;

pub use audit::AuditLog;
pub use auth::normalize_allowed_host;
pub use confirm::{ConfirmOutcome, ConfirmationStore, HumanConfirmRequest, HumanConfirmer, PendingAction, TakeOutcome};
pub use oauth::OAuthServer;
pub use scenes::{Scene, SceneStore};

/// Every tool the server registers, for status surfaces (settings page).
/// Keep in sync with the `#[tool]` methods in server.rs.
pub const TOOL_NAMES: &[&str] = &[
    "get_version",
    "get_proxies",
    "get_mode",
    "get_base_config",
    "switch_mode",
    "get_connections",
    "get_rules",
    "get_rule_providers",
    "get_proxy_providers",
    "test_group_delay",
    "select_node",
    "update_proxy_provider",
    "healthcheck_proxy_provider",
    "update_rule_provider",
    "update_geo",
    "close_all_connections",
    "close_connection",
    "flush_fakeip_cache",
    "flush_dns_cache",
    "restart_core",
    "list_profiles",
    "get_verge_config",
    "get_runtime_yaml",
    "get_runtime_logs",
    "get_profile_content",
    "refresh_profile",
    "save_scene",
    "list_scenes",
    "delete_scene",
    "apply_scene",
    "sample_traffic",
    "switch_profile",
    "set_log_level",
    "set_system_proxy",
    "set_tun_mode",
    "set_mixed_port",
    "import_profile",
    "create_profile",
    "delete_profile",
    "list_custom_rules",
    "add_custom_rule",
    "delete_custom_rule",
    "diagnose_domain",
    "smart_select",
    "undo_last_change",
    "get_server_status",
    "list_oauth_clients",
    "revoke_oauth_client",
    "confirm_action",
    "cancel_action",
];
pub use server::ClashVergeMcp;

/// Generate a fresh random bearer token for first-run configuration.
pub fn generate_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Runtime configuration for the MCP server.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct McpConfig {
    /// Whether the MCP server starts with the app.
    pub enabled: bool,
    /// Bind host. Must stay loopback; the server refuses non-loopback hosts.
    pub host: String,
    /// TCP port on the loopback interface.
    pub port: u16,
    /// Bearer token required in the `Authorization` header.
    pub token: String,
    /// Destructive operations require a single-use confirmation token.
    pub require_confirmation: bool,
    /// Seconds a confirmation token stays valid.
    pub confirmation_ttl_secs: u64,
    /// Where named scenes are stored (JSON). None disables scene tools.
    #[serde(default)]
    pub scenes_path: Option<std::path::PathBuf>,
    /// Serve OAuth 2.1 endpoints (DCR + consent + token) so cloud clients
    /// such as ChatGPT workspace connectors can sign in. Defaults to false;
    /// enable it only when a cloud client actually needs it.
    #[serde(default)]
    pub oauth_enabled: bool,
    /// Read-only mode: only query tools are served; every write tool is
    /// rejected. For exposing the server to external or untrusted clients.
    #[serde(default)]
    pub read_only: bool,
    /// Tool groups to disable entirely: any of "query", "write",
    /// "destructive", "network". A tool is rejected when any group it
    /// belongs to (from its MCP annotations) is listed here.
    #[serde(default)]
    pub disabled_tool_groups: Vec<String>,
    /// Refuse destructive actions when the client cannot confirm in-band
    /// (MCP elicitation) and no native confirmation dialog is available,
    /// instead of falling back to single-use confirmation tokens. Accepts
    /// only the human confirmation paths (elicitation / native dialog).
    #[serde(default)]
    pub require_human_confirmation: bool,
    /// Allow AI clients to self-confirm destructive actions with single-use
    /// tokens when no human confirmation channel is available. Defaults to
    /// false: the token flow is never an automatic fallback, it must be
    /// explicitly enabled.
    #[serde(default)]
    pub allow_self_confirm: bool,
    /// Seconds an in-band elicitation dialog waits for the user before the
    /// action is rejected as unanswered.
    #[serde(default = "default_elicitation_timeout_secs")]
    pub elicitation_timeout_secs: u64,
    /// Extra Host names (reverse-tunnel domains) the server accepts requests
    /// for. Loopback hosts are always accepted; anything else is rejected so
    /// a DNS-rebinding page cannot reach the API under its own domain.
    /// Entries match by host name; any port is accepted.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

const fn default_elicitation_timeout_secs() -> u64 {
    120
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            // Off by default: the server only starts after the user flips the
            // switch on the MCP settings page, matching the README flow.
            enabled: false,
            host: "127.0.0.1".to_string(),
            port: 39127,
            token: generate_token(),
            require_confirmation: true,
            scenes_path: None,
            confirmation_ttl_secs: 120,
            oauth_enabled: false,
            read_only: false,
            disabled_tool_groups: Vec::new(),
            require_human_confirmation: false,
            allow_self_confirm: false,
            elicitation_timeout_secs: default_elicitation_timeout_secs(),
            allowed_hosts: Vec::new(),
        }
    }
}

/// The operations the MCP tools need from the running Mihomo core.
///
/// Implemented in `src-tauri` on top of `tauri-plugin-mihomo`, and by a mock
/// in this crate's tests. Values are JSON to keep this crate independent of
/// the plugin's concrete model types.
#[async_trait::async_trait]
pub trait CoreApi: Send + Sync + 'static {
    /// Core version info (`GET /version`).
    async fn version(&self) -> Result<serde_json::Value>;
    /// All proxies and groups (`GET /proxies`).
    async fn proxies(&self) -> Result<serde_json::Value>;
    /// Current base config snapshot (`GET /configs`).
    async fn base_config(&self) -> Result<serde_json::Value>;
    /// Patch the base config (`PATCH /configs`), e.g. `{"mode": "rule"}`.
    async fn patch_base_config(&self, patch: serde_json::Value) -> Result<()>;
    /// Live connections (`GET /connections`).
    async fn connections(&self) -> Result<serde_json::Value>;
    /// All rules (`GET /rules`).
    async fn rules(&self) -> Result<serde_json::Value>;
    /// Rule providers (`GET /providers/rules`).
    async fn rule_providers(&self) -> Result<serde_json::Value>;
    /// Proxy providers (`GET /providers/proxies`).
    async fn proxy_providers(&self) -> Result<serde_json::Value>;
    /// Latency-test every node in a group (`GET /group/:name/delay`).
    async fn delay_group(&self, group: &str, test_url: &str, timeout_ms: u32) -> Result<serde_json::Value>;
    /// Select a node in a group (`PUT /proxies/:group` with `{"name": node}`).
    async fn select_node(&self, group: &str, node: &str) -> Result<()>;
    /// Close every live connection (`DELETE /connections`). Destructive.
    async fn close_all_connections(&self) -> Result<()>;
    /// Close one connection (`DELETE /connections/:id`). Destructive.
    async fn close_connection(&self, id: &str) -> Result<()>;
    /// Flush the fake-ip cache (`GET /cache/fakeip/flush`). Disruptive.
    async fn flush_fakeip(&self) -> Result<()>;
    /// Flush the DNS cache (`GET /cache/dns/flush`). Disruptive.
    async fn flush_dns(&self) -> Result<()>;
    /// Restart the core (`POST /restart`). Disruptive.
    async fn restart(&self) -> Result<()>;
    /// Re-pull a proxy provider's nodes (`PUT /providers/proxies/:name`).
    async fn update_proxy_provider(&self, name: &str) -> Result<()>;
    /// Health-check a proxy provider (`GET /providers/proxies/:name/healthcheck`).
    async fn healthcheck_proxy_provider(&self, name: &str) -> Result<()>;
    /// Re-pull a rule provider (`PUT /providers/rules/:name`).
    async fn update_rule_provider(&self, name: &str) -> Result<()>;
    /// Update the geo databases (`POST /configs/geo`).
    async fn update_geo(&self) -> Result<()>;
    /// Sample live traffic over the websocket for `seconds`, return aggregated rates.
    async fn sample_traffic(&self, seconds: u32) -> Result<serde_json::Value>;
}

/// App-level (Verge) operations exposed to MCP tools, implemented by the
/// glue layer in `src-tauri`. Kept separate from [`CoreApi`]: the core
/// client talks to the running kernel, these talk to the app's own state.
#[async_trait::async_trait]
pub trait VergeApi: Send + Sync + 'static {
    /// Profile list with the current profile id.
    async fn profiles(&self) -> Result<serde_json::Value>;
    /// Switch the active profile (app-level: re-render + core reload).
    async fn switch_profile(&self, uid: &str) -> Result<serde_json::Value>;
    /// Verge application settings (ports, toggles, autostart, ...).
    async fn verge_config(&self) -> Result<serde_json::Value>;
    /// The fully rendered running config as YAML (contains proxy credentials).
    async fn runtime_yaml(&self) -> Result<String>;
    /// Recent core log lines captured by the app.
    async fn runtime_logs(&self) -> Result<serde_json::Value>;
    /// Raw YAML content of a stored profile (contains subscription credentials).
    async fn profile_content(&self, uid: &str) -> Result<String>;
    /// Re-fetch a subscription profile from its URL and re-render if active.
    async fn refresh_profile(&self, uid: &str) -> Result<serde_json::Value>;
    /// Change the outbound mode the app-consistent way: patch the core,
    /// persist the mode to the clash config, and notify the frontend/tray.
    async fn change_mode(&self, mode: &str) -> Result<()>;
    /// Change the core log level the app-consistent way: patch the core and
    /// persist the level to the clash config (survives restarts).
    async fn set_log_level(&self, level: &str) -> Result<()>;
    /// Enable/disable the OS system proxy (app settings path, persisted).
    async fn set_system_proxy(&self, enabled: bool) -> Result<serde_json::Value>;
    /// Enable/disable TUN mode (app settings path, persisted; reconciles service).
    async fn set_tun_mode(&self, enabled: bool) -> Result<serde_json::Value>;
    /// Change the mixed proxy port (app settings path, persisted; restarts core).
    async fn set_mixed_port(&self, port: u16) -> Result<serde_json::Value>;
    /// Import a subscription from a URL (same path as the GUI import).
    async fn import_profile(&self, url: &str, name: Option<&str>) -> Result<serde_json::Value>;
    /// Create a local profile from inline YAML content (same path as the GUI).
    async fn create_profile(&self, name: &str, content: Option<String>) -> Result<serde_json::Value>;
    /// Delete a profile by uid (same path as the GUI delete).
    async fn delete_profile(&self, uid: &str) -> Result<serde_json::Value>;
    /// List custom rules from the global Merge profile (prepend/append).
    async fn list_custom_rules(&self) -> Result<serde_json::Value>;
    /// Add a custom rule to the global Merge profile and apply it.
    async fn add_custom_rule(&self, rule: &str, position: &str) -> Result<serde_json::Value>;
    /// Delete a custom rule from the global Merge profile and apply it.
    async fn delete_custom_rule(&self, rule: &str) -> Result<serde_json::Value>;
}

/// Handle to a running MCP server instance.
pub struct McpServerHandle {
    pub addr: SocketAddr,
    shutdown: CancellationToken,
    join: tokio::task::JoinHandle<()>,
}

impl McpServerHandle {
    /// Gracefully stop the server and wait for it to finish.
    pub async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.join.await;
    }
}

/// Start the MCP server. Fails on non-loopback hosts and on empty tokens.
///
/// `audit` is the JSONL audit-log path; `None` disables audit logging.
/// `verge` enables the app-level tools (profiles) when present.
pub async fn start(
    core: Arc<dyn CoreApi>,
    verge: Option<Arc<dyn VergeApi>>,
    config: McpConfig,
    audit: Option<&std::path::Path>,
) -> Result<McpServerHandle> {
    start_with_confirmer(core, verge, config, audit, None).await
}

/// Start the server with a native human-confirmation channel (the host app's
/// dialog). Headless callers pass None and keep elicitation + the explicit
/// token mode only.
pub async fn start_with_confirmer(
    core: Arc<dyn CoreApi>,
    verge: Option<Arc<dyn VergeApi>>,
    config: McpConfig,
    audit: Option<&std::path::Path>,
    human_confirmer: Option<Arc<dyn HumanConfirmer>>,
) -> Result<McpServerHandle> {
    if config.token.is_empty() {
        anyhow::bail!("MCP bearer token must not be empty");
    }
    let bind_ip: std::net::IpAddr = config
        .host
        .parse()
        .with_context(|| format!("invalid MCP bind host: {}", config.host))?;
    if !bind_ip.is_loopback() {
        anyhow::bail!("MCP server only binds to loopback, got {}", config.host);
    }

    let audit_log = match audit {
        Some(path) => Some(AuditLog::new(path).with_context(|| format!("open audit log {}", path.display()))?),
        None => None,
    };
    let mut oauth = oauth::OAuthServer::load(audit.map(|p| p.with_file_name("oauth.json")).as_deref())
        .context("load OAuth state")?;
    let static_token = Arc::<str>::from(config.token.as_str());
    oauth.set_expected_token(Arc::clone(&static_token));
    let oauth = Arc::new(oauth);

    let shared = server::SharedState {
        core,
        verge,
        mode_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        confirmations: ConfirmationStore::default(),
        audit: audit_log,
        scenes: config.scenes_path.clone().map(SceneStore::new),
        require_confirmation: config.require_confirmation,
        confirmation_ttl: std::time::Duration::from_secs(config.confirmation_ttl_secs.max(5)),
        read_only: config.read_only,
        disabled_tool_groups: config.disabled_tool_groups.clone(),
        require_human_confirmation: config.require_human_confirmation,
        allow_self_confirm: config.allow_self_confirm,
        human_confirmer,
        confirm_gate: tokio::sync::Semaphore::new(1),
        confirm_queue: std::sync::atomic::AtomicUsize::new(0),
        elicitation_timeout: std::time::Duration::from_secs(config.elicitation_timeout_secs.max(1)),
        undo: std::sync::Mutex::new(std::collections::HashMap::new()),
        oauth: config.oauth_enabled.then(|| Arc::clone(&oauth)),
        started_at: std::time::Instant::now(),
        sessions: std::sync::Mutex::new(std::collections::HashMap::new()),
    };
    let shared = Arc::new(shared);

    let shutdown = CancellationToken::new();
    let service_state = Arc::clone(&shared);
    let service = StreamableHttpService::new(
        move || Ok(ClashVergeMcp::new(Arc::clone(&service_state))),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default().with_cancellation_token(shutdown.child_token()),
    );

    let auth_state = auth::AuthState {
        token: static_token,
        oauth: Arc::clone(&oauth),
    };
    let router = Router::new()
        .route_service("/mcp", service)
        .route("/healthz", get(|| async { "ok" }))
        .layer(middleware::from_fn_with_state(auth_state, auth::require_bearer));

    let router = if config.oauth_enabled {
        let oauth_routes = Router::new()
            .route(
                "/.well-known/oauth-authorization-server",
                get(oauth::authorization_server_metadata),
            )
            .route(
                "/.well-known/oauth-protected-resource",
                get(oauth::protected_resource_metadata),
            )
            .route("/oauth/register", axum::routing::post(oauth::register))
            .route(
                "/oauth/authorize",
                get(oauth::authorize_get).post(oauth::authorize_post),
            )
            .route("/oauth/token", axum::routing::post(oauth::token))
            .with_state(oauth);
        router.merge(oauth_routes)
    } else {
        router
    };

    // DNS-rebinding defense on every route: the Host header must be
    // loopback or a configured `allowed_hosts` entry.
    let host_guard = auth::HostGuardState {
        allowed_hosts: config
            .allowed_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect(),
    };
    let router = router.layer(middleware::from_fn_with_state(host_guard, auth::host_guard));

    let listener = tokio::net::TcpListener::bind((bind_ip, config.port))
        .await
        .with_context(|| format!("failed to bind MCP server on {}:{}", config.host, config.port))?;
    let addr = listener.local_addr()?;

    let server_shutdown = shutdown.clone();
    let join = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move { server_shutdown.cancelled().await })
            .await;
    });

    tracing::info!(%addr, "MCP server listening");
    Ok(McpServerHandle { addr, shutdown, join })
}
