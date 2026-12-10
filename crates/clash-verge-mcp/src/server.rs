//! The MCP tool surface, backed by a [`CoreApi`].
//!
//! Guardrails, per the agreed architecture:
//! - destructive operations do not execute on first call: the user confirms
//!   in the client (elicitation) or the app's native dialog; when AI
//!   self-confirm is enabled, a single-use confirmation token that
//!   `confirm_action` must redeem is returned instead;
//! - config writes go through snapshot → apply → health-check → rollback;
//! - every tool call is recorded in the audit log (summaries only).

use std::sync::Arc;
use std::sync::OnceLock;

use anyhow::Result;
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{
        CallToolResult, ContentBlock, GetPromptRequestParams, GetPromptResponse, GetPromptResult, Implementation,
        ListPromptsResult, ListResourcesResult, PaginatedRequestParams, Prompt, PromptArgument, PromptMessage,
        ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource, ResourceContents, Role,
        ServerCapabilities, ServerConfig,
    },
    schemars, tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler,
};
use serde_json::{json, Value};

use crate::{AuditLog, ConfirmationStore, CoreApi, PendingAction, TakeOutcome, VergeApi};

tokio::task_local! {
    /// Per-request caller context, set by `call_tool` from the HTTP request
    /// the MCP message arrived on and read by the audit + confirmation code.
    /// Task-local (like rmcp's own ORIGINATING_REQUEST), so it does not
    /// cross `tokio::spawn`.
    static REQUEST_CONTEXT: RequestContextInfo
}

/// Who is calling and on which MCP session, for audit attribution and for
/// binding confirmation tokens to the session that minted them.
#[derive(Clone, Default)]
struct RequestContextInfo {
    /// `static-token` or `oauth:<client_id>`, from the auth middleware.
    caller: Option<String>,
    /// The `mcp-session-id` header, when the client runs a session.
    session_id: Option<String>,
    /// True when the request arrived on a non-loopback Host (reverse tunnel).
    remote: bool,
    /// The client peer, for in-band confirmation via MCP elicitation.
    peer: Option<rmcp::service::Peer<rmcp::RoleServer>>,
}

impl RequestContextInfo {
    fn with_peer(mut self, peer: rmcp::service::Peer<rmcp::RoleServer>) -> Self {
        self.peer = Some(peer);
        self
    }
}

fn current_request_context() -> RequestContextInfo {
    REQUEST_CONTEXT.try_with(Clone::clone).unwrap_or_default()
}

const VALID_MODES: [&str; 3] = ["rule", "global", "direct"];

/// Maximum native confirmation prompts (active + waiting) at once; overflow
/// is rejected instead of piling dialogs up.
const CONFIRM_QUEUE_CAP: usize = 8;

/// Mihomo rule types accepted by add_custom_rule (validated before touching disk).
const VALID_RULE_TYPES: [&str; 30] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "GEOSITE",
    "GEOIP",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-SUFFIX",
    "IP-ASN",
    "SRC-IP-CIDR",
    "SRC-IP-SUFFIX",
    "SRC-PORT",
    "DST-PORT",
    "PROCESS-NAME",
    "PROCESS-NAME-REGEX",
    "PROCESS-PATH",
    "PROCESS-PATH-REGEX",
    "UID",
    "NETWORK",
    "DSCP",
    "RULE-SET",
    "AND",
    "OR",
    "NOT",
    "SUB-RULES",
    "IN-TYPE",
    "IN-NAME",
    "IN-USER",
    "MATCH",
];

/// Rule types whose value is a regular expression compiled by the core.
const REGEX_RULE_TYPES: [&str; 3] = ["DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"];

/// Shape-check one rule line: TYPE,value[,policy][,no-resolve]. MATCH needs no value.
fn validate_rule(rule: &str) -> Result<(), String> {
    let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
    let Some(kind) = parts.first() else {
        return Err("rule must not be empty".to_string());
    };
    if kind.is_empty() {
        return Err("rule must not be empty".to_string());
    }
    let upper = kind.to_ascii_uppercase();
    if !VALID_RULE_TYPES.contains(&upper.as_str()) {
        return Err("unknown rule type (expected e.g. DOMAIN, DOMAIN-SUFFIX, GEOIP, MATCH)".to_string());
    }
    if kind.eq_ignore_ascii_case("MATCH") {
        return Ok(());
    }
    if ["AND", "OR", "NOT"].contains(&upper.as_str()) {
        // Composite rules nest conditions in parentheses: the part after the
        // first comma must be one balanced parenthesized condition list. Deep
        // structure is validated by the core when the profile is applied.
        let after_kind = rule.split_once(',').map_or("", |(_, rest)| rest.trim_start());
        if !after_kind.starts_with('(') {
            return Err(format!("{upper} needs a parenthesized condition list, e.g. {upper},((DOMAIN,a.com),(DOMAIN-SUFFIX,b.com)),DIRECT"));
        }
        let mut depth = 0usize;
        let mut closed_at = None;
        for (i, ch) in after_kind.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        closed_at = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        match closed_at {
            Some(i) if after_kind[i + 1..].trim_start().starts_with(',') || after_kind[i + 1..].trim().is_empty() => {}
            _ => {
                return Err(format!("{upper} has an unbalanced condition list, e.g. {upper},((DOMAIN,a.com),(DOMAIN-SUFFIX,b.com)),DIRECT"));
            }
        }
        return Ok(());
    }
    if parts.len() < 2 || parts[1].is_empty() {
        return Err("rule needs a value after the type, e.g. DOMAIN-SUFFIX,example.com,DIRECT".to_string());
    }
    if REGEX_RULE_TYPES.contains(&upper.as_str()) && regex_lite::Regex::new(parts[1]).is_err() {
        return Err(format!("invalid regular expression in {upper} rule"));
    }
    if parts.len() > 4 || (parts.len() == 4 && !parts[3].eq_ignore_ascii_case("no-resolve")) {
        return Err("rule has too many parts (expected TYPE,value[,policy][,no-resolve])".to_string());
    }
    Ok(())
}

/// Extract the policy target of a simple (non-composite) rule, if it names one.
fn rule_policy(rule: &str) -> Option<String> {
    let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
    let kind = parts.first()?.to_ascii_uppercase();
    if ["AND", "OR", "NOT"].contains(&kind.as_str()) {
        // AND,((...),(...)),policy: the policy follows the closing paren.
        let close = rule.rfind(')')?;
        let tail = rule[close + 1..].trim_start_matches(',').trim();
        return (!tail.is_empty() && !tail.eq_ignore_ascii_case("no-resolve")).then(|| tail.to_string());
    }
    let idx = if kind == "MATCH" { 1 } else { 2 };
    let policy = parts.get(idx)?;
    (!policy.is_empty() && !policy.eq_ignore_ascii_case("no-resolve")).then(|| policy.to_string())
}

/// Targets that always exist without being defined as a proxy or group.
const BUILTIN_POLICIES: [&str; 5] = ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL"];

/// Extract host and port from an http(s) URL, stripping userinfo. Returns
/// None when the authority cannot be parsed.
fn url_host_port(url: &str) -> Option<(std::string::String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let default_port: u16 = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    if let Some(inner) = hostport.strip_prefix('[') {
        // IPv6 literal: [::1]:8443
        let (v6, tail) = inner.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Some((v6.to_string(), port));
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            Some((h.to_string(), p.parse().ok()?))
        }
        _ => Some((hostport.to_string(), default_port)),
    }
}

/// True when the address is loopback, private, link-local or otherwise not a
/// public unicast target a subscription should come from.
fn ip_not_public(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || (o[0] == 100 && o[1] & 0xC0 == 64)
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 224
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ip_not_public(&std::net::IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link local
        }
    }
}

/// SSRF guard for import_profile: the confirmation gate asks a human, but the
/// URL itself should never point at loopback, private or link-local targets
/// (cloud metadata endpoints included). DNS results must be public too.
async fn guard_subscription_url(url: &str) -> Result<(), String> {
    let Some((host, port)) = url_host_port(url) else {
        return Err("could not parse the subscription url host".to_string());
    };
    if host.is_empty() {
        return Err("could not parse the subscription url host".to_string());
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if ip_not_public(&ip) {
            return Err(format!("subscription url points at a non-public address: {host}"));
        }
        return Ok(());
    }
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") || !host.contains('.') {
        return Err(format!("subscription url host is not a public host: {host}"));
    }
    let resolved = tokio::net::lookup_host((host.as_str(), port)).await;
    match resolved {
        Ok(addrs) => {
            let addrs: Vec<_> = addrs.collect();
            if addrs.is_empty() {
                return Err(format!("subscription host does not resolve: {host}"));
            }
            if let Some(bad) = addrs.iter().map(|a| a.ip()).find(ip_not_public) {
                return Err(format!("subscription host resolves to a non-public address: {bad}"));
            }
            Ok(())
        }
        Err(e) => Err(format!("subscription host does not resolve: {host} ({e})")),
    }
}

impl ClashVergeMcp {
    /// Reject rules whose policy target is neither a builtin nor a known
    /// proxy/group name. Skipped (not failed) when the core cannot be asked,
    /// so a core outage never blocks rule edits; the core's own apply-time
    /// validation remains the backstop.
    async fn check_rule_policy(&self, rule: &str) -> Result<(), String> {
        let Some(policy) = rule_policy(rule) else {
            return Ok(());
        };
        if BUILTIN_POLICIES.contains(&policy.to_ascii_uppercase().as_str()) {
            return Ok(());
        }
        let Ok(proxies) = self.state.core.proxies().await else {
            return Ok(());
        };
        let known = proxies
            .get("proxies")
            .and_then(|p| p.as_object())
            .is_some_and(|p| p.contains_key(&policy));
        if known {
            Ok(())
        } else {
            Err(format!("policy or proxy group not found: {policy}"))
        }
    }
}

/// A reversible change captured before it was applied. Single-level per
/// caller: every new change replaces the caller's previous entry, and
/// destructive confirm-gated actions never enter the undo slot. `expected`
/// is the value right after the change; undo refuses to replay when the
/// live value no longer matches (someone else changed it since).
pub(crate) struct UndoEntry {
    description: String,
    action: UndoAction,
    expected: String,
    /// When the change was recorded (epoch seconds); slots expire after an
    /// hour so the map stays bounded across long server uptimes.
    at: u64,
}

/// The inverse operations undo_last_change knows how to replay.
pub(crate) enum UndoAction {
    Mode(String),
    LogLevel(String),
    SelectNode { group: String, node: String },
    SwitchProfile(String),
    SystemProxy(bool),
    TunMode(bool),
    MixedPort(u16),
}

impl UndoAction {
    fn describe(&self) -> String {
        match self {
            Self::Mode(mode) => format!("restore the outbound mode to {mode}"),
            Self::LogLevel(level) => format!("restore the log level to {level}"),
            Self::SelectNode { group, node } => format!("re-select node {node} in group {group}"),
            Self::SwitchProfile(uid) => format!("switch the active profile back to {uid}"),
            Self::SystemProxy(enabled) => {
                format!("{} the OS system proxy", if *enabled { "enable" } else { "disable" })
            }
            Self::TunMode(enabled) => format!("{} TUN mode", if *enabled { "enable" } else { "disable" }),
            Self::MixedPort(port) => format!("restore the mixed proxy port to {port}"),
        }
    }
}

/// State shared by every MCP session on this server.
pub struct SharedState {
    pub core: Arc<dyn CoreApi>,
    pub verge: Option<Arc<dyn VergeApi>>,
    /// Serializes mode switches so concurrent clients cannot interleave
    /// patch/health-check sequences.
    pub mode_lock: Arc<tokio::sync::Mutex<()>>,
    pub scenes: Option<crate::scenes::SceneStore>,
    pub confirmations: ConfirmationStore,
    pub audit: Option<AuditLog>,
    pub require_confirmation: bool,
    pub confirmation_ttl: std::time::Duration,
    /// When true every write tool is rejected; only queries are served.
    pub read_only: bool,
    /// Refuse destructive actions when the client cannot confirm in-band
    /// (elicitation) and no native dialog is available, instead of issuing
    /// single-use confirmation tokens. Accepts only the human paths.
    pub require_human_confirmation: bool,
    /// Allow single-use confirmation tokens (AI self-confirm) when no human
    /// confirmation channel answered. Never an automatic fallback.
    pub allow_self_confirm: bool,
    /// Native human-confirmation channel (the host app's dialog), when the
    /// server runs inside the app.
    pub human_confirmer: Option<Arc<dyn crate::HumanConfirmer>>,
    /// Serializes native confirmation prompts: one dialog at a time.
    pub confirm_gate: tokio::sync::Semaphore,
    /// Number of confirmation prompts active or waiting; bounded by
    /// [`CONFIRM_QUEUE_CAP`].
    pub confirm_queue: std::sync::atomic::AtomicUsize,
    /// How long an elicitation dialog waits for the user before the action
    /// is rejected as unanswered.
    pub elicitation_timeout: std::time::Duration,
    /// Tool groups turned off in mcp.json ("query" | "write" | "destructive"
    /// | "network"). A tool is rejected when any of its groups is disabled.
    pub disabled_tool_groups: Vec<String>,
    /// The latest reversible change per caller, for undo_last_change.
    /// Keyed by caller identity so one client cannot undo another's change.
    pub(crate) undo: std::sync::Mutex<std::collections::HashMap<String, UndoEntry>>,
    /// OAuth authorization server state, when oauth_enabled. Management
    /// tools report unavailable without it.
    pub oauth: Option<Arc<crate::OAuthServer>>,
    /// Process start of this server instance (uptime for get_server_status).
    pub started_at: std::time::Instant,
    /// Recently active MCP sessions: session id -> last seen (epoch secs),
    /// for the active-session count in get_server_status.
    pub sessions: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

impl SharedState {
    fn audit(&self, tool: &str, args: &str, outcome: &str, detail: Option<&str>) {
        if let Some(log) = &self.audit {
            // Redact at the audit boundary: no call site (including
            // PendingAction::describe, which embeds the raw import URL) can
            // leak credentials into the log.
            let args = redact_url_text(args);
            let detail = detail.map(redact_url_text);
            let ctx = current_request_context();
            log.record(
                tool,
                &args,
                outcome,
                detail.as_deref(),
                ctx.caller.as_deref(),
                ctx.session_id.as_deref(),
            );
        }
    }

    /// The undo-slot key for the current request: caller identity plus MCP
    /// session, so one client session cannot undo another session's change.
    fn undo_key() -> String {
        let ctx = current_request_context();
        format!(
            "{}:{}",
            ctx.caller.as_deref().unwrap_or("unknown"),
            ctx.session_id.as_deref().unwrap_or("-")
        )
    }

    /// Record the inverse of a change that just succeeded for the current
    /// caller, replacing their previous entry. `expected` is the value the
    /// change produced; undo_last_change re-checks it before replaying.
    /// Lock poisoning must never break a tool call.
    fn register_undo(&self, action: UndoAction, expected: String) {
        let description = action.describe();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if let Ok(mut slots) = self.undo.lock() {
            // Keep the map bounded: drop slots idle for over an hour.
            slots.retain(|_, e| now.saturating_sub(e.at) < 3600);
            slots.insert(
                Self::undo_key(),
                UndoEntry {
                    description,
                    action,
                    expected,
                    at: now,
                },
            );
        }
    }

    const fn ensure_writable(&self) -> Result<(), &'static str> {
        if self.read_only {
            Err("server is in read-only mode: only query tools are available")
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct SwitchModeRequest {
    /// Outbound mode: "rule" (follow rules), "global" (use GLOBAL group), "direct" (no proxy)
    pub mode: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct DelayGroupRequest {
    /// Name of the proxy group to latency-test
    pub group: String,
    /// URL used for the latency test (default: https://www.gstatic.com/generate_204)
    pub test_url: Option<String>,
    /// Per-node timeout in milliseconds (default: 5000)
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct SelectNodeRequest {
    /// Name of the proxy group (e.g. "PROXY")
    pub group: String,
    /// Name of the node to select inside that group
    pub node: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct CloseConnectionRequest {
    /// Connection id from get_connections
    pub id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct ProviderRequest {
    /// Provider name (from get_proxy_providers / get_rule_providers)
    pub name: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct SwitchProfileRequest {
    /// Profile uid from list_profiles
    pub uid: String,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct ReadContentRequest {
    /// Return secrets in clear text (debugging only). Default false: passwords,
    /// UUIDs and subscription tokens are masked before the content is returned.
    #[serde(default)]
    pub include_secrets: Option<bool>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct ProfileContentRequest {
    /// Profile uid from list_profiles
    pub uid: String,
    /// Return secrets in clear text (debugging only). Default false: passwords,
    /// UUIDs and subscription tokens are masked before the content is returned.
    #[serde(default)]
    pub include_secrets: Option<bool>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct SaveSceneRequest {
    /// Scene name (overwrites an existing scene with the same name)
    pub name: String,
    /// Optional human-readable note
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct SampleTrafficRequest {
    /// Seconds to sample (1-30, default 3)
    #[serde(default)]
    pub seconds: Option<u32>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct SceneNameRequest {
    /// Scene name from list_scenes
    pub name: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct ConfirmRequest {
    /// Single-use confirmation token returned by a destructive tool call
    pub token: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct SetLogLevelRequest {
    /// Core log level: silent | error | warning | info | debug
    pub level: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct ToggleRequest {
    /// true to enable, false to disable
    pub enabled: bool,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct SetMixedPortRequest {
    /// Mixed (HTTP+SOCKS) proxy port
    pub port: u16,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct ImportProfileRequest {
    /// Subscription URL to import (http/https)
    pub url: String,
    /// Optional display name; falls back to the subscription's own name
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct CreateProfileRequest {
    /// Display name of the new local profile
    pub name: String,
    /// Optional initial YAML content; a minimal template is used when omitted
    #[serde(default)]
    pub content: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct CustomRuleRequest {
    /// One clash rule line, e.g. "DOMAIN-SUFFIX,example.com,DIRECT"
    pub rule: String,
    /// Where to add it: "first" (highest priority) or "last" (just before MATCH). Default: "first"
    #[serde(default)]
    pub position: Option<String>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct DeleteCustomRuleRequest {
    /// Exact rule line to remove, e.g. "DOMAIN-SUFFIX,example.com,DIRECT"
    pub rule: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct DiagnoseDomainRequest {
    /// Domain or host to diagnose, e.g. "google.com" (a pasted URL is trimmed to its host)
    pub domain: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct RevokeOAuthClientRequest {
    /// OAuth client_id from list_oauth_clients
    pub client_id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub(crate) struct SmartSelectRequest {
    /// Name of the proxy group (e.g. "PROXY")
    pub group: String,
    /// Only consider nodes whose name contains this keyword (case-insensitive), e.g. "香港" or "JP"
    #[serde(default)]
    pub filter: Option<String>,
    /// URL used for the latency test (default: https://www.gstatic.com/generate_204)
    #[serde(default)]
    pub test_url: Option<String>,
    /// Per-node timeout in milliseconds (default: 5000)
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Clone)]
pub struct ClashVergeMcp {
    state: Arc<SharedState>,
    // Read through the `#[tool_handler]`-generated dispatch; clippy cannot see it.
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

/// Best-effort masking of credentials in config/YAML text before handing it
/// to an MCP client. NOT an access-control boundary: any client holding the
/// bearer token can pass include_secrets=true (except in read-only mode,
/// where that flag is rejected outright).
fn redact_secrets(text: &str) -> std::string::String {
    // Sensitive keys in block style (`key: value`) and flow style
    // (`{name: a, password: x}`), with optional quotes around the key.
    static KEYS: OnceLock<regex_lite::Regex> = OnceLock::new();
    let keys = KEYS.get_or_init(|| {
        regex_lite::Regex::new(
            r#"(?im)(^|[{,]\s*)(\s*["']?[-\w]*(?:password|passwd|uuid|secret|token|private[-_]?key|psk|auth)[-\w]*["']?\s*:\s*)(?:"[^"\n]*"|'[^'\n]*'|[^,}\n]*)"#,
        )
        .expect("static redaction regex must compile")
    });
    let text = keys.replace_all(text, "${1}${2}\"***\"").into_owned();
    redact_url_text(&text)
}

/// Mask credentials inside URLs: base64 share links (vmess://, ss:// - the
/// whole payload is credentials, so it is masked whole rather than decoded),
/// any userinfo in any scheme (`scheme://user[:pass]@`, where vless/trojan
/// put the UUID or password), sensitive query/fragment values (matched by
/// key substring, in URLs and in bare query strings), and every path segment
/// of 8+ characters (subscription tokens hide at any path depth).
/// Best-effort: unusual link formats may still leak, and the substring key
/// match may over-mask harmless parameters (audit readability only).
fn redact_url_text(text: &str) -> std::string::String {
    static SHARE: OnceLock<regex_lite::Regex> = OnceLock::new();
    let share = SHARE.get_or_init(|| {
        regex_lite::Regex::new(r"(?i)\b(vmess|ss)://[A-Za-z0-9+/=_-]+").expect("static redaction regex must compile")
    });
    let text = share.replace_all(text, "${1}://***").into_owned();

    static USERINFO: OnceLock<regex_lite::Regex> = OnceLock::new();
    let userinfo = USERINFO.get_or_init(|| {
        regex_lite::Regex::new(r"://[^@/\s:]+(:[^@/\s]+)?@").expect("static redaction regex must compile")
    });
    let text = userinfo.replace_all(&text, "://***@").into_owned();

    // Any scheme, not just http(s): trojan/hysteria/etc. links can carry
    // tokens in the path too.
    static URL: OnceLock<regex_lite::Regex> = OnceLock::new();
    let url = URL.get_or_init(|| {
        regex_lite::Regex::new(r#"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^\s"'<>]+"#)
            .expect("static redaction regex must compile")
    });
    let mut out = std::string::String::with_capacity(text.len() + 8);
    let mut last = 0;
    for m in url.find_iter(&text) {
        out.push_str(&text[last..m.start()]);
        out.push_str(&mask_http_url(m.as_str()));
        last = m.end();
    }
    out.push_str(&text[last..]);

    // Standalone pass over the whole text: bare query strings that never
    // formed a full URL (e.g. "?token=..." fragments in logs) must not leak.
    static QUERY: OnceLock<regex_lite::Regex> = OnceLock::new();
    let query = QUERY.get_or_init(|| {
        regex_lite::Regex::new(
            r"(?i)([?&#][A-Za-z0-9_-]*(?:token|pass|pwd|secret|auth|code|sig|sub|key|id|uuid)[A-Za-z0-9_-]*=)[^&\s]*",
        )
        .expect("static redaction regex must compile")
    });
    query.replace_all(&out, "${1}***").into_owned()
}

/// Mask one URL (any scheme): sensitive query/fragment values (any key
/// containing token, pass, pwd, secret, auth, code, sig, sub, key, id or
/// uuid) and every path segment of 8+ characters.
fn mask_http_url(url: &str) -> std::string::String {
    static QUERY_KEY: OnceLock<regex_lite::Regex> = OnceLock::new();
    let query_key = QUERY_KEY.get_or_init(|| {
        regex_lite::Regex::new(
            r"(?i)([?&#][A-Za-z0-9_-]*(?:token|pass|pwd|secret|auth|code|sig|sub|key|id|uuid)[A-Za-z0-9_-]*=)[^&\s]*",
        )
        .expect("static redaction regex must compile")
    });
    let url = query_key.replace_all(url, "${1}***").into_owned();

    let (base, rest) = match url.find(['?', '#']) {
        Some(i) => (&url[..i], &url[i..]),
        None => (url.as_str(), ""),
    };
    let Some(scheme_end) = base.find("://") else {
        return url;
    };
    let after_authority = &base[scheme_end + 3..];
    let Some(slash) = after_authority.find('/') else {
        return url;
    };
    let (authority, path) = (&after_authority[..slash], &after_authority[slash..]);
    let masked_path = path
        .split('/')
        .map(|seg| if seg.chars().count() >= 8 { "***" } else { seg })
        .collect::<Vec<_>>()
        .join("/");
    format!("{}://{}{}{}", &base[..scheme_end], authority, masked_path, rest)
}

/// Reduce a URL to its scheme and authority (host[:port]); everything after
/// is dropped. Used for list_profiles, where the subscription URL's path and
/// query routinely carry the token and masking must not be best-effort.
fn redact_url_to_host(url: &str) -> std::string::String {
    let Some(scheme_end) = url.find("://") else {
        return "***".to_string();
    };
    let after = &url[scheme_end + 3..];
    let authority: &str = after.split(['/', '?', '#']).next().unwrap_or(after);
    // Never keep credentials in the authority either.
    let host = authority.rsplit('@').next().unwrap_or(authority);
    format!("{}://{}", &url[..scheme_end], host)
}

/// Redact credential-bearing `url` string fields anywhere in a JSON payload
/// (list_profiles serializes each subscription's URL).
fn redact_profile_urls(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if k == "url" {
                    if let Some(s) = v.as_str() {
                        *v = serde_json::Value::String(redact_url_to_host(s));
                    }
                } else {
                    redact_profile_urls(v);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(redact_profile_urls),
        _ => {}
    }
}

/// Add a computed `subscription` block to each profile item that carries
/// PrfExtra counters: used/remaining bytes, usage percent, expiry as an
/// ISO date and low-traffic / expired warnings, so an AI client can answer
/// "how much subscription traffic is left" without its own arithmetic.
fn enrich_subscription_info(value: &mut serde_json::Value) {
    let Some(items) = value.get_mut("items").and_then(|i| i.as_array_mut()) else {
        return;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    for item in items {
        let Some(extra) = item.get("extra").cloned() else {
            continue;
        };
        let upload = extra.get("upload").and_then(Value::as_u64).unwrap_or(0);
        let download = extra.get("download").and_then(Value::as_u64).unwrap_or(0);
        let total = extra.get("total").and_then(Value::as_u64).unwrap_or(0);
        let expire = extra.get("expire").and_then(Value::as_u64).unwrap_or(0);
        let used = upload.saturating_add(download);
        let mut info = serde_json::Map::new();
        info.insert("used_bytes".into(), json!(used));
        if total > 0 {
            let remaining = total.saturating_sub(used);
            info.insert("total_bytes".into(), json!(total));
            info.insert("remaining_bytes".into(), json!(remaining));
            info.insert("used_percent".into(), json!((used.saturating_mul(100)) / total.max(1)));
            info.insert("low_traffic".into(), json!(remaining * 10 < total));
        }
        if expire > 0 {
            info.insert("expire_unix".into(), json!(expire));
            info.insert("expired".into(), json!(expire <= now));
            if expire > now {
                info.insert("days_left".into(), json!((expire - now) / 86_400));
            }
        }
        if !info.is_empty() {
            item["subscription"] = Value::Object(info);
        }
    }
}

fn internal(context: &str, error: anyhow::Error) -> McpError {
    McpError::internal_error(format!("{context}: {error:#}"), None)
}

#[allow(clippy::unnecessary_wraps)] // uniform return shape keeps tool bodies terse
fn ok(value: serde_json::Value) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(value.to_string())]))
}

#[allow(clippy::unnecessary_wraps)] // uniform return shape keeps tool bodies terse
fn err(message: impl Into<String>) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::error(vec![ContentBlock::text(message.into())]))
}

/// Result of an in-band elicitation confirmation attempt.
enum ElicitOutcome {
    /// The user accepted in the client UI; execute the action.
    Approved,
    /// The user declined or cancelled; do not execute, do not offer a token.
    Rejected,
    /// The dialog got no answer in time or could not be shown; do not
    /// execute, do not offer a token (fails closed).
    Unanswered,
    /// The client could not serve elicitation; fall back to the token flow.
    Unsupported,
}

/// Ask the client to confirm a destructive action via MCP elicitation
/// (form mode, single boolean). Only a capability gap falls back to the
/// confirmation-token flow: a timeout, a cancelled dialog or any
/// transport/protocol failure rejects the action (fails closed), because
/// issuing a token would let the AI confirm on the user's behalf.
async fn elicit_confirmation(
    peer: &rmcp::service::Peer<rmcp::RoleServer>,
    action: &PendingAction,
    timeout: std::time::Duration,
) -> ElicitOutcome {
    use rmcp::model::{ElicitRequestParams, ElicitationAction, ElicitationSchema};
    let Ok(requested_schema) = ElicitationSchema::builder().required_bool("confirm").build() else {
        return ElicitOutcome::Unsupported;
    };
    let params = ElicitRequestParams::FormElicitationParams {
        meta: None,
        message: format!(
            "Clash Verge MCP requests a destructive action: {}. Set confirm=true to allow it.",
            action.describe()
        ),
        requested_schema,
    };
    let result = peer.create_elicitation_with_timeout(params, Some(timeout)).await;
    match result {
        Ok(response) => match response.action {
            ElicitationAction::Accept => {
                let confirmed = response
                    .content
                    .as_ref()
                    .and_then(|c| c.get("confirm"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if confirmed {
                    ElicitOutcome::Approved
                } else {
                    ElicitOutcome::Rejected
                }
            }
            ElicitationAction::Decline | ElicitationAction::Cancel => ElicitOutcome::Rejected,
            // ElicitationAction is non-exhaustive; treat unknown actions as declined.
            _ => ElicitOutcome::Rejected,
        },
        Err(rmcp::service::ServiceError::Cancelled { .. }) => ElicitOutcome::Rejected,
        Err(rmcp::service::ServiceError::McpError(ref m)) if m.code == rmcp::model::ErrorCode::METHOD_NOT_FOUND => {
            // The client advertised elicitation but does not implement it
            // (or the negotiated protocol version forbids server-initiated
            // requests, reported the same way): the token flow still works.
            ElicitOutcome::Unsupported
        }
        // Timeout (user never answered), transport failures and anything
        // unexpected: reject rather than fall back to a token.
        Err(_) => ElicitOutcome::Unanswered,
    }
}

/// Map a tool to its permission groups from its annotations: "query" for
/// read-only tools, "destructive" for destructive ones, "network" for tools
/// that make the core reach out, and "write" for everything else that
/// changes state. Returns the first group that is disabled, if any.
fn first_disabled_group<'a>(disabled: &'a [String], tool: &rmcp::model::Tool) -> Option<&'a str> {
    let annotations = tool.annotations.as_ref();
    let read_only = annotations.and_then(|a| a.read_only_hint).unwrap_or(false);
    let destructive = annotations.and_then(|a| a.destructive_hint).unwrap_or(false);
    let open_world = annotations.and_then(|a| a.open_world_hint).unwrap_or(false);
    let mut groups: Vec<&str> = Vec::new();
    if read_only {
        groups.push("query");
    }
    if destructive {
        groups.push("destructive");
    }
    if !read_only && !destructive {
        groups.push("write");
    }
    if open_world {
        groups.push("network");
    }
    groups
        .into_iter()
        .find(|group| disabled.iter().any(|d| d.eq_ignore_ascii_case(group)))
}

/// Set a boolean Verge flag (system proxy / TUN), registering the inverse
/// for undo_last_change when the value actually changed.
async fn execute_set_verge_flag(state: &SharedState, key: &str, enabled: bool) -> Result<serde_json::Value> {
    let verge = verge_api(state)?;
    let previous = verge.verge_config().await.ok().and_then(|c| c.get(key)?.as_bool());
    let outcome = match key {
        "enable_system_proxy" => verge.set_system_proxy(enabled).await?,
        "enable_tun_mode" => verge.set_tun_mode(enabled).await?,
        other => anyhow::bail!("unsupported flag {other}"),
    };
    if let Some(prev) = previous.filter(|prev| *prev != enabled) {
        let action = match key {
            "enable_system_proxy" => UndoAction::SystemProxy(prev),
            _ => UndoAction::TunMode(prev),
        };
        state.register_undo(action, enabled.to_string());
    }
    Ok(outcome)
}

/// Change the mixed port, registering the inverse for undo_last_change.
async fn execute_set_mixed_port(state: &SharedState, port: u16) -> Result<serde_json::Value> {
    let verge = verge_api(state)?;
    let previous = verge
        .verge_config()
        .await
        .ok()
        .and_then(|c| c.get("verge_mixed_port")?.as_u64())
        .and_then(|p| u16::try_from(p).ok());
    let outcome = verge.set_mixed_port(port).await?;
    if let Some(prev) = previous.filter(|prev| *prev != port) {
        state.register_undo(UndoAction::MixedPort(prev), port.to_string());
    }
    Ok(outcome)
}

/// Read the live value an undo entry expects to still be in place. None
/// when the value cannot be read; the undo is then refused, because
/// replaying an inverse without verification could clobber an unrelated
/// change made since.
async fn current_value_for(state: &SharedState, action: &UndoAction) -> Option<String> {
    match action {
        UndoAction::Mode(_) => state
            .core
            .base_config()
            .await
            .ok()
            .and_then(|c| c.get("mode")?.as_str().map(str::to_string)),
        UndoAction::LogLevel(_) => state
            .core
            .base_config()
            .await
            .ok()
            .and_then(|c| c.get("log-level")?.as_str().map(str::to_string)),
        UndoAction::SelectNode { group, .. } => state
            .core
            .proxies()
            .await
            .ok()
            .and_then(|p| p.get("proxies")?.get(group)?.get("now")?.as_str().map(str::to_string)),
        UndoAction::SwitchProfile(_) => state
            .verge
            .as_ref()?
            .profiles()
            .await
            .ok()
            .and_then(|p| p.get("current")?.as_str().map(str::to_string)),
        UndoAction::SystemProxy(_) => state
            .verge
            .as_ref()?
            .verge_config()
            .await
            .ok()
            .and_then(|c| c.get("enable_system_proxy")?.as_bool().map(|b| b.to_string())),
        UndoAction::TunMode(_) => state
            .verge
            .as_ref()?
            .verge_config()
            .await
            .ok()
            .and_then(|c| c.get("enable_tun_mode")?.as_bool().map(|b| b.to_string())),
        UndoAction::MixedPort(_) => state
            .verge
            .as_ref()?
            .verge_config()
            .await
            .ok()
            .and_then(|c| c.get("verge_mixed_port")?.as_u64().map(|p| p.to_string())),
    }
}

/// Replay the inverse of the last reversible change (undo_last_change).
async fn execute_undo(state: &SharedState, action: &UndoAction) -> Result<serde_json::Value> {
    match action {
        UndoAction::Mode(mode) => guarded_mode_change(state, mode).await,
        UndoAction::LogLevel(level) => match &state.verge {
            Some(verge) => {
                verge.set_log_level(level).await?;
                Ok(json!({ "ok": true, "log_level": level, "persisted": true }))
            }
            None => guarded_patch(&state.core, json!({ "log-level": level })).await,
        },
        UndoAction::SelectNode { group, node } => {
            state.core.select_node(group, node).await?;
            Ok(json!({ "ok": true, "group": group, "node": node }))
        }
        UndoAction::SwitchProfile(uid) => {
            let outcome = verge_api(state)?.switch_profile(uid).await?;
            Ok(json!({ "ok": true, "outcome": outcome }))
        }
        UndoAction::SystemProxy(enabled) => {
            let outcome = verge_api(state)?.set_system_proxy(*enabled).await?;
            Ok(json!({ "ok": true, "outcome": outcome }))
        }
        UndoAction::TunMode(enabled) => {
            let outcome = verge_api(state)?.set_tun_mode(*enabled).await?;
            Ok(json!({ "ok": true, "outcome": outcome }))
        }
        UndoAction::MixedPort(port) => {
            let outcome = verge_api(state)?.set_mixed_port(*port).await?;
            Ok(json!({ "ok": true, "outcome": outcome }))
        }
    }
}

/// The rule types diagnose_domain can evaluate against a bare domain.
/// Everything else (GEOIP, IP-CIDR, GEOSITE, AND/OR/NOT, ...) needs data the
/// domain alone does not provide; the walk stops at the first such rule and
/// the verdict becomes undecidable instead of guessing a later match.
fn rule_matches_domain(rule_type: &str, payload: &str, domain: &str) -> Option<bool> {
    let payload = payload.to_ascii_lowercase();
    let payload = payload.as_str();
    match rule_type.to_ascii_uppercase().replace(['-', '_'], "").as_str() {
        "DOMAIN" => Some(domain == payload),
        "DOMAINSUFFIX" => Some(domain == payload || domain.ends_with(&format!(".{payload}"))),
        "DOMAINKEYWORD" => Some(domain.contains(payload)),
        "MATCH" => Some(true),
        _ => None,
    }
}

/// True when a lowercased node name matches one alias. ASCII-letter
/// aliases need a non-letter boundary on both sides, so "us" does not
/// match "Russia" or "Australia"; CJK and emoji aliases match as plain
/// substrings.
fn alias_matches(name: &str, alias: &str) -> bool {
    if !alias.chars().all(|c| c.is_ascii_alphabetic() || c == ' ') {
        return name.contains(alias);
    }
    name.match_indices(alias).any(|(i, _)| {
        let before_ok = name[..i].chars().next_back().is_none_or(|c| !c.is_ascii_alphabetic());
        let after_ok = name[i + alias.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphabetic());
        before_ok && after_ok
    })
}

/// Expand a region filter keyword into its common aliases (ISO code,
/// English name, CJK name, flag emoji) so "JP" also matches "日本" nodes.
/// The keyword itself is always part of the returned set.
fn expand_region_aliases(keyword: &str) -> Vec<String> {
    const ALIASES: &[&[&str]] = &[
        &["jp", "japan", "日本", "🇯🇵"],
        &["hk", "hong kong", "hongkong", "香港", "🇭🇰"],
        &["tw", "taiwan", "台湾", "台灣", "🇹🇼"],
        &["sg", "singapore", "新加坡", "狮城", "獅城", "🇸🇬"],
        &["us", "usa", "united states", "america", "美国", "美國", "🇺🇸"],
        &["uk", "gb", "united kingdom", "britain", "英国", "英國", "🇬🇧"],
        &["kr", "korea", "韩国", "韓國", "🇰🇷"],
        &["de", "germany", "德国", "德國", "🇩🇪"],
        &["fr", "france", "法国", "法國", "🇫🇷"],
        &["in", "india", "印度", "🇮🇳"],
        &["ca", "canada", "加拿大", "🇨🇦"],
        &["au", "australia", "澳大利亚", "澳洲", "澳大利亞", "🇦🇺"],
        &["nl", "netherlands", "荷兰", "荷蘭", "🇳🇱"],
        &["ru", "russia", "俄罗斯", "俄羅斯", "🇷🇺"],
        &["tr", "turkey", "türkiye", "土耳其", "🇹🇷"],
    ];
    let kw = keyword.to_ascii_lowercase();
    for set in ALIASES {
        if set.contains(&kw.as_str()) {
            return set.iter().map(|s| (*s).to_string()).collect();
        }
    }
    vec![kw]
}

/// Follow a policy through proxy groups to the node that would actually
/// carry the traffic: PROXY -> currently selected node -> ... (max 5 hops).
async fn resolve_policy_chain(core: &Arc<dyn CoreApi>, policy: &str) -> (Vec<String>, String) {
    let mut chain = vec![policy.to_string()];
    let mut current = policy.to_string();
    for _ in 0..5 {
        let Ok(proxies) = core.proxies().await else { break };
        let next = proxies
            .get("proxies")
            .and_then(|p| p.get(&current))
            .and_then(|g| g.get("now"))
            .and_then(|n| n.as_str())
            .map(str::to_string);
        match next {
            Some(node) if node != current => {
                chain.push(node.clone());
                current = node;
            }
            _ => break,
        }
    }
    let endpoint = current;
    (chain, endpoint)
}

/// Execute a pending destructive action against the core (or the app).
/// Apply a named scene: set its mode and re-select its stored nodes, rolling
/// back on any mid-failure.
async fn execute_apply_scene(state: &SharedState, name: &str) -> Result<serde_json::Value> {
    let core = &state.core;
    let store = state
        .scenes
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("scene tools are not available in this build"))?;
    let scenes = store.load()?;
    let scene = scenes
        .get(name)
        .ok_or_else(|| anyhow::anyhow!("scene not found: {name}"))?;
    let proxies = core.proxies().await?;
    let all = proxies.get("proxies").cloned().unwrap_or_else(|| json!({}));
    // Fail fast: validate every group and node before changing anything.
    for (group, node) in &scene.selections {
        let info = &all[group];
        anyhow::ensure!(!info.is_null(), "group no longer exists: {group}");
        let members = info.get("all").and_then(|a| a.as_array()).cloned().unwrap_or_default();
        anyhow::ensure!(
            members.iter().any(|m| m.as_str() == Some(node)),
            "node {node} is no longer in group {group}"
        );
    }
    // Snapshot current mode and selections for rollback on mid-failure.
    let prior_mode = core
        .base_config()
        .await
        .ok()
        .and_then(|c| c.get("mode").and_then(|m| m.as_str()).map(str::to_string));
    let mut prior_selections: Vec<(String, String)> = Vec::new();
    for group in scene.selections.keys() {
        if let Some(current) = all[group].get("now").and_then(|v| v.as_str()) {
            prior_selections.push((group.clone(), current.to_string()));
        }
    }
    let mut steps = serde_json::Map::new();
    if let Some(mode) = &scene.mode {
        if let Err(e) = match &state.verge {
            Some(verge) => verge.change_mode(mode).await,
            None => core.patch_base_config(json!({ "mode": mode })).await,
        } {
            let rb = rollback_scene(&state.core, &state.verge, &prior_selections, prior_mode.as_deref()).await;
            anyhow::bail!("failed to set mode {mode}: {e:#}; {rb}");
        }
        steps.insert("mode".into(), json!(mode));
    }
    let mut restored = serde_json::Map::new();
    for (group, node) in &scene.selections {
        if let Err(e) = core.select_node(group, node).await {
            let rb = rollback_scene(&state.core, &state.verge, &prior_selections, prior_mode.as_deref()).await;
            anyhow::bail!("failed to select {node} in {group}: {e:#}; {rb}");
        }
        restored.insert(group.clone(), json!(node));
    }
    steps.insert("selections_restored".into(), json!(restored));
    Ok(json!({ "executed": PendingAction::ApplyScene(name.to_string()).describe(), "steps": steps }))
}

async fn execute_action(state: &SharedState, action: &PendingAction) -> Result<serde_json::Value> {
    let core = &state.core;
    match action {
        PendingAction::CloseAllConnections => {
            core.close_all_connections().await?;
            Ok(json!({ "executed": action.describe() }))
        }
        PendingAction::CloseConnection(id) => {
            core.close_connection(id).await?;
            Ok(json!({ "executed": action.describe() }))
        }
        PendingAction::FlushFakeip => {
            core.flush_fakeip().await?;
            Ok(json!({ "executed": action.describe() }))
        }
        PendingAction::FlushDns => {
            core.flush_dns().await?;
            Ok(json!({ "executed": action.describe() }))
        }
        PendingAction::RestartCore => {
            core.restart().await?;
            Ok(json!({ "executed": action.describe() }))
        }
        PendingAction::SwitchProfile(uid) => {
            let verge = state
                .verge
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("app-level tools are not available in this build"))?;
            let previous = verge
                .profiles()
                .await
                .ok()
                .and_then(|p| p.get("current")?.as_str().map(str::to_string));
            let outcome = verge.switch_profile(uid).await?;
            if let Some(prev) = previous.filter(|prev| prev != uid) {
                state.register_undo(UndoAction::SwitchProfile(prev), uid.clone());
            }
            Ok(json!({ "executed": action.describe(), "outcome": outcome }))
        }
        PendingAction::ApplyScene(name) => execute_apply_scene(state, name).await,
        PendingAction::RefreshProfile(uid) => {
            let verge = state
                .verge
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("app-level tools are not available in this build"))?;
            let outcome = verge.refresh_profile(uid).await?;
            Ok(json!({ "executed": action.describe(), "outcome": outcome }))
        }
        PendingAction::SetSystemProxy(enabled) => {
            let outcome = execute_set_verge_flag(state, "enable_system_proxy", *enabled).await?;
            Ok(json!({ "executed": action.describe(), "outcome": outcome }))
        }
        PendingAction::SetTunMode(enabled) => {
            let outcome = execute_set_verge_flag(state, "enable_tun_mode", *enabled).await?;
            Ok(json!({ "executed": action.describe(), "outcome": outcome }))
        }
        PendingAction::SetMixedPort(port) => {
            let outcome = execute_set_mixed_port(state, *port).await?;
            Ok(json!({ "executed": action.describe(), "outcome": outcome }))
        }
        PendingAction::ImportProfile { url, name } => {
            // Re-check the SSRF guard at execution time: the DNS answer at
            // confirm time is fresher than the one at request time. The core
            // resolves again when fetching, so a residual TOCTOU window
            // remains and is documented in the README.
            guard_subscription_url(url).await.map_err(|e| anyhow::anyhow!(e))?;
            let verge = verge_api(state)?;
            let outcome = verge.import_profile(url, name.as_deref()).await?;
            Ok(json!({ "executed": action.describe(), "outcome": outcome }))
        }
        PendingAction::CreateProfile { name, content } => {
            let verge = verge_api(state)?;
            let outcome = verge.create_profile(name, content.clone()).await?;
            Ok(json!({ "executed": action.describe(), "outcome": outcome }))
        }
        PendingAction::DeleteProfile(uid) => {
            let verge = verge_api(state)?;
            let outcome = verge.delete_profile(uid).await?;
            Ok(json!({ "executed": action.describe(), "outcome": outcome }))
        }
        PendingAction::RevokeOAuthClient(client_id) => {
            let oauth = state
                .oauth
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("OAuth is not enabled on this server"))?;
            if !oauth.revoke_client(client_id) {
                anyhow::bail!("unknown OAuth client id {client_id}");
            }
            Ok(json!({ "executed": action.describe() }))
        }
        PendingAction::AddCustomRule { rule, position } => {
            let verge = verge_api(state)?;
            let outcome = verge.add_custom_rule(rule, position).await?;
            Ok(json!({ "executed": action.describe(), "outcome": outcome }))
        }
        PendingAction::DeleteScene(name) => {
            let store = state
                .scenes
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("scene tools are not available in this build"))?;
            let mut scenes = store.load()?;
            let removed = scenes.remove(name.as_str()).is_some();
            if removed {
                store.save(&scenes)?;
            }
            Ok(json!({ "executed": action.describe(), "deleted": removed }))
        }
        PendingAction::DeleteCustomRule(rule) => {
            let verge = verge_api(state)?;
            let outcome = verge.delete_custom_rule(rule).await?;
            Ok(json!({ "executed": action.describe(), "outcome": outcome }))
        }
    }
}

fn verge_api(state: &SharedState) -> Result<&Arc<dyn VergeApi>> {
    state
        .verge
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("app-level tools are not available in this build"))
}

/// Snapshot → apply → health-check → rollback on failure.
/// Switch the outbound mode, keeping the core, the persisted clash config and
/// the frontend in sync. Falls back to a core-only guarded patch when no
/// app-level bridge is available (headless/testing).
async fn guarded_mode_change(state: &SharedState, mode: &str) -> Result<serde_json::Value> {
    // Serialize mode switches: concurrent clients must not interleave
    // patch + verify sequences.
    let _serialize = state.mode_lock.lock().await;
    let old_mode = state
        .core
        .base_config()
        .await
        .ok()
        .and_then(|c| c.get("mode").and_then(|m| m.as_str()).map(str::to_string))
        .filter(|m| !m.is_empty());
    let Some(verge) = &state.verge else {
        let outcome = guarded_patch(&state.core, json!({ "mode": mode })).await?;
        if let Some(old) = old_mode.filter(|old| old != mode) {
            state.register_undo(UndoAction::Mode(old), mode.to_string());
        }
        return Ok(outcome);
    };
    // change_mode persists via the app and rolls the core back itself when the
    // persist fails, so reaching this line means disk and core agree.
    verge.change_mode(mode).await?;
    match state.core.version().await {
        Ok(_) => {
            // Read the mode back instead of trusting the write.
            let live = state
                .core
                .base_config()
                .await
                .ok()
                .and_then(|c| c.get("mode").and_then(|m| m.as_str()).map(str::to_string));
            if live.as_deref() != Some(mode) {
                let rollback = match &old_mode {
                    Some(old) => match verge.change_mode(old).await {
                        Ok(()) => format!("restored previous mode {old}"),
                        Err(e) => format!("FAILED: {e:#}"),
                    },
                    None => "skipped (previous mode unknown)".to_string(),
                };
                anyhow::bail!(
                    "mode read-back shows {:?}, expected {mode:?}; rollback: {rollback}",
                    live
                );
            }
            if let Some(old) = old_mode.filter(|old| old != mode) {
                state.register_undo(UndoAction::Mode(old), mode.to_string());
            }
            Ok(json!({ "ok": true, "mode": mode, "persisted": true, "rolled_back": false }))
        }
        Err(health) => {
            let rollback = match &old_mode {
                Some(old) => match verge.change_mode(old).await {
                    Ok(()) => format!("restored previous mode {old}"),
                    Err(e) => format!("FAILED: {e:#}"),
                },
                None => "skipped (previous mode unknown)".to_string(),
            };
            let healthy = state.core.version().await.is_ok();
            anyhow::bail!(
                "health check failed after switching mode ({health:#});                  rollback: {rollback}, core healthy after rollback: {healthy}"
            )
        }
    }
}

/// Restore prior group selections and mode after a partial scene apply.
/// Returns an honest human-readable outcome for the error message.
async fn rollback_scene(
    core: &Arc<dyn CoreApi>,
    verge: &Option<Arc<dyn VergeApi>>,
    prior_selections: &[(String, String)],
    prior_mode: Option<&str>,
) -> String {
    let mut failures: Vec<String> = Vec::new();
    for (group, node) in prior_selections {
        if let Err(e) = core.select_node(group, node).await {
            failures.push(format!("selection {group}->{node}: {e:#}"));
        }
    }
    if let Some(mode) = prior_mode {
        let result = match verge {
            Some(verge) => verge.change_mode(mode).await.map_err(|e| e.to_string()),
            None => core
                .patch_base_config(json!({ "mode": mode }))
                .await
                .map_err(|e| e.to_string()),
        };
        if let Err(e) = result {
            failures.push(format!("mode {mode}: {e}"));
        }
    }
    if failures.is_empty() {
        "rollback succeeded".to_string()
    } else {
        format!("rollback FAILED: {}", failures.join("; "))
    }
}

async fn guarded_patch(core: &Arc<dyn CoreApi>, patch: serde_json::Value) -> Result<serde_json::Value> {
    let snapshot = core.base_config().await?;
    let keys: Vec<String> = patch
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    // Rollback restores only the keys this patch touches, not the whole config.
    let mut restore = serde_json::Map::new();
    for key in &keys {
        restore.insert(
            key.clone(),
            snapshot.get(key).cloned().unwrap_or(serde_json::Value::Null),
        );
    }
    let restore = serde_json::Value::Object(restore);
    let rollback_note = |rb: Result<()>| match rb {
        Ok(()) => "restored patched keys".to_string(),
        Err(e) => format!("FAILED: {e:#}"),
    };

    core.patch_base_config(patch.clone()).await?;

    // Some cores silently drop unknown keys; verify the patch actually landed.
    let applied = core.base_config().await.unwrap_or(serde_json::Value::Null);
    let missed: Vec<&String> = keys.iter().filter(|k| applied.get(*k) != patch.get(*k)).collect();
    if !missed.is_empty() {
        let rollback = core.patch_base_config(restore.clone()).await;
        let healthy = core.version().await.is_ok();
        anyhow::bail!(
            "core did not apply keys {missed:?}; rollback: {}, core healthy after rollback: {healthy}",
            rollback_note(rollback)
        );
    }

    match core.version().await {
        Ok(_) => {
            let mode = applied.get("mode").cloned().unwrap_or(serde_json::Value::Null);
            Ok(json!({ "ok": true, "mode": mode, "rolled_back": false }))
        }
        Err(health) => {
            let rollback = core.patch_base_config(restore).await;
            let healthy = core.version().await.is_ok();
            anyhow::bail!(
                "health check failed after applying config ({health:#}); \
                 rollback: {}, core healthy after rollback: {healthy}",
                rollback_note(rollback)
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

    /// Shared destructive-op flow: audit the request, execute immediately
    /// only when confirmation is disabled, otherwise register a token.
    /// Shared read-only gate for write tools. Returns the audited rejection
    /// to return, or None when writes are allowed.
    fn read_only_rejection(&self, tool: &str, args: &str) -> Option<Result<CallToolResult, McpError>> {
        self.state.ensure_writable().err().map(|reason| {
            self.state.audit(tool, args, "rejected", Some(reason));
            err(reason.to_string())
        })
    }

    /// Attempt in-band confirmation via MCP elicitation. Returns None when
    /// the client cannot serve elicitation (the caller then falls back to
    /// the confirmation-token flow).
    async fn try_elicit_confirmation(
        &self,
        tool: &str,
        args: &str,
        action: &PendingAction,
    ) -> Option<Result<CallToolResult, McpError>> {
        let peer = current_request_context().peer?;
        let supports = peer
            .peer_info()
            .is_some_and(|info| info.capabilities.elicitation.is_some());
        if !supports {
            return None;
        }
        match elicit_confirmation(&peer, action, self.state.elicitation_timeout).await {
            ElicitOutcome::Approved => Some(match execute_action(&self.state, action).await {
                Ok(value) => {
                    self.state.audit(tool, args, "ok", Some("confirmed via elicitation"));
                    ok(json!({ "ok": true, "result": value, "confirmed": "elicitation" }))
                }
                Err(e) => {
                    self.state.audit(tool, args, "error", Some(&e.to_string()));
                    Err(internal(tool, e))
                }
            }),
            ElicitOutcome::Rejected => {
                self.state
                    .audit(tool, args, "rejected", Some("declined via elicitation"));
                Some(err(format!("action declined by the user: {}", action.describe())))
            }
            ElicitOutcome::Unanswered => {
                self.state.audit(
                    tool,
                    args,
                    "rejected",
                    Some("confirmation dialog unanswered or unavailable"),
                );
                Some(err(format!(
                    "confirmation dialog got no answer in time (or could not be shown), so the action was NOT executed and no fallback token was issued: {}",
                    action.describe()
                )))
            }
            ElicitOutcome::Unsupported => None,
        }
    }

    async fn gated(&self, tool: &str, args: &str, action: PendingAction) -> Result<CallToolResult, McpError> {
        self.state.audit(tool, args, "requested", None);
        if let Err(reason) = self.state.ensure_writable() {
            self.state.audit(tool, args, "rejected", Some(reason));
            return err(reason.to_string());
        }
        if !self.state.require_confirmation {
            return match execute_action(&self.state, &action).await {
                Ok(value) => {
                    self.state
                        .audit(tool, args, "ok", Some("without confirmation (disabled)"));
                    ok(json!({ "ok": true, "result": value }))
                }
                Err(e) => {
                    self.state.audit(tool, args, "error", Some(&e.to_string()));
                    Err(internal(tool, e))
                }
            };
        }
        // In-band confirmation first: when the client advertises elicitation,
        // ask it directly and execute on accept. Only a capability gap falls
        // through to the paths below; a decline, a timeout or a transport
        // failure rejects the action without issuing a token.
        if let Some(outcome) = self.try_elicit_confirmation(tool, args, &action).await {
            return outcome;
        }
        // Second path: the app's native confirmation dialog, when the server
        // runs inside the app. One prompt at a time; timeout or dismissal
        // rejects, never a token.
        if let Some(confirmer) = self.state.human_confirmer.clone() {
            return self.native_confirm(tool, args, &action, confirmer).await;
        }
        // Last path: single-use tokens, only when the user explicitly enabled
        // AI self-confirm; require_human_confirmation accepts the human paths
        // only, so it skips tokens even then.
        if self.state.allow_self_confirm && !self.state.require_human_confirmation {
            let token = self.state.confirmations.register(
                action.clone(),
                self.state.confirmation_ttl,
                current_request_context().session_id,
            );
            return ok(json!({
                "confirmation_required": true,
                "action": action.describe(),
                "token": token,
                "expires_in_secs": self.state.confirmation_ttl.as_secs(),
                "how_to_confirm": "call confirm_action with this token",
            }));
        }
        let reason = if self.state.require_human_confirmation {
            "client cannot confirm in-band (no elicitation), no native confirmation dialog is available, and require_human_confirmation is on"
        } else {
            "client cannot confirm in-band (no elicitation), no native confirmation dialog is available, and AI self-confirm (allow_self_confirm) is off"
        };
        self.state.audit(tool, args, "rejected", Some(reason));
        err(format!(
            "the destructive action was refused: {reason}; action: {}",
            action.describe()
        ))
    }

    /// Native-dialog confirmation: serialize prompts one at a time with a
    /// bounded waiting queue, time them out to a rejection and close the
    /// prompt when the MCP task goes away mid-ask.
    async fn native_confirm(
        &self,
        tool: &str,
        args: &str,
        action: &PendingAction,
        confirmer: Arc<dyn crate::HumanConfirmer>,
    ) -> Result<CallToolResult, McpError> {
        use std::sync::atomic::Ordering;
        let depth = self.state.confirm_queue.fetch_add(1, Ordering::SeqCst);
        if depth >= CONFIRM_QUEUE_CAP {
            self.state.confirm_queue.fetch_sub(1, Ordering::SeqCst);
            self.state
                .audit(tool, args, "rejected", Some("confirmation queue full"));
            return err(format!(
                "too many confirmation prompts are already waiting ({CONFIRM_QUEUE_CAP}); answer the open dialog first: {}",
                action.describe()
            ));
        }
        // Returns the queue slot on drop, however this future ends.
        struct QueueSlot<'a>(&'a std::sync::atomic::AtomicUsize);
        impl Drop for QueueSlot<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _slot = QueueSlot(&self.state.confirm_queue);
        // The whole confirmation budget covers queueing too: a request that
        // waits behind other prompts gets only what remains of the timeout.
        let started = std::time::Instant::now();
        let budget = self.state.elicitation_timeout;
        let _permit = match tokio::time::timeout(budget, self.state.confirm_gate.acquire()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => return Err(McpError::internal_error("confirmation gate closed", None)),
            Err(_) => {
                self.state
                    .audit(tool, args, "rejected", Some("native dialog timed out"));
                return err(format!(
                    "confirmation got no answer in time (the dialog was still queued behind another prompt), so the action was NOT executed: {}",
                    action.describe()
                ));
            }
        };
        let remaining = budget.saturating_sub(started.elapsed());
        // The dialog arms its Allow button after 1s, so a prompt left with
        // under half a second of budget is unanswerable; reject it as
        // timed out instead of popping a dialog that cannot be confirmed.
        if remaining < std::time::Duration::from_millis(500) {
            self.state
                .audit(tool, args, "rejected", Some("native dialog timed out"));
            return err(format!(
                "confirmation got no answer in time (the dialog was still queued behind another prompt), so the action was NOT executed: {}",
                action.describe()
            ));
        }

        let ctx = current_request_context();
        let client = ctx
            .peer
            .as_ref()
            .and_then(|peer| peer.peer_info().map(|info| info.client_info.name.clone()));
        let request = crate::HumanConfirmRequest {
            id: uuid::Uuid::new_v4().simple().to_string(),
            tool: tool.to_string(),
            args: args.to_string(),
            description: action.describe(),
            client,
            caller: ctx.caller.clone().unwrap_or_else(|| "unknown".to_string()),
            remote: ctx.remote,
            timeout_secs: remaining.as_secs(),
        };
        // Drop guard: if this task dies mid-prompt (session disconnect,
        // server restart) or the wait times out, close the native dialog.
        struct ConfirmGuard {
            confirmer: Arc<dyn crate::HumanConfirmer>,
            id: String,
            open: bool,
        }
        impl Drop for ConfirmGuard {
            fn drop(&mut self) {
                if self.open {
                    self.confirmer.cancel(&self.id);
                }
            }
        }
        let mut guard = ConfirmGuard {
            confirmer: Arc::clone(&confirmer),
            id: request.id.clone(),
            open: true,
        };
        let outcome = match tokio::time::timeout(remaining, confirmer.confirm(request)).await {
            Ok(outcome) => {
                // Resolved: no need to close the prompt.
                guard.open = false;
                outcome
            }
            // Timed out: the guard stays open so its drop closes the prompt.
            Err(_) => crate::ConfirmOutcome::Timeout,
        };
        drop(guard);
        match outcome {
            crate::ConfirmOutcome::Allowed => match execute_action(&self.state, action).await {
                Ok(value) => {
                    self.state.audit(tool, args, "ok", Some("confirmed via native dialog"));
                    ok(json!({ "ok": true, "result": value, "confirmed": "native" }))
                }
                Err(e) => {
                    self.state.audit(tool, args, "error", Some(&e.to_string()));
                    Err(internal(tool, e))
                }
            },
            crate::ConfirmOutcome::Denied => {
                self.state
                    .audit(tool, args, "rejected", Some("declined via native dialog"));
                err(format!("action declined by the user: {}", action.describe()))
            }
            crate::ConfirmOutcome::Timeout => {
                self.state
                    .audit(tool, args, "rejected", Some("native dialog timed out"));
                err(format!(
                    "confirmation dialog got no answer in time, so the action was NOT executed: {}",
                    action.describe()
                ))
            }
            crate::ConfirmOutcome::Cancelled => {
                self.state.audit(
                    tool,
                    args,
                    "rejected",
                    Some("confirmation cancelled: MCP session or server went away"),
                );
                err(format!(
                    "confirmation was cancelled because the session or server went away, so the action was NOT executed: {}",
                    action.describe()
                ))
            }
        }
    }

    /// Shared read-only flow: call the core, audit the outcome.
    async fn read(
        &self,
        tool: &str,
        args: &str,
        call: impl std::future::Future<Output = Result<serde_json::Value>>,
    ) -> Result<CallToolResult, McpError> {
        match call.await {
            Ok(value) => {
                self.state.audit(tool, args, "ok", None);
                ok(value)
            }
            Err(e) => {
                self.state.audit(tool, args, "error", Some(&e.to_string()));
                Err(internal(tool, e))
            }
        }
    }

    #[tool(
        description = "Get the Mihomo (Clash.Meta) core version and build info",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_version(&self) -> Result<CallToolResult, McpError> {
        let core = Arc::clone(&self.state.core);
        self.read("get_version", "{}", async move { core.version().await })
            .await
    }

    #[tool(
        description = "List all proxies and proxy groups with their types, current selections and last delay results",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_proxies(&self) -> Result<CallToolResult, McpError> {
        let core = Arc::clone(&self.state.core);
        self.read("get_proxies", "{}", async move { core.proxies().await })
            .await
    }

    #[tool(
        description = "Get the current outbound mode of the core: rule, global or direct",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_mode(&self) -> Result<CallToolResult, McpError> {
        let core = Arc::clone(&self.state.core);
        let value = self
            .read("get_mode", "{}", async move { core.base_config().await })
            .await?;
        // Re-shape to just the mode; the read helper already audited.
        let text = value
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .unwrap_or_default();
        let config: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
        let mode = config.get("mode").cloned().unwrap_or(serde_json::Value::Null);
        ok(json!({ "mode": mode }))
    }

    #[tool(
        description = "Get the full base config of the core (ports, mode, tun, dns, log level, ...)",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_base_config(&self) -> Result<CallToolResult, McpError> {
        let core = Arc::clone(&self.state.core);
        self.read("get_base_config", "{}", async move { core.base_config().await })
            .await
    }

    #[tool(
        description = "Switch the outbound mode (rule | global | direct). Syncs the core, the persisted clash config and the GUI; rolled back everywhere if the core fails to stay healthy.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn switch_mode(&self, Parameters(req): Parameters<SwitchModeRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "mode": req.mode }).to_string();
        if let Some(rejection) = self.read_only_rejection("switch_mode", &args) {
            return rejection;
        }
        let mode = req.mode.trim().to_ascii_lowercase();
        if !VALID_MODES.contains(&mode.as_str()) {
            self.state.audit("switch_mode", &args, "rejected", Some("invalid mode"));
            return err(format!(
                "invalid mode {:?}; expected one of: rule, global, direct",
                req.mode
            ));
        }
        match guarded_mode_change(&self.state, &mode).await {
            Ok(value) => {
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

    #[tool(
        description = "List live connections through the core: chains, rules that matched, traffic per connection",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_connections(&self) -> Result<CallToolResult, McpError> {
        let core = Arc::clone(&self.state.core);
        self.read("get_connections", "{}", async move { core.connections().await })
            .await
    }

    #[tool(
        description = "List all active proxy rules in order (first match wins)",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_rules(&self) -> Result<CallToolResult, McpError> {
        let core = Arc::clone(&self.state.core);
        self.read("get_rules", "{}", async move { core.rules().await }).await
    }

    #[tool(
        description = "List rule providers with their vehicle types and rule counts",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_rule_providers(&self) -> Result<CallToolResult, McpError> {
        let core = Arc::clone(&self.state.core);
        self.read("get_rule_providers", "{}", async move { core.rule_providers().await })
            .await
    }

    #[tool(
        description = "List proxy providers with their nodes and health-check status",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_proxy_providers(&self) -> Result<CallToolResult, McpError> {
        let core = Arc::clone(&self.state.core);
        self.read("get_proxy_providers", "{}", async move { core.proxy_providers().await })
            .await
    }

    #[tool(
        description = "Latency-test every node in a proxy group and return per-node delays in milliseconds",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn test_group_delay(
        &self,
        Parameters(req): Parameters<DelayGroupRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "group": req.group }).to_string();
        // Read-only mode also blocks delay tests: they make the core fetch an
        // arbitrary URL through every node in the group.
        if let Some(rejection) = self.read_only_rejection("test_group_delay", &args) {
            return rejection;
        }
        if req.group.trim().is_empty() {
            self.state
                .audit("test_group_delay", &args, "rejected", Some("empty group"));
            return err("group name must not be empty");
        }
        let test_url = req
            .test_url
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string());
        let timeout_ms = req.timeout_ms.unwrap_or(5000);
        let core = Arc::clone(&self.state.core);
        let group = req.group.trim().to_string();
        self.read("test_group_delay", &args, async move {
            core.delay_group(&group, &test_url, timeout_ms).await
        })
        .await
    }

    #[tool(
        description = "Select a node inside a proxy group (the same action as clicking a node in the GUI)",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn select_node(&self, Parameters(req): Parameters<SelectNodeRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "group": req.group, "node": req.node }).to_string();
        if let Some(rejection) = self.read_only_rejection("select_node", &args) {
            return rejection;
        }
        let group = req.group.trim();
        let node = req.node.trim();
        if group.is_empty() || node.is_empty() {
            self.state
                .audit("select_node", &args, "rejected", Some("empty group or node"));
            return err("group and node must not be empty");
        }
        let previous = self
            .state
            .core
            .proxies()
            .await
            .ok()
            .and_then(|p| p.get("proxies")?.get(group)?.get("now")?.as_str().map(str::to_string));
        match self.state.core.select_node(group, node).await {
            Ok(()) => {
                if let Some(prev) = previous.filter(|prev| prev != node) {
                    self.state.register_undo(
                        UndoAction::SelectNode {
                            group: group.to_string(),
                            node: prev,
                        },
                        node.to_string(),
                    );
                }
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
        description = "Re-pull a proxy provider's node list from its subscription URL",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn update_proxy_provider(
        &self,
        Parameters(req): Parameters<ProviderRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "name": req.name }).to_string();
        if let Some(rejection) = self.read_only_rejection("update_proxy_provider", &args) {
            return rejection;
        }
        let name = req.name.trim();
        if name.is_empty() {
            self.state
                .audit("update_proxy_provider", &args, "rejected", Some("empty name"));
            return err("provider name must not be empty");
        }
        match self.state.core.update_proxy_provider(name).await {
            Ok(()) => {
                self.state.audit("update_proxy_provider", &args, "ok", None);
                ok(json!({ "ok": true, "updated": name }))
            }
            Err(e) => {
                self.state
                    .audit("update_proxy_provider", &args, "error", Some(&e.to_string()));
                Err(internal("update proxy provider", e))
            }
        }
    }

    #[tool(
        description = "Trigger a health check on a proxy provider's nodes",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn healthcheck_proxy_provider(
        &self,
        Parameters(req): Parameters<ProviderRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "name": req.name }).to_string();
        if let Some(rejection) = self.read_only_rejection("healthcheck_proxy_provider", &args) {
            return rejection;
        }
        let name = req.name.trim();
        if name.is_empty() {
            self.state
                .audit("healthcheck_proxy_provider", &args, "rejected", Some("empty name"));
            return err("provider name must not be empty");
        }
        match self.state.core.healthcheck_proxy_provider(name).await {
            Ok(()) => {
                self.state.audit("healthcheck_proxy_provider", &args, "ok", None);
                ok(json!({ "ok": true, "healthchecked": name }))
            }
            Err(e) => {
                self.state
                    .audit("healthcheck_proxy_provider", &args, "error", Some(&e.to_string()));
                Err(internal("healthcheck proxy provider", e))
            }
        }
    }

    #[tool(
        description = "Re-pull a rule provider from its URL",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn update_rule_provider(
        &self,
        Parameters(req): Parameters<ProviderRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "name": req.name }).to_string();
        if let Some(rejection) = self.read_only_rejection("update_rule_provider", &args) {
            return rejection;
        }
        let name = req.name.trim();
        if name.is_empty() {
            self.state
                .audit("update_rule_provider", &args, "rejected", Some("empty name"));
            return err("provider name must not be empty");
        }
        match self.state.core.update_rule_provider(name).await {
            Ok(()) => {
                self.state.audit("update_rule_provider", &args, "ok", None);
                ok(json!({ "ok": true, "updated": name }))
            }
            Err(e) => {
                self.state
                    .audit("update_rule_provider", &args, "error", Some(&e.to_string()));
                Err(internal("update rule provider", e))
            }
        }
    }

    #[tool(
        description = "Update the geo IP/site databases",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn update_geo(&self) -> Result<CallToolResult, McpError> {
        if let Some(rejection) = self.read_only_rejection("update_geo", "{}") {
            return rejection;
        }
        match self.state.core.update_geo().await {
            Ok(()) => {
                self.state.audit("update_geo", "{}", "ok", None);
                ok(json!({ "ok": true }))
            }
            Err(e) => {
                self.state.audit("update_geo", "{}", "error", Some(&e.to_string()));
                Err(internal("update geo databases", e))
            }
        }
    }

    #[tool(
        description = "DESTRUCTIVE: close every live connection through the core. Does not execute immediately — the user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn close_all_connections(&self) -> Result<CallToolResult, McpError> {
        self.gated("close_all_connections", "{}", PendingAction::CloseAllConnections)
            .await
    }

    #[tool(
        description = "DESTRUCTIVE: close one live connection by id. Does not execute immediately — the user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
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
        self.gated("close_connection", &args, action).await
    }

    #[tool(
        description = "DISRUPTIVE: flush the fake-ip cache; active connections re-resolve DNS. The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn flush_fakeip_cache(&self) -> Result<CallToolResult, McpError> {
        self.gated("flush_fakeip_cache", "{}", PendingAction::FlushFakeip).await
    }

    #[tool(
        description = "DISRUPTIVE: flush the DNS cache. The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn flush_dns_cache(&self) -> Result<CallToolResult, McpError> {
        self.gated("flush_dns_cache", "{}", PendingAction::FlushDns).await
    }

    #[tool(
        description = "DESTRUCTIVE: restart the core, dropping every connection. The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn restart_core(&self) -> Result<CallToolResult, McpError> {
        self.gated("restart_core", "{}", PendingAction::RestartCore).await
    }

    #[tool(
        description = "List Clash Verge profiles (subscriptions) with their uids, names, update times and which one is active",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_profiles(&self) -> Result<CallToolResult, McpError> {
        let Some(verge) = self.state.verge.clone() else {
            return err("app-level tools are not available in this build");
        };
        // Subscription URLs often embed tokens; mask them like the YAML tools do.
        match verge.profiles().await {
            Ok(mut value) => {
                redact_profile_urls(&mut value);
                enrich_subscription_info(&mut value);
                self.state.audit("list_profiles", "{}", "ok", Some("urls redacted"));
                ok(value)
            }
            Err(e) => {
                self.state.audit("list_profiles", "{}", "error", Some(&e.to_string()));
                Err(internal("list profiles", e))
            }
        }
    }

    #[tool(
        description = "Read the Clash Verge application settings: ports, system proxy and TUN toggles, autostart, theme, etc.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_verge_config(&self) -> Result<CallToolResult, McpError> {
        let Some(verge) = self.state.verge.clone() else {
            return err("app-level tools are not available in this build");
        };
        self.read("get_verge_config", "{}", async move { verge.verge_config().await })
            .await
    }

    #[tool(
        description = "Read the fully rendered running config as YAML text. Credentials (passwords, UUIDs, subscription tokens) are masked by default; pass include_secrets=true only for debugging.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_runtime_yaml(
        &self,
        Parameters(req): Parameters<ReadContentRequest>,
    ) -> Result<CallToolResult, McpError> {
        let Some(verge) = self.state.verge.clone() else {
            return err("app-level tools are not available in this build");
        };
        let include_secrets = req.include_secrets.unwrap_or(false);
        // Read-only mode forbids clear-text secrets outright: redaction is not
        // an access-control boundary, but read-only clients opted out of them.
        if include_secrets && self.state.read_only {
            self.state.audit(
                "get_runtime_yaml",
                "{}",
                "rejected",
                Some("include_secrets is not available in read-only mode"),
            );
            return err("include_secrets is not available in read-only mode");
        }
        match verge.runtime_yaml().await {
            Ok(yaml) => {
                self.state.audit(
                    "get_runtime_yaml",
                    "{}",
                    "ok",
                    Some(if include_secrets { "unredacted" } else { "redacted" }),
                );
                let text = if include_secrets { yaml } else { redact_secrets(&yaml) };
                Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
            }
            Err(e) => {
                self.state
                    .audit("get_runtime_yaml", "{}", "error", Some(&e.to_string()));
                Err(internal("read runtime yaml", e))
            }
        }
    }

    #[tool(
        description = "Read recent core log lines captured by the app (for diagnosing core errors)",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_runtime_logs(&self) -> Result<CallToolResult, McpError> {
        let Some(verge) = self.state.verge.clone() else {
            return err("app-level tools are not available in this build");
        };
        self.read("get_runtime_logs", "{}", async move { verge.runtime_logs().await })
            .await
    }

    #[tool(
        description = "Read the raw YAML content of a stored profile by uid. Credentials (passwords, UUIDs, subscription tokens) are masked by default; pass include_secrets=true only for debugging.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_profile_content(
        &self,
        Parameters(req): Parameters<ProfileContentRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "uid": req.uid }).to_string();
        let Some(verge) = self.state.verge.clone() else {
            return err("app-level tools are not available in this build");
        };
        let include_secrets = req.include_secrets.unwrap_or(false);
        if include_secrets && self.state.read_only {
            self.state.audit(
                "get_profile_content",
                &args,
                "rejected",
                Some("include_secrets is not available in read-only mode"),
            );
            return err("include_secrets is not available in read-only mode");
        }
        match verge.profile_content(req.uid.trim()).await {
            Ok(yaml) => {
                self.state.audit(
                    "get_profile_content",
                    &args,
                    "ok",
                    Some(if include_secrets { "unredacted" } else { "redacted" }),
                );
                let text = if include_secrets { yaml } else { redact_secrets(&yaml) };
                Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
            }
            Err(e) => {
                self.state
                    .audit("get_profile_content", &args, "error", Some(&e.to_string()));
                Err(internal("read profile content", e))
            }
        }
    }

    #[tool(
        description = "Re-fetch a subscription profile from its URL by uid (updates the stored copy; re-renders if active). Network operation; the user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn refresh_profile(
        &self,
        Parameters(req): Parameters<SwitchProfileRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "uid": req.uid }).to_string();
        if req.uid.trim().is_empty() {
            self.state
                .audit("refresh_profile", &args, "rejected", Some("empty uid"));
            return err("profile uid must not be empty");
        }
        if self.state.verge.is_none() {
            return err("app-level tools are not available in this build");
        }
        let action = PendingAction::RefreshProfile(req.uid.trim().to_string());
        self.gated("refresh_profile", &args, action).await
    }

    #[tool(
        description = "Capture the current mode and every selector group's chosen node as a named scene for one-call restore later.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn save_scene(&self, Parameters(req): Parameters<SaveSceneRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "name": req.name, "description": req.description }).to_string();
        if let Some(rejection) = self.read_only_rejection("save_scene", &args) {
            return rejection;
        }
        let Some(store) = &self.state.scenes else {
            return err("scene tools are not available in this build");
        };
        if req.name.trim().is_empty() {
            self.state.audit("save_scene", &args, "rejected", Some("empty name"));
            return err("scene name must not be empty");
        }
        let proxies = match self.state.core.proxies().await {
            Ok(p) => p,
            Err(e) => {
                self.state.audit("save_scene", &args, "error", Some(&e.to_string()));
                return Err(internal("read proxies", e));
            }
        };
        let mode = self
            .state
            .core
            .base_config()
            .await
            .ok()
            .and_then(|c| c.get("mode").and_then(|m| m.as_str()).map(str::to_string));
        let mut selections = std::collections::BTreeMap::new();
        if let Some(map) = proxies.get("proxies").and_then(|p| p.as_object()) {
            for (name, info) in map {
                let is_selector = info.get("type").and_then(|t| t.as_str()) == Some("Selector");
                let now = info.get("now").and_then(|n| n.as_str()).unwrap_or("");
                if is_selector && !now.is_empty() {
                    selections.insert(name.clone(), now.to_string());
                }
            }
        }
        let scene = crate::scenes::Scene {
            name: req.name.trim().to_string(),
            description: req.description.trim().to_string(),
            created: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            mode,
            selections,
        };
        let result = || -> Result<serde_json::Value> {
            let mut scenes = store.load()?;
            scenes.insert(scene.name.clone(), scene.clone());
            store.save(&scenes)?;
            Ok(serde_json::to_value(&scene)?)
        }();
        match result {
            Ok(v) => {
                self.state.audit("save_scene", &args, "ok", None);
                ok(v)
            }
            Err(e) => {
                self.state.audit("save_scene", &args, "error", Some(&e.to_string()));
                Err(internal("save scene", e))
            }
        }
    }

    #[tool(
        description = "Sample live core traffic for a few seconds over the websocket and return average/peak up/down rates in bytes per second.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn sample_traffic(
        &self,
        Parameters(req): Parameters<SampleTrafficRequest>,
    ) -> Result<CallToolResult, McpError> {
        let seconds = req.seconds.unwrap_or(3).clamp(1, 30);
        let args = json!({ "seconds": seconds }).to_string();
        self.read("sample_traffic", &args, {
            let core = std::sync::Arc::clone(&self.state.core);
            async move { core.sample_traffic(seconds).await }
        })
        .await
    }

    #[tool(
        description = "List saved scenes with their mode and per-group selections.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_scenes(&self) -> Result<CallToolResult, McpError> {
        let Some(store) = &self.state.scenes else {
            return err("scene tools are not available in this build");
        };
        match store.load() {
            Ok(scenes) => {
                self.state.audit("list_scenes", "{}", "ok", None);
                ok(json!({ "scenes": scenes.values().collect::<Vec<_>>() }))
            }
            Err(e) => {
                self.state.audit("list_scenes", "{}", "error", Some(&e.to_string()));
                Err(internal("list scenes", e))
            }
        }
    }

    #[tool(
        description = "Delete a saved scene by name. This only removes the preset; it does not touch the running core.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn delete_scene(&self, Parameters(req): Parameters<SceneNameRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "name": req.name }).to_string();
        if self.state.scenes.is_none() {
            return err("scene tools are not available in this build");
        }
        self.gated(
            "delete_scene",
            &args,
            PendingAction::DeleteScene(req.name.trim().to_string()),
        )
        .await
    }

    #[tool(
        description = "Apply a saved scene atomically: validates every stored group/node first, then sets its mode and re-selects its nodes; rolls back on any failure. The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn apply_scene(&self, Parameters(req): Parameters<SceneNameRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "name": req.name }).to_string();
        if let Some(rejection) = self.read_only_rejection("apply_scene", &args) {
            return rejection;
        }
        if req.name.trim().is_empty() {
            self.state.audit("apply_scene", &args, "rejected", Some("empty name"));
            return err("scene name must not be empty");
        }
        let Some(store) = &self.state.scenes else {
            return err("scene tools are not available in this build");
        };
        match store.load() {
            Ok(scenes) if scenes.contains_key(req.name.trim()) => {}
            Ok(_) => {
                self.state
                    .audit("apply_scene", &args, "rejected", Some("unknown scene"));
                return err("scene not found");
            }
            Err(e) => return Err(internal("load scenes", e)),
        }
        let action = PendingAction::ApplyScene(req.name.trim().to_string());
        self.gated("apply_scene", &args, action).await
    }

    #[tool(
        description = "Switch the active Clash Verge profile by uid (re-renders config and reloads the core). The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn switch_profile(
        &self,
        Parameters(req): Parameters<SwitchProfileRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "uid": req.uid }).to_string();
        if req.uid.trim().is_empty() {
            self.state.audit("switch_profile", &args, "rejected", Some("empty uid"));
            return err("profile uid must not be empty");
        }
        if self.state.verge.is_none() {
            return err("app-level tools are not available in this build");
        }
        let action = PendingAction::SwitchProfile(req.uid.trim().to_string());
        self.gated("switch_profile", &args, action).await
    }

    #[tool(
        description = "Set the core log level (silent | error | warning | info | debug). Patches the running core and persists to the clash config, so it survives restarts.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_log_level(&self, Parameters(req): Parameters<SetLogLevelRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "level": req.level }).to_string();
        if let Some(rejection) = self.read_only_rejection("set_log_level", &args) {
            return rejection;
        }
        let level = req.level.trim().to_ascii_lowercase();
        if !["silent", "error", "warning", "info", "debug"].contains(&level.as_str()) {
            self.state
                .audit("set_log_level", &args, "rejected", Some("invalid level"));
            return err(format!(
                "invalid log level {:?}; expected one of: silent, error, warning, info, debug",
                req.level
            ));
        }
        let Some(verge) = self.state.verge.clone() else {
            return err("app-level tools are not available in this build");
        };
        let previous = self
            .state
            .core
            .base_config()
            .await
            .ok()
            .and_then(|c| c.get("log-level")?.as_str().map(str::to_string));
        match verge.set_log_level(&level).await {
            Ok(()) => {
                if let Some(prev) = previous.filter(|prev| prev != &level) {
                    self.state.register_undo(UndoAction::LogLevel(prev), level.clone());
                }
                self.state.audit("set_log_level", &args, "ok", None);
                ok(json!({ "ok": true, "log_level": level, "persisted": true }))
            }
            Err(e) => {
                self.state.audit("set_log_level", &args, "error", Some(&e.to_string()));
                Err(internal("set log level", e))
            }
        }
    }

    #[tool(
        description = "Enable or disable the OS system proxy (same as the GUI toggle; persisted in app settings). The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_system_proxy(&self, Parameters(req): Parameters<ToggleRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "enabled": req.enabled }).to_string();
        if self.state.verge.is_none() {
            return err("app-level tools are not available in this build");
        }
        self.gated("set_system_proxy", &args, PendingAction::SetSystemProxy(req.enabled))
            .await
    }

    #[tool(
        description = "Enable or disable TUN mode (same as the GUI toggle; needs the background service / admin rights). The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_tun_mode(&self, Parameters(req): Parameters<ToggleRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "enabled": req.enabled }).to_string();
        if self.state.verge.is_none() {
            return err("app-level tools are not available in this build");
        }
        self.gated("set_tun_mode", &args, PendingAction::SetTunMode(req.enabled))
            .await
    }

    #[tool(
        description = "Change the mixed (HTTP+SOCKS) proxy port; persisted in app settings and applied to the core. The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn set_mixed_port(
        &self,
        Parameters(req): Parameters<SetMixedPortRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "port": req.port }).to_string();
        if req.port == 0 {
            self.state
                .audit("set_mixed_port", &args, "rejected", Some("port out of range"));
            return err("port must be in 1..=65535");
        }
        if self.state.verge.is_none() {
            return err("app-level tools are not available in this build");
        }
        self.gated("set_mixed_port", &args, PendingAction::SetMixedPort(req.port))
            .await
    }

    #[tool(
        description = "Import a subscription profile from a URL (same as the GUI import: downloads, validates and registers it). The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn import_profile(
        &self,
        Parameters(req): Parameters<ImportProfileRequest>,
    ) -> Result<CallToolResult, McpError> {
        // Never write the raw subscription URL to the audit log: it can embed
        // the subscription token. create_profile likewise logs only metadata.
        let args = json!({ "url": redact_url_text(req.url.trim()), "name": req.name }).to_string();
        if let Some(rejection) = self.read_only_rejection("import_profile", &args) {
            return rejection;
        }
        let url = req.url.trim().to_string();
        if !url.starts_with("http://") && !url.starts_with("https://") {
            self.state
                .audit("import_profile", &args, "rejected", Some("invalid url"));
            return err("subscription url must start with http:// or https://");
        }
        if let Err(reason) = guard_subscription_url(&url).await {
            self.state.audit("import_profile", &args, "rejected", Some(&reason));
            return err(reason);
        }
        if self.state.verge.is_none() {
            return err("app-level tools are not available in this build");
        }
        let name = req
            .name
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(str::to_string);
        self.gated("import_profile", &args, PendingAction::ImportProfile { url, name })
            .await
    }

    #[tool(
        description = "Create a local profile from inline YAML content (same as the GUI 'new local profile'). The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn create_profile(
        &self,
        Parameters(req): Parameters<CreateProfileRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "name": req.name, "has_content": req.content.is_some() }).to_string();
        let name = req.name.trim().to_string();
        if name.is_empty() {
            self.state
                .audit("create_profile", &args, "rejected", Some("empty name"));
            return err("profile name must not be empty");
        }
        if self.state.verge.is_none() {
            return err("app-level tools are not available in this build");
        }
        self.gated(
            "create_profile",
            &args,
            PendingAction::CreateProfile {
                name,
                content: req.content,
            },
        )
        .await
    }

    #[tool(
        description = "Delete a profile by uid (same as the GUI delete; removes the stored file). The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn delete_profile(
        &self,
        Parameters(req): Parameters<SwitchProfileRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "uid": req.uid }).to_string();
        if req.uid.trim().is_empty() {
            self.state.audit("delete_profile", &args, "rejected", Some("empty uid"));
            return err("profile uid must not be empty");
        }
        if self.state.verge.is_none() {
            return err("app-level tools are not available in this build");
        }
        let action = PendingAction::DeleteProfile(req.uid.trim().to_string());
        self.gated("delete_profile", &args, action).await
    }

    #[tool(
        description = "List custom rules from the global Merge profile (prepend-rules and append-rules).",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_custom_rules(&self) -> Result<CallToolResult, McpError> {
        let Some(verge) = self.state.verge.clone() else {
            return err("app-level tools are not available in this build");
        };
        match verge.list_custom_rules().await {
            Ok(value) => {
                self.state.audit("list_custom_rules", "{}", "ok", None);
                ok(value)
            }
            Err(e) => {
                self.state
                    .audit("list_custom_rules", "{}", "error", Some(&e.to_string()));
                Err(internal("list custom rules", e))
            }
        }
    }

    #[tool(
        description = "Add a custom rule via the global Merge profile (validated, applied to the running core, rolled back on failure). The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn add_custom_rule(
        &self,
        Parameters(req): Parameters<CustomRuleRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "rule": req.rule, "position": req.position }).to_string();
        let rule = req.rule.trim().to_string();
        if let Err(reason) = validate_rule(&rule) {
            self.state.audit("add_custom_rule", &args, "rejected", Some(&reason));
            return err(reason);
        }
        if let Err(reason) = self.check_rule_policy(&rule).await {
            self.state.audit("add_custom_rule", &args, "rejected", Some(&reason));
            return err(reason);
        }
        let position = req.position.as_deref().unwrap_or("first").trim().to_ascii_lowercase();
        if !["first", "last"].contains(&position.as_str()) {
            self.state
                .audit("add_custom_rule", &args, "rejected", Some("invalid position"));
            return err(format!("invalid position {:?}; expected first or last", position));
        }
        if self.state.verge.is_none() {
            return err("app-level tools are not available in this build");
        }
        let action = PendingAction::AddCustomRule { rule, position };
        self.gated("add_custom_rule", &args, action).await
    }

    #[tool(
        description = "Delete a custom rule from the global Merge profile by its exact rule line (applied to the running core, rolled back on failure). The user confirms in the client or the app dialog; when 'AI self-confirm' is enabled, a single-use confirmation token is returned to redeem via confirm_action instead.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn delete_custom_rule(
        &self,
        Parameters(req): Parameters<DeleteCustomRuleRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "rule": req.rule }).to_string();
        let rule = req.rule.trim().to_string();
        if rule.is_empty() {
            self.state
                .audit("delete_custom_rule", &args, "rejected", Some("empty rule"));
            return err("rule must not be empty");
        }
        if self.state.verge.is_none() {
            return err("app-level tools are not available in this build");
        }
        let action = PendingAction::DeleteCustomRule(rule);
        self.gated("delete_custom_rule", &args, action).await
    }

    #[tool(
        description = "Diagnose how a domain is handled: which rule matches it, which policy and node the traffic lands on, and whether live connections to it exist. Answers 'why does this site (not) go through the proxy?'",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn diagnose_domain(
        &self,
        Parameters(req): Parameters<DiagnoseDomainRequest>,
    ) -> Result<CallToolResult, McpError> {
        // Trim a pasted URL to its host; lowercase for matching.
        let raw = req
            .domain
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        let host = raw
            .split(['/', ':', '?', '#'])
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let args = json!({ "domain": host }).to_string();
        if host.is_empty() {
            self.state
                .audit("diagnose_domain", &args, "rejected", Some("empty domain"));
            return err("domain must not be empty");
        }
        let core = Arc::clone(&self.state.core);
        let domain = host;
        self.read("diagnose_domain", &args, async move {
            let mode = core
                .base_config()
                .await
                .ok()
                .and_then(|c| c.get("mode").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| "unknown".to_string());

            // In global/direct mode the ruleset does not decide routing.
            let mode_override = match mode.as_str() {
                "global" => Some("GLOBAL"),
                "direct" => Some("DIRECT"),
                _ => None,
            };

            // Walk the ruleset in order; first match wins, like the core.
            // Stop at the first rule a bare domain cannot decide (RULE-SET,
            // GEOSITE, GEOIP, logical rules): any later match would be a
            // guess, so the verdict becomes undecidable instead.
            let rules = core.rules().await.unwrap_or_else(|_| json!({ "rules": [] }));
            let mut matched: Option<(String, String, String)> = None;
            let mut undecidable: Option<(String, String, String)> = None;
            if mode_override.is_none() {
                if let Some(list) = rules.get("rules").and_then(|r| r.as_array()) {
                    for rule in list {
                        let rule_type = rule.get("type").and_then(Value::as_str).unwrap_or("");
                        let payload = rule.get("payload").and_then(Value::as_str).unwrap_or("");
                        let policy = rule.get("proxy").and_then(Value::as_str).unwrap_or("");
                        match rule_matches_domain(rule_type, payload, &domain) {
                            Some(true) => {
                                matched = Some((rule_type.to_string(), payload.to_string(), policy.to_string()));
                                break;
                            }
                            Some(false) => {}
                            None => {
                                undecidable = Some((rule_type.to_string(), payload.to_string(), policy.to_string()));
                                break;
                            }
                        }
                    }
                }
            }

            let (chain, endpoint, policy) = match mode_override {
                Some("GLOBAL") => {
                    let (chain, endpoint) = resolve_policy_chain(&core, "GLOBAL").await;
                    (chain, endpoint, "GLOBAL".to_string())
                }
                Some(direct) => (vec![direct.to_string()], direct.to_string(), direct.to_string()),
                None => match &matched {
                    Some((_, _, policy)) => {
                        let (chain, endpoint) = resolve_policy_chain(&core, policy).await;
                        (chain, endpoint, policy.clone())
                    }
                    None => (Vec::new(), String::new(), String::new()),
                },
            };

            // Live connections to this domain (by sniffed or requested host).
            let connections = core.connections().await.unwrap_or_else(|_| json!({ "connections": [] }));
            let live: Vec<serde_json::Value> = connections
                .get("connections")
                .and_then(|c| c.as_array())
                .map(|list| {
                    list.iter()
                        .filter(|c| {
                            let meta = c.get("metadata");
                            let host = meta.and_then(|m| m.get("host")).and_then(Value::as_str).unwrap_or("");
                            let sniffed = meta.and_then(|m| m.get("sniffHost")).and_then(Value::as_str).unwrap_or("");
                            [host, sniffed].iter().any(|h| {
                                let h = h.to_ascii_lowercase();
                                h == domain || h.ends_with(&format!(".{domain}"))
                            })
                        })
                        .take(5)
                        .map(|c| {
                            json!({
                                "id": c.get("id"),
                                "chains": c.get("chains"),
                                "rule": c.get("rule"),
                                "rule_chain": c.get("ruleChain"),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();

            let verdict = if mode_override.is_some() {
                "mode-override"
            } else if matched.is_some() {
                "matched"
            } else if undecidable.is_some() {
                "undecidable"
            } else {
                "no-match"
            };
            let note = match verdict {
                "mode-override" => format!(
                    "Mode {mode} bypasses the ruleset: all traffic goes to {policy}. Live connections in live_sample show the rule the core actually used, if any."
                ),
                "undecidable" => format!(
                    "Routing cannot be determined from the domain alone: a {rule_type} rule needs data a bare domain does not provide (rule-set/GEOSITE/GEOIP/logical). First match wins, so rules after it were not evaluated. If live traffic exists, live_sample shows the rule the core actually used.",
                    rule_type = undecidable.as_ref().map_or("unknown", |(t, _, _)| t.as_str())
                ),
                "matched" => "Matched the first decidable rule in order. Rules after the match do not apply.".to_string(),
                _ => "No rule matched the domain. Check the core's final MATCH rule (it may not appear in this list).".to_string(),
            };

            Ok(json!({
                "domain": domain,
                "mode": mode,
                "verdict": verdict,
                "matched_rule": matched.map(|(t, p, _)| json!({ "type": t, "payload": p, "policy": policy })),
                "undecidable_rule": undecidable.map(|(t, p, pol)| json!({ "type": t, "payload": p, "policy": pol })),
                "policy_chain": chain,
                "endpoint": endpoint,
                "live_connections": live.len(),
                "live_sample": live,
                "note": note,
            }))
        })
        .await
    }

    #[tool(
        description = "Latency-test every node in a proxy group and switch the group to the fastest working node (optionally only nodes whose name contains a keyword, e.g. a region)",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn smart_select(&self, Parameters(req): Parameters<SmartSelectRequest>) -> Result<CallToolResult, McpError> {
        let args = json!({ "group": req.group, "filter": req.filter }).to_string();
        if let Some(rejection) = self.read_only_rejection("smart_select", &args) {
            return rejection;
        }
        let group = req.group.trim();
        if group.is_empty() {
            self.state.audit("smart_select", &args, "rejected", Some("empty group"));
            return err("group name must not be empty");
        }
        let test_url = req
            .test_url
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string());
        let timeout_ms = req.timeout_ms.unwrap_or(5000);
        let filter = req.filter.map(|f| f.to_ascii_lowercase());

        // Only selector groups take a manual selection; url-test, fallback
        // and load-balance groups pick nodes automatically.
        let group_type = self
            .state
            .core
            .proxies()
            .await
            .ok()
            .and_then(|p| p.get("proxies")?.get(group)?.get("type")?.as_str().map(str::to_string));
        match group_type.as_deref() {
            Some(t) if t.eq_ignore_ascii_case("selector") => {}
            Some(t) => {
                self.state
                    .audit("smart_select", &args, "rejected", Some("not a selector group"));
                return err(format!(
                    "group {group:?} is a {t} group, which picks nodes automatically; smart_select only works on selector groups"
                ));
            }
            None => {
                self.state
                    .audit("smart_select", &args, "rejected", Some("unknown group"));
                return err(format!("group {group:?} not found among the proxies"));
            }
        }

        let delays = match self.state.core.delay_group(group, &test_url, timeout_ms).await {
            Ok(value) => value,
            Err(e) => {
                self.state.audit("smart_select", &args, "error", Some(&e.to_string()));
                return Err(internal("latency-test group", e));
            }
        };
        // Accept both the flat node->ms map the core returns and a
        // single-key {group: {...}} wrap.
        let map = delays
            .as_object()
            .and_then(|o| o.get(group).and_then(Value::as_object).or(Some(o)))
            .cloned()
            .unwrap_or_default();
        let mut candidates: Vec<(String, u64)> = map
            .iter()
            .filter_map(|(node, ms)| ms.as_u64().map(|ms| (node.clone(), ms)))
            .filter(|(_, ms)| *ms > 0 && *ms <= u64::from(timeout_ms))
            .collect();
        let tested = candidates.len();
        if let Some(keyword) = &filter {
            let variants = expand_region_aliases(keyword);
            candidates.retain(|(node, _)| {
                let name = node.to_ascii_lowercase();
                variants.iter().any(|v| alias_matches(&name, v))
            });
        }
        candidates.sort_by_key(|(_, ms)| *ms);
        let Some((node, delay_ms)) = candidates.into_iter().next() else {
            self.state
                .audit("smart_select", &args, "error", Some("no working node"));
            return err(format!(
                "no working node in group {group:?} (tested {tested}, after filter {filter:?}: none left)"
            ));
        };

        let previous = self
            .state
            .core
            .proxies()
            .await
            .ok()
            .and_then(|p| p.get("proxies")?.get(group)?.get("now")?.as_str().map(str::to_string));
        match self.state.core.select_node(group, &node).await {
            Ok(()) => {
                if let Some(prev) = previous.filter(|prev| prev != &node) {
                    self.state.register_undo(
                        UndoAction::SelectNode {
                            group: group.to_string(),
                            node: prev,
                        },
                        node.clone(),
                    );
                }
                self.state.audit("smart_select", &args, "ok", None);
                ok(json!({
                    "ok": true,
                    "group": group,
                    "node": node,
                    "delay_ms": delay_ms,
                    "tested": tested,
                    "filter": filter,
                }))
            }
            Err(e) => {
                self.state.audit("smart_select", &args, "error", Some(&e.to_string()));
                Err(internal("select node", e))
            }
        }
    }

    #[tool(
        description = "Undo the most recent reversible change (mode switch, node selection, profile switch, log level, system proxy, TUN, mixed port). Single-level: only the latest change can be undone; destructive confirm-gated actions never enter the undo slot.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn undo_last_change(&self) -> Result<CallToolResult, McpError> {
        if let Some(rejection) = self.read_only_rejection("undo_last_change", "{}") {
            return rejection;
        }
        let entry = self
            .state
            .undo
            .lock()
            .ok()
            .and_then(|mut slots| slots.remove(&SharedState::undo_key()));
        let Some(entry) = entry else {
            self.state
                .audit("undo_last_change", "{}", "rejected", Some("nothing to undo"));
            return err("nothing to undo: no reversible change has been made yet");
        };
        // Refuse to replay an inverse when the value changed since the
        // original action (another client, or the GUI) — undoing would
        // clobber that unrelated change.
        match current_value_for(&self.state, &entry.action).await {
            Some(current) if current == entry.expected => {}
            Some(current) => {
                self.state
                    .audit("undo_last_change", "{}", "rejected", Some("value changed since"));
                return err(format!(
                    "refusing to {}: the live value is {current:?}, not the {:?} this undo recorded; something else changed it since. Set it back explicitly if intended.",
                    entry.description, entry.expected
                ));
            }
            None => {
                self.state
                    .audit("undo_last_change", "{}", "rejected", Some("current value unreadable"));
                return err(format!(
                    "refusing to {}: the current value could not be read back, so this undo cannot be verified as safe",
                    entry.description
                ));
            }
        }
        match execute_undo(&self.state, &entry.action).await {
            Ok(value) => {
                self.state.audit("undo_last_change", &entry.description, "ok", None);
                ok(json!({ "ok": true, "undone": entry.description, "result": value }))
            }
            Err(e) => {
                self.state
                    .audit("undo_last_change", &entry.description, "error", Some(&e.to_string()));
                Err(internal("undo last change", e))
            }
        }
    }

    #[tool(
        description = "Server self-check: core reachability, uptime, and how many MCP sessions were active recently. Use it to answer 'is the connection between the AI client and Clash Verge healthy?'",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn get_server_status(&self) -> Result<CallToolResult, McpError> {
        let core_ok = self.state.core.version().await.is_ok();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let active_sessions = self.state.sessions.lock().map_or(0, |sessions| {
            sessions
                .values()
                .filter(|seen| now.saturating_sub(**seen) < 900)
                .count()
        });
        let value = json!({
            "core_reachable": core_ok,
            "uptime_secs": self.state.started_at.elapsed().as_secs(),
            "active_sessions_15min": active_sessions,
            "read_only": self.state.read_only,
            "require_confirmation": self.state.require_confirmation,
            "disabled_tool_groups": self.state.disabled_tool_groups,
            "oauth_enabled": self.state.oauth.is_some(),
        });
        self.state.audit("get_server_status", "{}", "ok", None);
        ok(value)
    }

    #[tool(
        description = "List OAuth clients registered on this server (dynamic client registration), with registration time and live token counts",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_oauth_clients(&self) -> Result<CallToolResult, McpError> {
        let Some(oauth) = &self.state.oauth else {
            self.state
                .audit("list_oauth_clients", "{}", "rejected", Some("oauth disabled"));
            return err("OAuth is not enabled on this server (oauth_enabled: false)");
        };
        let clients = oauth.list_clients();
        let count = clients.as_array().map_or(0, Vec::len);
        self.state.audit("list_oauth_clients", "{}", "ok", None);
        ok(json!({ "clients": clients, "count": count }))
    }

    #[tool(
        description = "Revoke an OAuth client: removes its registration and invalidates every access and refresh token it holds. The client must re-register and re-authorize to connect again",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn revoke_oauth_client(
        &self,
        Parameters(req): Parameters<RevokeOAuthClientRequest>,
    ) -> Result<CallToolResult, McpError> {
        let args = json!({ "client_id": req.client_id }).to_string();
        self.gated(
            "revoke_oauth_client",
            &args,
            PendingAction::RevokeOAuthClient(req.client_id),
        )
        .await
    }

    #[tool(
        description = "Execute a destructive action previously registered by a destructive tool, using its single-use confirmation token.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn confirm_action(&self, Parameters(req): Parameters<ConfirmRequest>) -> Result<CallToolResult, McpError> {
        // Defense in depth: confirmation tokens are only minted by gated()
        // (already read-only aware) and cleared on restart, but the execute
        // path itself must not run writes under read-only either.
        if let Some(rejection) = self.read_only_rejection("confirm_action", "{token:...}") {
            return rejection;
        }
        let session = current_request_context().session_id;
        let action = match self
            .state
            .confirmations
            .take_for_session(req.token.trim(), session.as_deref())
        {
            TakeOutcome::Taken(action) => action,
            TakeOutcome::WrongSession => {
                self.state.audit(
                    "confirm_action",
                    "{token:…}",
                    "rejected",
                    Some("confirmation token belongs to a different session"),
                );
                return err("this confirmation token belongs to a different session");
            }
            TakeOutcome::Missing => {
                self.state.audit(
                    "confirm_action",
                    "{token:…}",
                    "rejected",
                    Some("unknown, used or expired token"),
                );
                return err("unknown, already used or expired confirmation token");
            }
        };
        let description = action.describe();
        match execute_action(&self.state, &action).await {
            Ok(value) => {
                self.state
                    .audit("confirm_action", &description, "ok", Some("confirmed via token"));
                ok(json!({ "ok": true, "result": value }))
            }
            Err(e) => {
                self.state
                    .audit("confirm_action", &description, "error", Some(&e.to_string()));
                Err(internal("execute confirmed action", e))
            }
        }
    }

    #[tool(
        description = "Cancel a pending destructive action, invalidating its confirmation token.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn cancel_action(&self, Parameters(req): Parameters<ConfirmRequest>) -> Result<CallToolResult, McpError> {
        if let Some(rejection) = self.read_only_rejection("cancel_action", "{token:...}") {
            return rejection;
        }
        let session = current_request_context().session_id;
        match self
            .state
            .confirmations
            .take_for_session(req.token.trim(), session.as_deref())
        {
            TakeOutcome::Taken(action) => {
                self.state.audit("cancel_action", &action.describe(), "ok", None);
                ok(json!({ "ok": true, "cancelled": action.describe() }))
            }
            TakeOutcome::WrongSession => {
                self.state.audit(
                    "cancel_action",
                    "{token:…}",
                    "rejected",
                    Some("confirmation token belongs to a different session"),
                );
                err("this confirmation token belongs to a different session")
            }
            TakeOutcome::Missing => {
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
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_prompts()
                .build(),
        )
        .with_server_info(Implementation::new("clash-verge-mcp", env!("CARGO_PKG_VERSION")))
        .with_instructions(
            "Control the Clash Verge Mihomo core: inspect proxies, connections, rules and \
                 providers; read and switch the outbound mode; test delays; select nodes; update \
                 providers and geo databases. Disruptive/destructive operations (closing \
                 connections, cache flushes, core restart) ask the user to confirm (client prompt \
                 or app dialog); when 'AI self-confirm' is enabled they return a single-use \
                 confirmation token and only execute via confirm_action. Config writes are snapshotted, \
                 health-checked and rolled back on failure. Every call is recorded in the audit log."
                .to_string(),
        )
    }

    /// Dispatch every tool call with the caller's identity and MCP session
    /// installed as task-local context: the audit log attributes each entry
    /// to its caller, and confirmation tokens stay bound to the session that
    /// minted them. Overrides the `#[tool_handler]`-generated dispatch, which
    /// is reused unchanged underneath.
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, McpError> {
        let peer = context.peer.clone();
        let info = context
            .extensions
            .get::<axum::http::request::Parts>()
            .map(|parts| {
                let caller = parts
                    .extensions
                    .get::<crate::auth::CallerIdentity>()
                    .map(|identity| identity.0.clone());
                let session_id = parts
                    .headers
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let remote = parts
                    .headers
                    .get(axum::http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|host| !crate::oauth::is_loopback_authority(host));
                RequestContextInfo {
                    caller,
                    session_id,
                    remote,
                    ..Default::default()
                }
            })
            .unwrap_or_default()
            .with_peer(peer);
        // Track the session for the active-session count in get_server_status.
        if let Some(session_id) = &info.session_id {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            if let Ok(mut sessions) = self.state.sessions.lock() {
                sessions.insert(session_id.clone(), now);
                // Keep the map bounded: drop sessions idle for over an hour.
                sessions.retain(|_, seen| now.saturating_sub(*seen) < 3600);
            }
        }
        // Per-tool-group permissions from mcp.json: reject the call (with an
        // audited trail) when any group the tool belongs to is disabled.
        if !self.state.disabled_tool_groups.is_empty() {
            let blocked = self
                .tool_router
                .get(request.name.as_ref())
                .and_then(|tool| first_disabled_group(&self.state.disabled_tool_groups, tool));
            if let Some(group) = blocked {
                let detail = format!("tool group \"{group}\" is disabled in mcp.json");
                self.state.audit(&request.name, "{}", "rejected", Some(&detail));
                return err(format!(
                    "tool \"{}\" is unavailable: group \"{group}\" is disabled in mcp.json (disabled_tool_groups)",
                    request.name
                ))
                .map(Into::into);
            }
        }
        let tcc = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
        REQUEST_CONTEXT.scope(info, self.tool_router.call(tcc)).await
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, McpError> {
        // Advertise only the tools this server will actually execute:
        // disabled groups and (in read-only mode) write tools are rejected
        // at call time, and listing them makes models retry in vain.
        let mut tools = self.tool_router.list_all();
        let disabled = &self.state.disabled_tool_groups;
        if !disabled.is_empty() {
            tools.retain(|tool| first_disabled_group(disabled, tool).is_none());
        }
        if self.state.read_only {
            tools.retain(|tool| {
                tool.annotations
                    .as_ref()
                    .and_then(|a| a.read_only_hint)
                    .unwrap_or(false)
            });
        }
        if !self.state.allow_self_confirm {
            // Token redemption is unreachable: tokens are only minted when
            // AI self-confirm is on, so listing these makes models call
            // them in vain.
            tools.retain(|tool| tool.name.as_ref() != "confirm_action" && tool.name.as_ref() != "cancel_action");
        }
        Ok(rmcp::model::ListToolsResult {
            tools,
            ..Default::default()
        })
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let mut resources = vec![
            Resource::new("clash-verge://state", "core-state")
                .with_description("Live core state: version, outbound mode, connection and traffic snapshot (JSON)")
                .with_mime_type("application/json"),
            Resource::new("clash-verge://rules", "rules")
                .with_description("The rules currently loaded in the core (JSON)")
                .with_mime_type("application/json"),
        ];
        if self.state.scenes.is_some() {
            resources.push(
                Resource::new("clash-verge://scenes", "scenes")
                    .with_description("Saved scenes: named node/mode snapshots that can be applied later (JSON)")
                    .with_mime_type("application/json"),
            );
        }
        Ok(ListResourcesResult {
            resources,
            ..Default::default()
        })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let uri = request.uri.as_str();
        let body: serde_json::Value = match uri {
            "clash-verge://state" => {
                let version = self.state.core.version().await.unwrap_or_default();
                let config = self.state.core.base_config().await.unwrap_or_default();
                let connections = self.state.core.connections().await.unwrap_or_default();
                let conn_count = connections
                    .get("connections")
                    .and_then(|c| c.as_array())
                    .map_or(0, |a| a.len());
                json!({
                    "version": version,
                    "mode": config.get("mode"),
                    "active_connections": conn_count,
                    "download_total": connections.get("downloadTotal"),
                    "upload_total": connections.get("uploadTotal"),
                    "memory": connections.get("memory"),
                })
            }
            "clash-verge://rules" => self
                .state
                .core
                .rules()
                .await
                .map_err(|e| internal("read rules resource", e))?,
            "clash-verge://scenes" => {
                let Some(store) = &self.state.scenes else {
                    return Err(McpError::invalid_params(
                        "unknown resource uri",
                        Some(json!({ "uri": uri })),
                    ));
                };
                let scenes = store.load().map_err(|e| internal("read scenes resource", e))?;
                json!({ "scenes": scenes.values().collect::<Vec<_>>() })
            }
            _ => {
                return Err(McpError::invalid_params(
                    "unknown resource uri",
                    Some(json!({ "uri": uri })),
                ));
            }
        };
        self.state
            .audit("read_resource", &json!({ "uri": uri }).to_string(), "ok", None);
        let text = serde_json::to_string_pretty(&body).unwrap_or_else(|_| body.to_string());
        Ok(ReadResourceResponse::Complete(ReadResourceResult::new(vec![
            ResourceContents::text(text, uri),
        ])))
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        Ok(ListPromptsResult {
            prompts: vec![
                Prompt::new(
                    "network-diagnosis",
                    Some("Diagnose why a site or the whole connection is failing, using the core's live state"),
                    Some(vec![PromptArgument::new("target")
                        .with_description("Domain or URL that misbehaves (optional; omit for a general check)")
                        .with_required(false)]),
                ),
                Prompt::new(
                    "latency-node-selection",
                    Some("Latency-test a proxy group and switch it to the fastest working node"),
                    Some(vec![PromptArgument::new("group")
                        .with_description("Proxy group to test (required)")
                        .with_required(true)]),
                ),
                Prompt::new(
                    "subscription-health-check",
                    Some("订阅体检：检查订阅状态、流量与节点可用性，并给出处理建议"),
                    None,
                ),
                Prompt::new(
                    "custom-rule-writer",
                    Some("规则编写助手：把一个域名/需求写成一条自定义规则并安全地加入全局 Merge 配置"),
                    Some(vec![PromptArgument::new("target")
                        .with_description("要写规则的域名或需求描述（必填）")
                        .with_required(true)]),
                ),
            ],
            ..Default::default()
        })
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        let arg = |key: &str| {
            request
                .arguments
                .as_ref()
                .and_then(|a| a.get(key))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        let text = match request.name.as_str() {
            "network-diagnosis" => {
                let target = arg("target");
                let focus = target.as_deref().map_or_else(
                    || "The user reports general connectivity trouble.".to_string(),
                    |t| format!("The user reports trouble reaching: {t}."),
                );
                format!(
                    "{focus} Diagnose it step by step with the Clash Verge MCP tools:\n\
                     1. Read the clash-verge://state resource: is the core up and which mode is active?\n\
                     2. Call get_runtime_logs for recent core errors.\n\
                     3. Call list_connections (or read state again) to see whether flows are being established.\n\
                     4. Call list_rules to find which rule matches the target and which policy it lands on.\n\
                     5. Call list_proxies and, if a group looks wrong, delay_group to test its nodes.\n\
                     6. Summarize the likely cause and propose the minimal fix. Do not change anything without asking the user first."
                )
            }
            "latency-node-selection" => {
                let Some(group) = arg("group") else {
                    return Err(McpError::invalid_params(
                        "missing required argument",
                        Some(json!({ "argument": "group" })),
                    ));
                };
                format!(
                    "Pick the fastest working node in the proxy group \"{group}\":\n\
                     1. Call delay_group with group \"{group}\" to latency-test every node.\n\
                     2. Ignore timeout entries (delay 0 or errors) and rank the rest by latency.\n\
                     3. Report the top 3 candidates with their delays.\n\
                     4. Ask the user which one to use, then call select_node to apply it."
                )
            }
            "subscription-health-check" => "帮我做一次订阅和节点体检，全程用中文回答：\n\
                 1. 调用 list_profiles，列出所有订阅的名称、更新时间和当前在用的那个。\n\
                 2. 调用 get_proxy_providers，看各 provider 的节点数和最近健康检查结果。\n\
                 3. 读取 clash-verge://state 资源，确认内核运行状态、当前模式和活动连接数。\n\
                 4. 对主要策略组各挑一个代表，必要时建议我用 test_group_delay 或 smart_select 实测。\n\
                 5. 用中文汇总：哪些订阅该更新、哪些节点可能失效、下一步建议。未经我同意不要改动任何配置。"
                .to_string(),
            "custom-rule-writer" => {
                let Some(target) = arg("target") else {
                    return Err(McpError::invalid_params(
                        "missing required argument",
                        Some(json!({ "argument": "target" })),
                    ));
                };
                format!(
                    "帮我为「{target}」写一条 Clash 自定义规则，全程用中文回答：\n\
                     1. 先用 diagnose_domain 查这个目标现在命中哪条规则、落到哪个策略。\n\
                     2. 调用 get_proxies 列出可用的策略组名称，和我确认它应该走哪个策略（代理/直连/拒绝，或某个具体组）。\n\
                     3. 草拟一条规则（类型、payload、策略），说明作用和优先级位置（first 或 last）。\n\
                     4. 经我确认后，调用 add_custom_rule 加入并说明它已生效；加完可用 diagnose_domain 复测验证。"
                )
            }
            _ => {
                return Err(McpError::invalid_params(
                    "unknown prompt",
                    Some(json!({ "name": request.name })),
                ));
            }
        };
        Ok(GetPromptResponse::Complete(GetPromptResult::new(vec![
            PromptMessage::new_text(Role::User, text),
        ])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_matching_needs_boundaries_for_ascii_codes() {
        // Word-boundary matches: codes hit when they stand alone.
        assert!(alias_matches("us west 01", "us"));
        assert!(alias_matches("🇺🇸 us-01", "us"));
        assert!(alias_matches("jp 东京 03", "jp"));
        assert!(alias_matches("australia 01", "australia"));
        // No false positives inside other words.
        assert!(!alias_matches("russia 01", "us"));
        assert!(!alias_matches("australia 01", "us"));
        assert!(!alias_matches("singapore 01", "in"));
        assert!(!alias_matches("indonesia 01", "in"));
        assert!(!alias_matches("sweden 01", "de"));
        assert!(!alias_matches("jamaica 01", "ca"));
        assert!(!alias_matches("austria 01", "tr"));
        // Digits and punctuation are boundaries: JP-01 / jp01 still hit.
        assert!(alias_matches("jp-01", "jp"));
        assert!(alias_matches("jp01", "jp"));
        // CJK and emoji aliases stay plain substring matches.
        assert!(alias_matches("日本东京 01", "日本"));
        assert!(alias_matches("🇯🇵 premium", "🇯🇵"));
    }

    #[test]
    fn validate_rule_rejects_bad_forms() {
        assert!(validate_rule("DOMAIN,example.com,DIRECT").is_ok());
        assert!(validate_rule("AND,((DOMAIN,a.com),(DOMAIN,b.com)),REJECT").is_ok());
        assert!(validate_rule("BOGUS-TYPE,example.com,DIRECT").is_err());
        assert!(validate_rule("DOMAIN,,DIRECT").is_err());
        assert!(validate_rule("DOMAIN-REGEX,(,DIRECT").is_err());
        assert!(validate_rule("AND,(((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT").is_err());
        assert!(validate_rule("DOMAIN,example.com,DIRECT,extra").is_err());
    }

    #[test]
    fn redact_masks_credentials() {
        let yaml = "proxies:\n  - name: a\n    password: hunter2\n    uuid: 1111-2222\n    url: https://sub.example.com/get?token=abcdef&x=1\n    server: https://user:pw@host.example.com\n";
        let out = redact_secrets(yaml);
        assert!(!out.contains("hunter2"));
        assert!(!out.contains("1111-2222"));
        assert!(!out.contains("abcdef"));
        assert!(!out.contains("user:pw@"));
        assert!(!out.contains(":pw@"));
        assert!(out.contains("https://sub.example.com/get?token=***&x=1"));
        assert!(out.contains("name: a"));
    }

    #[test]
    fn redact_masks_flow_style_and_quoted_keys() {
        let flow = "{name: a, password: hunter2, server: b}";
        let out = redact_secrets(flow);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains("{name: a"), "{out}");
        assert!(out.contains("server: b}"), "{out}");

        let jsonish = r#"{"uuid": "1111-2222", "name": "a"}"#;
        let out = redact_secrets(jsonish);
        assert!(!out.contains("1111-2222"), "{out}");
        assert!(out.contains("a"), "{out}");
    }

    #[test]
    fn redact_masks_share_links_and_path_tokens() {
        // vmess:// payload is base64 credentials; mask it whole.
        let text = "vmess://ZXhhbXBsZS1jcmVkZW50aWFsLWJsb2I= ss://YWVhOnB3@h:443#n";
        let out = redact_secrets(text);
        assert!(!out.contains("ZXhhbXBsZS"), "{out}");
        assert!(!out.contains("YWVh"), "{out}");
        assert!(out.contains("vmess://***"), "{out}");
        assert!(out.contains("ss://***"), "{out}");

        // vless/trojan put the UUID/password in the userinfo.
        let text = "vless://1111-2222-3333-4444@h.example.com:443/path";
        let out = redact_secrets(text);
        assert!(!out.contains("1111-2222-3333-4444@"), "{out}");
        assert!(out.contains("vless://***@h.example.com"), "{out}");

        // Long token-looking path segments in subscription URLs.
        let text = "https://sub.example.com/abcdef0123456789abcdef/config";
        let out = redact_secrets(text);
        assert!(out.contains("https://sub.example.com/***/config"), "{out}");

        // Token-like path segments at any depth, and broader query keys.
        let text = "https://h.example.com/a/b/cdefgh89/x?auth=zzz&id=q1";
        let out = redact_secrets(text);
        assert!(out.contains("https://h.example.com/a/b/***/x"), "{out}");
        assert!(out.contains("?auth=***&id=***"), "{out}");
        // Short human-readable segments survive.
        assert!(out.contains("/a/b/"), "{out}");

        // Every long segment is masked, not just the first; dots do not
        // exempt a segment; key names are matched by substring.
        let text = "https://h.example.com/token1aaa/token2bbb?sub=zzz&pwd=qq&token2=ww";
        let out = redact_secrets(text);
        assert!(out.contains("https://h.example.com/***/***"), "{out}");
        assert!(out.contains("?sub=***&pwd=***&token2=***"), "{out}");
        let text = "https://h.example.com/abc.def12/x";
        let out = redact_secrets(text);
        assert!(out.contains("https://h.example.com/***/x"), "{out}");

        // Fragment parameters, bare query strings without a full URL, and
        // path segments in non-http(s) links are covered too.
        let text = "https://h.example.com/x#access_token=zzz";
        let out = redact_secrets(text);
        assert!(out.contains("#access_token=***"), "{out}");
        let text = "redirect?token=abc123&x=1 here";
        let out = redact_secrets(text);
        assert!(out.contains("?token=***&x=1"), "{out}");
        let text = "hy2://h.example.com/longtoken9/x";
        let out = redact_secrets(text);
        assert!(out.contains("hy2://h.example.com/***/x"), "{out}");
    }

    #[test]
    fn redact_url_to_host_keeps_only_authority() {
        assert_eq!(
            redact_url_to_host("https://user:pw@sub.example.com:8443/tok/en?token=x"),
            "https://sub.example.com:8443"
        );
        assert_eq!(redact_url_to_host("not-a-url"), "***");
    }

    #[test]
    fn redact_profile_urls_masks_url_fields() {
        let mut value = serde_json::json!({
            "items": [{"uid": "u1", "url": "https://sub.example.com/get?token=abcdef&x=1"}],
            "current": null
        });
        redact_profile_urls(&mut value);
        let items = value["items"].as_array().unwrap();
        assert_eq!(items[0]["url"].as_str().unwrap(), "https://sub.example.com");
        assert_eq!(items[0]["uid"].as_str().unwrap(), "u1");
        assert!(value["current"].is_null());
    }

    #[test]
    fn redact_leaves_normal_content() {
        let yaml = "mode: rule\nmixed-port: 7897\nrules:\n  - DOMAIN,example.com,DIRECT\n";
        assert_eq!(redact_secrets(yaml), yaml);
    }
}
