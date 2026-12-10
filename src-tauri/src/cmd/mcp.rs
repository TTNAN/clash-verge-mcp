use super::CmdResult;
use crate::cmd::StringifyErr as _;
use crate::process::AsyncHandler;

/// MCP settings snapshot for the settings page.
#[tauri::command]
#[specta::specta]
pub async fn get_mcp_state() -> CmdResult<crate::feat::mcp::McpStateView> {
    crate::feat::mcp::mcp_state().await.stringify_err()
}

/// Apply enable/port changes; restarts (or stops) the server in place.
#[tauri::command]
#[specta::specta]
pub async fn set_mcp_config(enabled: bool, port: u16) -> CmdResult<crate::feat::mcp::McpStateView> {
    crate::feat::mcp::apply_mcp_config(enabled, port).await.stringify_err()
}

/// Apply the oauth/confirmation/read-only switches plus tool-group, human-confirmation, self-confirm and tunnel settings; restarts the server when running.
#[tauri::command]
#[specta::specta]
pub async fn set_mcp_options(
    oauth_enabled: bool,
    require_confirmation: bool,
    read_only: bool,
    require_human_confirmation: bool,
    disabled_tool_groups: Vec<String>,
    allowed_hosts: Vec<String>,
    allow_self_confirm: bool,
) -> CmdResult<crate::feat::mcp::McpStateView> {
    crate::feat::mcp::apply_mcp_options(
        oauth_enabled,
        require_confirmation,
        read_only,
        require_human_confirmation,
        disabled_tool_groups,
        allowed_hosts,
        allow_self_confirm,
    )
    .await
    .stringify_err()
}

/// Generate a fresh bearer token and restart the server if running.
#[tauri::command]
#[specta::specta]
pub async fn regenerate_mcp_token() -> CmdResult<crate::feat::mcp::McpStateView> {
    crate::feat::mcp::regenerate_mcp_token().await.stringify_err()
}

/// Newest `lines` audit entries (default 20), oldest first; with `tool` or `outcome` filters, rotated backups are searched too.
#[tauri::command]
#[specta::specta]
pub async fn get_mcp_audit_tail(
    lines: Option<u32>,
    tool: Option<String>,
    outcome: Option<String>,
) -> CmdResult<Vec<crate::feat::mcp::McpAuditEntryView>> {
    // Reads and parses up to the live log plus its rotated backups (~16 MB
    // worst case): keep that off the IPC thread.
    AsyncHandler::spawn_blocking(move || crate::feat::mcp::mcp_audit_tail(lines.unwrap_or(20) as usize, tool, outcome))
        .await
        .stringify_err()
}

/// Pending native confirmation prompts; pulled by the confirmation window on load.
#[tauri::command]
#[specta::specta]
pub fn get_pending_mcp_confirmations() -> Vec<crate::feat::mcp::McpConfirmRequestView> {
    crate::feat::mcp::pending_confirm_requests()
}

/// Answer a pending confirmation prompt. Only the dedicated confirmation window may call this; each id answers exactly once.
#[tauri::command]
#[specta::specta]
pub fn respond_mcp_confirmation(window: tauri::WebviewWindow, id: String, approved: bool) -> CmdResult<()> {
    if window.label() != "mcp-confirm" {
        return Err("only the confirmation window may answer prompts".to_string());
    }
    if crate::feat::mcp::answer_pending(&id, approved) {
        Ok(())
    } else {
        Err("unknown or already answered confirmation id".to_string())
    }
}
