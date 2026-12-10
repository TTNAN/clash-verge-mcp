//! Standalone CLI client for the Clash Verge embedded MCP server.
//!
//! Talks to a running Clash Verge instance over Streamable HTTP with the
//! bearer token from mcp.json. Intended for scripts and terminals; the MCP
//! server stays the single source of truth for capabilities and permissions.

use anyhow::{Context as _, Result};
use rmcp::{
    model::CallToolRequestParams,
    transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
    ServiceExt as _,
};
use serde_json::{json, Value};

const DEFAULT_ADDR: &str = "http://127.0.0.1:39127";

struct Options {
    addr: String,
    token: Option<String>,
    config: Option<String>,
    tool: Option<String>,
    args: Option<String>,
}

fn print_usage() {
    println!(
        "clash-verge-cli - control a running Clash Verge via its MCP server

USAGE:
    clash-verge-cli [OPTIONS] tools
    clash-verge-cli [OPTIONS] <TOOL> [ARGS_JSON]
    clash-verge-cli [OPTIONS] confirm_action '{{\"token\": \"...\"}}'

OPTIONS:
    --addr <URL>     MCP server address (default: {DEFAULT_ADDR})
    --config <PATH>  Path to mcp.json (reads host, port and token)
    --token <TOKEN>  Bearer token. Avoid: it lands in your shell history.
                     Prefer the CLASH_VERGE_MCP_TOKEN env var or mcp.json.

Without --config/--token, the CLI auto-loads mcp.json from the app's data
directory (the file Clash Verge itself writes):
    Windows: %APPDATA%\\io.github.clash-verge-rev.clash-verge-rev\\mcp.json
    macOS:   ~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/mcp.json
    Linux:   $XDG_DATA_HOME/io.github.clash-verge-rev.clash-verge-rev/mcp.json
             (or ~/.local/share/...)

EXAMPLES:
    clash-verge-cli tools
    clash-verge-cli get_mode
    clash-verge-cli switch_mode '{{\"mode\": \"global\"}}'
    clash-verge-cli set_log_level '{{\"level\": \"debug\"}}'
    clash-verge-cli list_custom_rules
    clash-verge-cli add_custom_rule '{{\"rule\": \"DOMAIN-SUFFIX,example.com,DIRECT\", \"position\": \"first\"}}'

Write tools marked as needing confirmation ask the user first (client prompt
or app dialog). When 'AI self-confirm' is enabled in settings they instead
return a single-use token; pass it to confirm_action to execute, or
cancel_action to discard."
    );
}

fn parse_args() -> Result<Options> {
    let mut opts = Options {
        addr: DEFAULT_ADDR.to_string(),
        token: None,
        config: None,
        tool: None,
        args: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--addr" => opts.addr = it.next().context("--addr needs a value")?,
            "--token" => opts.token = Some(it.next().context("--token needs a value")?),
            "--config" => opts.config = Some(it.next().context("--config needs a value")?),
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            _ if opts.tool.is_none() => opts.tool = Some(arg),
            _ if opts.args.is_none() => opts.args = Some(arg),
            _ => anyhow::bail!("unexpected argument: {arg}"),
        }
    }
    Ok(opts)
}

/// Candidate mcp.json locations, in the same dirs the app writes to (release
/// id first, dev id second). Uses env vars only, no extra dependency.
fn default_config_candidates() -> Vec<std::path::PathBuf> {
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            roots.push(std::path::PathBuf::from(appdata));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            roots.push(std::path::PathBuf::from(home).join("Library/Application Support"));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            roots.push(std::path::PathBuf::from(xdg));
        } else if let Ok(home) = std::env::var("HOME") {
            roots.push(std::path::PathBuf::from(home).join(".local/share"));
        }
    }
    let mut out = Vec::new();
    for root in roots {
        for app_id in [
            "io.github.clash-verge-rev.clash-verge-rev",
            "io.github.clash-verge-rev.clash-verge-rev.dev",
        ] {
            out.push(root.join(app_id).join("mcp.json"));
        }
    }
    out
}

fn apply_config_file(opts: &mut Options) -> Result<()> {
    if opts.config.is_none() && opts.token.is_none() && std::env::var("CLASH_VERGE_MCP_TOKEN").is_err() {
        // Auto-discover the mcp.json the running app wrote.
        if let Some(found) = default_config_candidates().into_iter().find(|p| p.is_file()) {
            opts.config = Some(found.display().to_string());
        }
    }
    let Some(path) = &opts.config else { return Ok(()) };
    let raw = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    let cfg: clash_verge_mcp::McpConfig = serde_json::from_str(&raw).with_context(|| format!("parse {path}"))?;
    if opts.addr == DEFAULT_ADDR {
        opts.addr = format!("http://{}:{}", cfg.host, cfg.port);
    }
    if opts.token.is_none() {
        opts.token = Some(cfg.token);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut opts = parse_args()?;
    apply_config_file(&mut opts)?;

    let Some(tool) = opts.tool.as_deref() else {
        print_usage();
        std::process::exit(2);
    };

    let token = opts
        .token
        .clone()
        .or_else(|| std::env::var("CLASH_VERGE_MCP_TOKEN").ok())
        .context("no token: run where the app's mcp.json exists, pass --config, or set CLASH_VERGE_MCP_TOKEN (avoid --token, it lands in shell history)")?;

    let uri = format!("{}/mcp", opts.addr.trim_end_matches('/'));
    let transport = StreamableHttpClientTransport::with_client(
        reqwest::Client::new(),
        StreamableHttpClientTransportConfig::with_uri(uri).auth_header(token),
    );
    let client = ()
        .serve(transport)
        .await
        .context("connect to the MCP server (is Clash Verge running with MCP enabled?)")?;

    if tool == "tools" {
        let tools = client.list_tools(Default::default()).await?;
        let names: Vec<&str> = tools.tools.iter().map(|t| t.name.as_ref()).collect();
        println!("{}", serde_json::to_string_pretty(&names)?);
        return Ok(());
    }

    if !clash_verge_mcp::TOOL_NAMES.contains(&tool) {
        eprintln!("warning: {tool:?} is not a known tool name; trying anyway");
    }

    let args: Value = match &opts.args {
        Some(raw) => serde_json::from_str(raw).context("parse ARGS_JSON")?,
        None => json!({}),
    };
    let result = client
        .call_tool(
            CallToolRequestParams::new(tool.to_string()).with_arguments(args.as_object().cloned().unwrap_or_default()),
        )
        .await
        .context("tool call failed")?;

    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map_or_else(|| format!("{:?}", result.content), |t| t.text.clone());
    if result.is_error == Some(true) {
        eprintln!("{text}");
        std::process::exit(1);
    }
    println!("{text}");
    Ok(())
}
