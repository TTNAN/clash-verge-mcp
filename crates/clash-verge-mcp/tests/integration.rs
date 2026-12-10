//! End-to-end test: real HTTP server, mock core, real MCP client handshake.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use clash_verge_mcp::{start, CoreApi, McpConfig, VergeApi};
use serde_json::{json, Value};

struct MockCore {
    mode: Arc<Mutex<String>>,
    fail_health_check: Mutex<bool>,
    closed: Mutex<Vec<String>>,
    selected: Mutex<Vec<(String, String)>>,
}

impl Default for MockCore {
    fn default() -> Self {
        Self {
            // The real core always has a mode; default to "rule".
            mode: Arc::new(Mutex::new("rule".to_string())),
            fail_health_check: Mutex::new(false),
            closed: Mutex::new(Vec::new()),
            selected: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl CoreApi for MockCore {
    async fn version(&self) -> Result<Value> {
        if *self.fail_health_check.lock().expect("health lock") {
            anyhow::bail!("core unhealthy");
        }
        Ok(json!({ "meta": true, "version": "v1.19.0-mock" }))
    }

    async fn proxies(&self) -> Result<Value> {
        Ok(json!({ "proxies": {
            "DIRECT": { "name": "DIRECT", "type": "Direct" },
            "Proxy": { "name": "Proxy", "type": "Selector", "now": "node-a", "all": ["node-a", "node-b"] }
        } }))
    }

    async fn base_config(&self) -> Result<Value> {
        let mode = self.mode.lock().expect("mode lock").clone();
        Ok(json!({ "mode": mode, "mixed-port": 7897 }))
    }

    async fn patch_base_config(&self, patch: Value) -> Result<()> {
        if let Some(mode) = patch.get("mode").and_then(Value::as_str) {
            *self.mode.lock().expect("mode lock") = mode.to_string();
        }
        Ok(())
    }

    async fn connections(&self) -> Result<Value> {
        Ok(json!({ "connections": [
            {
                "id": "conn-1",
                "chains": ["node-b", "Proxy"],
                "rule": "DomainSuffix",
                "ruleChain": "",
                "metadata": { "host": "www.google.com", "destinationPort": "443" }
            }
        ], "downloadTotal": 0, "uploadTotal": 0 }))
    }

    async fn rules(&self) -> Result<Value> {
        Ok(json!({ "rules": [
            { "type": "DomainSuffix", "payload": "google.com", "proxy": "Proxy" },
            { "type": "DomainKeyword", "payload": "example", "proxy": "DIRECT" },
            { "type": "GeoIP", "payload": "CN", "proxy": "DIRECT" },
            { "type": "Match", "payload": "", "proxy": "DIRECT" }
        ] }))
    }

    async fn rule_providers(&self) -> Result<Value> {
        Ok(json!({ "providers": {} }))
    }

    async fn proxy_providers(&self) -> Result<Value> {
        Ok(json!({ "providers": {} }))
    }

    async fn delay_group(&self, _group: &str, _test_url: &str, _timeout_ms: u32) -> Result<Value> {
        // Flat node -> ms map, the shape the real core returns.
        Ok(json!({ "node-a": 120, "node-b": 42, "dead-node": 0 }))
    }

    async fn select_node(&self, group: &str, node: &str) -> Result<()> {
        if node == "missing-node" {
            anyhow::bail!("proxy {node} not found in group {group}");
        }
        self.selected
            .lock()
            .expect("selected lock")
            .push((group.to_string(), node.to_string()));
        Ok(())
    }

    async fn close_all_connections(&self) -> Result<()> {
        self.closed.lock().expect("closed lock").push("*".to_string());
        Ok(())
    }

    async fn close_connection(&self, id: &str) -> Result<()> {
        self.closed.lock().expect("closed lock").push(id.to_string());
        Ok(())
    }

    async fn flush_fakeip(&self) -> Result<()> {
        self.closed
            .lock()
            .expect("closed lock")
            .push("flush_fakeip".to_string());
        Ok(())
    }

    async fn flush_dns(&self) -> Result<()> {
        self.closed.lock().expect("closed lock").push("flush_dns".to_string());
        Ok(())
    }

    async fn restart(&self) -> Result<()> {
        self.closed.lock().expect("closed lock").push("restart".to_string());
        Ok(())
    }

    async fn update_proxy_provider(&self, _name: &str) -> Result<()> {
        Ok(())
    }

    async fn healthcheck_proxy_provider(&self, _name: &str) -> Result<()> {
        Ok(())
    }

    async fn update_rule_provider(&self, _name: &str) -> Result<()> {
        Ok(())
    }

    async fn sample_traffic(&self, seconds: u32) -> Result<Value> {
        Ok(
            json!({ "seconds": seconds, "samples": seconds, "avg_up_bps": 100, "avg_down_bps": 200, "peak_up_bps": 150, "peak_down_bps": 300 }),
        )
    }

    async fn update_geo(&self) -> Result<()> {
        Ok(())
    }
}

struct MockVerge {
    current: Mutex<String>,
    modes: Mutex<Vec<String>>,
    /// The app-consistent mode path also updates the core's stored mode.
    core_mode: Option<Arc<Mutex<String>>>,
    log_level: Mutex<String>,
    system_proxy: Mutex<bool>,
    tun_mode: Mutex<bool>,
    mixed_port: Mutex<u16>,
    profiles_store: Mutex<Vec<(String, String)>>,
    custom_rules: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl VergeApi for MockVerge {
    async fn profiles(&self) -> Result<Value> {
        Ok(json!({
            "current": *self.current.lock().expect("verge lock"),
            "items": [
                { "uid": "sub-a", "name": "Airport A", "type": "remote",
                  "extra": { "upload": 100, "download": 300, "total": 1000, "expire": 2000000000 } },
                { "uid": "sub-b", "name": "Airport B", "type": "remote",
                  "extra": { "upload": 60, "download": 40, "total": 100, "expire": 1000000000 } },
            ],
        }))
    }

    async fn verge_config(&self) -> Result<serde_json::Value> {
        Ok(serde_json::json!({"verge_mixed_port": 7897}))
    }

    async fn runtime_yaml(&self) -> Result<String> {
        Ok("mixed-port: 7897".to_string())
    }

    async fn runtime_logs(&self) -> Result<serde_json::Value> {
        Ok(serde_json::json!({"mihomo core": []}))
    }

    async fn profile_content(&self, _uid: &str) -> Result<String> {
        Ok("proxies: []".to_string())
    }

    async fn refresh_profile(&self, uid: &str) -> Result<Value> {
        Ok(serde_json::json!({"refreshed": uid}))
    }

    async fn switch_profile(&self, uid: &str) -> Result<Value> {
        if !["sub-a", "sub-b"].contains(&uid) {
            anyhow::bail!("profile {uid} not found");
        }
        *self.current.lock().expect("verge lock") = uid.to_string();
        Ok(json!({ "switched": uid }))
    }

    async fn change_mode(&self, mode: &str) -> Result<()> {
        self.modes.lock().expect("modes lock").push(mode.to_string());
        if let Some(core_mode) = &self.core_mode {
            *core_mode.lock().expect("core mode lock") = mode.to_string();
        }
        Ok(())
    }

    async fn set_log_level(&self, level: &str) -> Result<()> {
        {
            *self.log_level.lock().expect("log level lock") = level.to_string();
        }
        Ok(())
    }

    async fn set_system_proxy(&self, enabled: bool) -> Result<Value> {
        {
            *self.system_proxy.lock().expect("sysproxy lock") = enabled;
        }
        Ok(json!({ "system_proxy": enabled }))
    }

    async fn set_tun_mode(&self, enabled: bool) -> Result<Value> {
        {
            *self.tun_mode.lock().expect("tun lock") = enabled;
        }
        Ok(json!({ "tun_mode": enabled }))
    }

    async fn set_mixed_port(&self, port: u16) -> Result<Value> {
        {
            *self.mixed_port.lock().expect("port lock") = port;
        }
        Ok(json!({ "mixed_port": port }))
    }

    async fn import_profile(&self, url: &str, name: Option<&str>) -> Result<Value> {
        let uid = format!("sub-imported-{}", url.len());
        {
            self.profiles_store
                .lock()
                .expect("profiles lock")
                .push((uid.clone(), name.unwrap_or(url).to_string()));
        }
        Ok(json!({ "imported": uid }))
    }

    async fn create_profile(&self, name: &str, content: Option<String>) -> Result<Value> {
        let uid = {
            let mut store = self.profiles_store.lock().expect("profiles lock");
            let uid = format!("local-{}", store.len());
            store.push((uid.clone(), name.to_string()));
            uid
        };
        Ok(json!({ "created": uid, "has_content": content.is_some() }))
    }

    async fn delete_profile(&self, uid: &str) -> Result<Value> {
        let removed = {
            let mut store = self.profiles_store.lock().expect("profiles lock");
            let before = store.len();
            store.retain(|(id, _)| id != uid);
            store.len() < before
        };
        anyhow::ensure!(removed, "profile {uid} not found");
        Ok(json!({ "deleted": uid }))
    }

    async fn list_custom_rules(&self) -> Result<Value> {
        let rules = { self.custom_rules.lock().expect("rules lock").clone() };
        Ok(json!({ "prepend": rules, "append": Vec::<String>::new() }))
    }

    async fn add_custom_rule(&self, rule: &str, position: &str) -> Result<Value> {
        {
            let mut rules = self.custom_rules.lock().expect("rules lock");
            if position == "first" {
                rules.insert(0, rule.to_string());
            } else {
                rules.push(rule.to_string());
            }
        }
        Ok(json!({ "added": rule, "position": position }))
    }

    async fn delete_custom_rule(&self, rule: &str) -> Result<Value> {
        let removed = {
            let mut rules = self.custom_rules.lock().expect("rules lock");
            let before = rules.len();
            rules.retain(|r| r != rule);
            rules.len() < before
        };
        anyhow::ensure!(removed, "rule not found: {rule}");
        Ok(json!({ "deleted": rule }))
    }
}

fn mock_config(token: &str) -> McpConfig {
    McpConfig {
        enabled: true,
        host: "127.0.0.1".to_string(),
        port: 0,
        token: token.to_string(),
        require_confirmation: true,
        confirmation_ttl_secs: 60,
        scenes_path: Some(std::env::temp_dir().join(format!(
            "mcp-scenes-it-{}-{}.json",
            std::process::id(),
            SCENE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ))),
        oauth_enabled: true,
        read_only: false,
        disabled_tool_groups: Vec::new(),
        require_human_confirmation: false,
        allow_self_confirm: true,
        elicitation_timeout_secs: 120,
        allowed_hosts: Vec::new(),
    }
}

static SCENE_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[tokio::test]
async fn rejects_missing_and_wrong_token() {
    let server = start(Arc::new(MockCore::default()), None, mock_config("good-token"), None)
        .await
        .expect("start");
    let url = format!("http://{}/mcp", server.addr);

    let client = reqwest::Client::new();
    let no_auth = client.post(&url).send().await.expect("request");
    assert_eq!(no_auth.status(), 401);

    let bad_auth = client
        .post(&url)
        .bearer_auth("bad-token")
        .send()
        .await
        .expect("request");
    assert_eq!(bad_auth.status(), 401);

    // Health endpoint is authenticated too: no unauthenticated surface.
    let health = client
        .get(format!("http://{}/healthz", server.addr))
        .send()
        .await
        .expect("request");
    assert_eq!(health.status(), 401);

    server.stop().await;
}

#[tokio::test]
async fn refuses_non_loopback_and_empty_token() {
    let mut cfg = mock_config("t");
    cfg.host = "0.0.0.0".to_string();
    assert!(start(Arc::new(MockCore::default()), None, cfg, None).await.is_err());

    let cfg = mock_config("");
    assert!(start(Arc::new(MockCore::default()), None, cfg, None).await.is_err());
}

#[tokio::test]
async fn tools_roundtrip_over_mcp() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let server = start(Arc::new(MockCore::default()), None, mock_config("secret"), None)
        .await
        .expect("start");

    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let tools = client.list_all_tools().await.expect("list tools");
    let names: Vec<_> = tools.iter().map(|t| t.name.to_string()).collect();
    for expected in ["get_version", "get_proxies", "get_mode", "switch_mode"] {
        assert!(names.contains(&expected.to_string()), "missing tool {expected}");
    }
    // TOOL_NAMES (status surfaces) must never drift from the registered tools.
    let mut declared: Vec<String> = clash_verge_mcp::TOOL_NAMES.iter().map(|s| (*s).to_string()).collect();
    let mut actual = names.clone();
    declared.sort();
    actual.sort();
    assert_eq!(declared, actual, "TOOL_NAMES drifted from the registered tools");

    let version = client
        .call_tool(CallToolRequestParams::new("get_version"))
        .await
        .expect("get_version");
    let text = format!("{:?}", version.content);
    assert!(text.contains("v1.19.0-mock"), "unexpected version payload: {text}");

    let switched = client
        .call_tool(
            CallToolRequestParams::new("switch_mode")
                .with_arguments(json!({ "mode": "global" }).as_object().expect("object").clone()),
        )
        .await
        .expect("switch_mode");
    assert_eq!(
        switched.is_error,
        Some(false),
        "switch_mode failed: {:?}",
        switched.content
    );

    let mode = client
        .call_tool(CallToolRequestParams::new("get_mode"))
        .await
        .expect("get_mode");
    let text = format!("{:?}", mode.content);
    assert!(text.contains("global"), "mode did not switch: {text}");

    for (name, expect) in [
        ("get_connections", "connections"),
        ("get_rules", "Match"),
        ("get_rule_providers", "providers"),
        ("get_proxy_providers", "providers"),
    ] {
        let result = client
            .call_tool(CallToolRequestParams::new(name))
            .await
            .expect("tool call failed");
        let text = format!("{:?}", result.content);
        assert!(text.contains(expect), "{name} payload missing {expect}: {text}");
    }

    let delay = client
        .call_tool(
            CallToolRequestParams::new("test_group_delay")
                .with_arguments(json!({ "group": "proxy" }).as_object().expect("object").clone()),
        )
        .await
        .expect("test_group_delay");
    let text = format!("{:?}", delay.content);
    assert!(text.contains("node-a"), "delay payload: {text}");

    let selected = client
        .call_tool(
            CallToolRequestParams::new("select_node").with_arguments(
                json!({ "group": "proxy", "node": "node-a" })
                    .as_object()
                    .expect("object")
                    .clone(),
            ),
        )
        .await
        .expect("select_node");
    assert_eq!(
        selected.is_error,
        Some(false),
        "select_node failed: {:?}",
        selected.content
    );

    // A core-side failure surfaces as a protocol-level error.
    let select_missing = client
        .call_tool(
            CallToolRequestParams::new("select_node").with_arguments(
                json!({ "group": "proxy", "node": "missing-node" })
                    .as_object()
                    .expect("object")
                    .clone(),
            ),
        )
        .await;
    assert!(select_missing.is_err(), "missing node must error");

    let invalid = client
        .call_tool(
            CallToolRequestParams::new("switch_mode")
                .with_arguments(json!({ "mode": "nonsense" }).as_object().expect("object").clone()),
        )
        .await
        .expect("switch_mode invalid");
    assert_eq!(invalid.is_error, Some(true), "invalid mode must be rejected");

    client.cancel().await.expect("close client");
    server.stop().await;
}

#[tokio::test]
async fn wrong_token_cannot_initialize() {
    use rmcp::{
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let server = start(Arc::new(MockCore::default()), None, mock_config("secret"), None)
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("wrong");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    assert!(().serve(transport).await.is_err(), "wrong token must fail initialize");
    server.stop().await;
}

#[tokio::test]
async fn confirmation_gate_executes_once_and_rolls_back_unhealthy_writes() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let core = Arc::new(MockCore::default());
    let audit_dir = std::env::temp_dir().join(format!("mcp-gate-test-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&audit_dir).expect("mkdir");
    let audit_path = audit_dir.join("audit.jsonl");

    let server = start(
        core.clone(),
        Some(Arc::new(MockVerge {
            current: Mutex::new("sub-a".to_string()),
            modes: Mutex::new(Vec::new()),
            core_mode: None,
            log_level: Mutex::new("info".to_string()),
            system_proxy: Mutex::new(false),
            tun_mode: Mutex::new(false),
            mixed_port: Mutex::new(7897),
            profiles_store: Mutex::new(vec![
                ("sub-a".to_string(), "Airport A".to_string()),
                ("sub-b".to_string(), "Airport B".to_string()),
            ]),
            custom_rules: Mutex::new(Vec::new()),
        })),
        mock_config("secret"),
        Some(&audit_path),
    )
    .await
    .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    // 1. Destructive call registers a token and executes nothing.
    let pending = client
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections");
    assert_eq!(pending.is_error, Some(false));
    let text = format!("{:?}", pending.content);
    assert!(text.contains("confirmation_required"), "expected token: {text}");
    assert!(
        core.closed.lock().expect("closed").is_empty(),
        "must not execute before confirm"
    );

    // Extract the token from the JSON text payload.
    let payload_text = pending
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    let payload: Value = serde_json::from_str(&payload_text).expect("json payload");
    let token = payload["token"].as_str().expect("token in payload").to_string();

    // 2. Wrong token rejected; nothing executes.
    let wrong = client
        .call_tool(
            CallToolRequestParams::new("confirm_action")
                .with_arguments(json!({ "token": "nope" }).as_object().expect("object").clone()),
        )
        .await
        .expect("confirm wrong");
    assert_eq!(wrong.is_error, Some(true));
    assert!(core.closed.lock().expect("closed").is_empty());

    // 3. Correct token executes exactly once.
    let confirmed = client
        .call_tool(
            CallToolRequestParams::new("confirm_action")
                .with_arguments(json!({ "token": token }).as_object().expect("object").clone()),
        )
        .await
        .expect("confirm");
    assert_eq!(
        confirmed.is_error,
        Some(false),
        "confirm failed: {:?}",
        confirmed.content
    );
    assert_eq!(core.closed.lock().expect("closed").len(), 1);

    let replay = client
        .call_tool(
            CallToolRequestParams::new("confirm_action")
                .with_arguments(json!({ "token": token }).as_object().expect("object").clone()),
        )
        .await
        .expect("confirm replay");
    assert_eq!(replay.is_error, Some(true), "token must be single-use");
    assert_eq!(core.closed.lock().expect("closed").len(), 1, "must not execute twice");

    // 3b. The gate covers the other destructive ops too (restart_core here).
    let pending_restart = client
        .call_tool(CallToolRequestParams::new("restart_core"))
        .await
        .expect("restart_core");
    let restart_text = pending_restart
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    let restart_payload: Value = serde_json::from_str(&restart_text).expect("json payload");
    let restart_token = restart_payload["token"].as_str().expect("token").to_string();
    assert!(!core.closed.lock().expect("closed").contains(&"restart".to_string()));
    let confirmed_restart = client
        .call_tool(
            CallToolRequestParams::new("confirm_action")
                .with_arguments(json!({ "token": restart_token }).as_object().expect("object").clone()),
        )
        .await
        .expect("confirm restart");
    assert_eq!(confirmed_restart.is_error, Some(false));
    assert!(core.closed.lock().expect("closed").contains(&"restart".to_string()));

    // 4. Guarded write: health check failure triggers rollback.
    *core.fail_health_check.lock().expect("health") = true;
    let before = core.mode.lock().expect("mode").clone();
    let rolled = client
        .call_tool(
            CallToolRequestParams::new("switch_mode")
                .with_arguments(json!({ "mode": "direct" }).as_object().expect("object").clone()),
        )
        .await;
    assert!(rolled.is_err(), "unhealthy core must fail the write");
    *core.fail_health_check.lock().expect("health") = false;
    // The rollback re-applied the snapshot while health checks still failed,
    // so the patch went through; the observable invariant is that the tool
    // reported failure and the config still matches the pre-write snapshot
    // (rollback restores the captured mode).
    let after = core.mode.lock().expect("mode").clone();
    assert_eq!(before, after, "rollback must restore the previous mode");

    // 4b. App-level gated op: switch_profile goes through the same gate.
    let profiles = client
        .call_tool(CallToolRequestParams::new("list_profiles"))
        .await
        .expect("list_profiles");
    let profiles_text = profiles
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    assert!(profiles_text.contains("sub-a"), "profiles payload: {profiles_text}");

    let pending_switch = client
        .call_tool(
            CallToolRequestParams::new("switch_profile")
                .with_arguments(json!({ "uid": "sub-b" }).as_object().expect("object").clone()),
        )
        .await
        .expect("switch_profile");
    assert_eq!(pending_switch.is_error, Some(false));
    let switch_text = pending_switch
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    let switch_payload: Value = serde_json::from_str(&switch_text).expect("json payload");
    let switch_token = switch_payload["token"].as_str().expect("token").to_string();
    let confirmed_switch = client
        .call_tool(
            CallToolRequestParams::new("confirm_action")
                .with_arguments(json!({ "token": switch_token }).as_object().expect("object").clone()),
        )
        .await
        .expect("confirm switch");
    assert_eq!(
        confirmed_switch.is_error,
        Some(false),
        "switch confirm: {:?}",
        confirmed_switch.content
    );
    let switched_text = confirmed_switch
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    assert!(switched_text.contains("sub-b"), "switch outcome: {switched_text}");

    // 4c. Scene roundtrip: capture, list, gated apply, delete.
    let saved = client
        .call_tool(
            CallToolRequestParams::new("save_scene").with_arguments(
                json!({ "name": "it-scene", "description": "roundtrip" })
                    .as_object()
                    .expect("object")
                    .clone(),
            ),
        )
        .await
        .expect("save_scene");
    assert_eq!(saved.is_error, Some(false));
    let saved_text = saved
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    assert!(
        saved_text.contains("node-a"),
        "scene must capture the selector: {saved_text}"
    );

    let listed = client
        .call_tool(CallToolRequestParams::new("list_scenes"))
        .await
        .expect("list_scenes");
    let listed_text = listed
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    assert!(listed_text.contains("it-scene"), "list: {listed_text}");

    let pending_apply = client
        .call_tool(
            CallToolRequestParams::new("apply_scene")
                .with_arguments(json!({ "name": "it-scene" }).as_object().expect("object").clone()),
        )
        .await
        .expect("apply_scene");
    let apply_text = pending_apply
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    let apply_payload: Value = serde_json::from_str(&apply_text).expect("json payload");
    let apply_token = apply_payload["token"].as_str().expect("token").to_string();
    assert!(
        core.selected.lock().expect("selected").is_empty(),
        "apply must wait for confirmation"
    );
    let confirmed_apply = client
        .call_tool(
            CallToolRequestParams::new("confirm_action")
                .with_arguments(json!({ "token": apply_token }).as_object().expect("object").clone()),
        )
        .await
        .expect("confirm apply");
    assert_eq!(
        confirmed_apply.is_error,
        Some(false),
        "apply confirm: {:?}",
        confirmed_apply.content
    );
    assert!(
        core.selected
            .lock()
            .expect("selected")
            .contains(&("Proxy".to_string(), "node-a".to_string())),
        "apply must restore the captured selection"
    );

    let deleted = client
        .call_tool(
            CallToolRequestParams::new("delete_scene")
                .with_arguments(json!({ "name": "it-scene" }).as_object().expect("object").clone()),
        )
        .await
        .expect("delete_scene");
    let deleted_text = deleted
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    assert!(deleted_text.contains("true"), "delete: {deleted_text}");

    // 5. Audit log captured the whole flow.
    client.cancel().await.expect("close client");
    server.stop().await;
    let raw = std::fs::read_to_string(&audit_path).expect("audit log");
    assert!(raw.contains("close_all_connections"), "audit missing request: {raw}");
    assert!(raw.contains("confirm_action"), "audit missing confirm: {raw}");
    assert!(raw.contains("switch_mode"), "audit missing switch: {raw}");
    assert!(raw.contains("switch_profile"), "audit missing profile switch: {raw}");
    assert!(raw.contains("rolled_back"), "audit missing rollback: {raw}");
    assert!(!raw.contains("secret"), "audit must never contain the bearer token");
    std::fs::remove_dir_all(&audit_dir).ok();
}

#[tokio::test]
async fn oauth_full_flow() {
    let audit_dir = std::env::temp_dir().join(format!("mcp-oauth-test-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&audit_dir).expect("mkdir");
    let audit_path = audit_dir.join("audit.jsonl");
    let server = start(
        Arc::new(MockCore::default()),
        None,
        mock_config("static-token"),
        Some(&audit_path),
    )
    .await
    .expect("server starts");
    let base = format!("http://{}", server.addr);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");

    // Discovery metadata.
    let meta: Value = client
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .expect("metadata")
        .json()
        .await
        .expect("metadata json");
    assert_eq!(meta["token_endpoint"], format!("{base}/oauth/token"));

    // Dynamic client registration.
    let reg: Value = client
        .post(format!("{base}/oauth/register"))
        .json(&json!({ "redirect_uris": ["http://localhost:8765/callback"] }))
        .send()
        .await
        .expect("register")
        .json()
        .await
        .expect("register json");
    let client_id = reg["client_id"].as_str().expect("client_id").to_string();

    // Consent: GET the form first to obtain the single-use CSRF token.
    let page = client
        .get(format!("{base}/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2Flocalhost%3A8765%2Fcallback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&state=xyz"))
        .send()
        .await
        .expect("consent page")
        .text()
        .await
        .expect("consent html");
    let csrf = page
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("csrf token in consent page")
        .to_string();

    // Approval without the static token must be rejected.
    let no_token = client
        .post(format!("{base}/oauth/authorize"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "http://localhost:8765/callback"),
            ("response_type", "code"),
            ("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            ("code_challenge_method", "S256"),
            ("state", "xyz"),
            ("decision", "approve"),
            ("csrf", csrf.as_str()),
        ])
        .send()
        .await
        .expect("authorize without token");
    assert_eq!(no_token.status(), 400, "consent without static token must fail");

    // The spent CSRF token is single-use; fetch a fresh form.
    let page = client
        .get(format!("{base}/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2Flocalhost%3A8765%2Fcallback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&state=xyz"))
        .send()
        .await
        .expect("consent page 2")
        .text()
        .await
        .expect("consent html 2");
    let csrf = page
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("csrf token 2")
        .to_string();

    // Approval with a wrong token must be rejected.
    let wrong_token = client
        .post(format!("{base}/oauth/authorize"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "http://localhost:8765/callback"),
            ("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            ("state", "xyz"),
            ("decision", "approve"),
            ("csrf", csrf.as_str()),
            ("token", "not-the-token"),
        ])
        .send()
        .await
        .expect("authorize wrong token");
    assert_eq!(wrong_token.status(), 400, "wrong static token must fail");

    // Fresh CSRF, correct token: the RFC 7636 appendix-B verifier/challenge pair.
    let page = client
        .get(format!("{base}/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2Flocalhost%3A8765%2Fcallback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&state=xyz"))
        .send()
        .await
        .expect("consent page 3")
        .text()
        .await
        .expect("consent html 3");
    let csrf = page
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("csrf token 3")
        .to_string();
    let auth = client
        .post(format!("{base}/oauth/authorize"))
        .header("origin", &base)
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "http://localhost:8765/callback"),
            ("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            ("state", "xyz"),
            ("decision", "approve"),
            ("csrf", csrf.as_str()),
            ("token", "static-token"),
        ])
        .send()
        .await
        .expect("authorize");
    assert_eq!(auth.status(), 303);
    let location = auth
        .headers()
        .get("location")
        .expect("redirect")
        .to_str()
        .expect("header")
        .to_string();
    let code = location
        .split("code=")
        .nth(1)
        .and_then(|s| s.split('&').next())
        .expect("code in redirect")
        .to_string();
    assert!(location.contains("state=xyz"));

    // Token exchange.
    let tok: Value = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", "http://localhost:8765/callback"),
            ("code", code.as_str()),
            ("code_verifier", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        ])
        .send()
        .await
        .expect("token")
        .json()
        .await
        .expect("token json");
    let access = tok["access_token"].as_str().expect("access token").to_string();
    let refresh = tok["refresh_token"].as_str().expect("refresh token").to_string();
    assert_eq!(tok["expires_in"].as_u64(), Some(3600));

    // OAuth token unlocks the protected routes; garbage does not.
    let ok = client
        .get(format!("{base}/healthz"))
        .bearer_auth(&access)
        .send()
        .await
        .expect("healthz");
    assert_eq!(ok.status(), 200);
    let denied = client.get(format!("{base}/healthz")).send().await.expect("healthz");
    assert_eq!(denied.status(), 401);
    assert!(denied
        .headers()
        .get("www-authenticate")
        .expect("challenge header")
        .to_str()
        .expect("header")
        .contains("resource_metadata="));

    // Refresh rotates; the old refresh token is spent.
    let rotated: Value = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id.as_str()),
            ("refresh_token", refresh.as_str()),
        ])
        .send()
        .await
        .expect("refresh")
        .json()
        .await
        .expect("refresh json");
    assert!(rotated["access_token"].as_str().is_some());
    let spent = client
        .post(format!("{base}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id.as_str()),
            ("refresh_token", refresh.as_str()),
        ])
        .send()
        .await
        .expect("spent refresh");
    assert_eq!(spent.status(), 400);

    // Static token still works alongside OAuth.
    let static_ok = client
        .get(format!("{base}/healthz"))
        .bearer_auth("static-token")
        .send()
        .await
        .expect("healthz");
    assert_eq!(static_ok.status(), 200);

    server.stop().await;
    let _ = std::fs::remove_dir_all(&audit_dir);
}

#[tokio::test]
async fn switch_mode_uses_app_consistent_path() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let core = Arc::new(MockCore::default());
    *core.mode.lock().expect("mode lock") = "rule".to_string();
    let verge = Arc::new(MockVerge {
        current: Mutex::new("sub-a".to_string()),
        modes: Mutex::new(Vec::new()),
        core_mode: Some(Arc::clone(&core.mode)),
        log_level: Mutex::new("info".to_string()),
        system_proxy: Mutex::new(false),
        tun_mode: Mutex::new(false),
        mixed_port: Mutex::new(7897),
        profiles_store: Mutex::new(vec![
            ("sub-a".to_string(), "Airport A".to_string()),
            ("sub-b".to_string(), "Airport B".to_string()),
        ]),
        custom_rules: Mutex::new(Vec::new()),
    });
    let server = start(core, Some(verge.clone()), mock_config("secret"), None)
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let result = client
        .call_tool(
            CallToolRequestParams::new("switch_mode")
                .with_arguments(json!({ "mode": "global" }).as_object().expect("object").clone()),
        )
        .await
        .expect("switch_mode");
    assert_eq!(result.is_error, Some(false), "switch failed: {:?}", result.content);
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text");
    assert!(
        text.contains("\"persisted\":true") || text.contains("\"persisted\": true"),
        "app path not used: {text}"
    );
    assert_eq!(
        verge.modes.lock().expect("modes lock").as_slice(),
        &["global".to_string()],
        "verge.change_mode must be called exactly once"
    );
    server.stop().await;
}

#[tokio::test]
async fn switch_mode_rolls_back_via_app_when_core_unhealthy() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let core = Arc::new(MockCore::default());
    *core.mode.lock().expect("mode lock") = "rule".to_string();
    *core.fail_health_check.lock().expect("health lock") = true;
    let verge = Arc::new(MockVerge {
        current: Mutex::new("sub-a".to_string()),
        modes: Mutex::new(Vec::new()),
        core_mode: Some(Arc::clone(&core.mode)),
        log_level: Mutex::new("info".to_string()),
        system_proxy: Mutex::new(false),
        tun_mode: Mutex::new(false),
        mixed_port: Mutex::new(7897),
        profiles_store: Mutex::new(vec![
            ("sub-a".to_string(), "Airport A".to_string()),
            ("sub-b".to_string(), "Airport B".to_string()),
        ]),
        custom_rules: Mutex::new(Vec::new()),
    });
    let server = start(core, Some(verge.clone()), mock_config("secret"), None)
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let result = client
        .call_tool(
            CallToolRequestParams::new("switch_mode")
                .with_arguments(json!({ "mode": "global" }).as_object().expect("object").clone()),
        )
        .await;
    match &result {
        Err(e) => assert!(e.to_string().contains("health check failed"), "unexpected error: {e}"),
        Ok(r) => assert_eq!(r.is_error, Some(true), "must fail when core is unhealthy"),
    }
    assert_eq!(
        verge.modes.lock().expect("modes lock").as_slice(),
        &["global".to_string(), "rule".to_string()],
        "rollback must restore the previous mode through the app path"
    );
    server.stop().await;
}

#[tokio::test]
async fn register_rejects_dangerous_redirect_uris() {
    let server = start(Arc::new(MockCore::default()), None, mock_config("static-token"), None)
        .await
        .expect("server starts");
    let base = format!("http://{}", server.addr);
    let client = reqwest::Client::new();

    // Plain http on a public host is rejected.
    let bad = client
        .post(format!("{base}/oauth/register"))
        .json(&json!({ "redirect_uris": ["http://evil.example.com/callback"] }))
        .send()
        .await
        .expect("register bad");
    assert_eq!(bad.status(), 400);

    // https on any host and http on loopback are accepted.
    for uri in [
        "https://chatgpt.com/connector_platform_oauth_redirect",
        "http://localhost:8765/callback",
        "http://127.0.0.1:8765/callback",
    ] {
        let ok = client
            .post(format!("{base}/oauth/register"))
            .json(&json!({ "redirect_uris": [uri] }))
            .send()
            .await
            .expect("register ok");
        assert!(
            ok.status().is_success(),
            "{uri} should be accepted, got {}",
            ok.status()
        );
    }
    server.stop().await;
}

#[tokio::test]
async fn verge_write_tools_roundtrip() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let core = Arc::new(MockCore::default());
    let verge = Arc::new(MockVerge {
        current: Mutex::new("sub-a".to_string()),
        modes: Mutex::new(Vec::new()),
        core_mode: None,
        log_level: Mutex::new("info".to_string()),
        system_proxy: Mutex::new(false),
        tun_mode: Mutex::new(false),
        mixed_port: Mutex::new(7897),
        profiles_store: Mutex::new(vec![
            ("sub-a".to_string(), "Airport A".to_string()),
            ("sub-b".to_string(), "Airport B".to_string()),
        ]),
        custom_rules: Mutex::new(Vec::new()),
    });
    let server = start(core, Some(verge.clone()), mock_config("secret"), None)
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    async fn call(
        client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
        name: &'static str,
        args: Value,
    ) -> rmcp::model::CallToolResult {
        client
            .call_tool(CallToolRequestParams::new(name).with_arguments(args.as_object().expect("object").clone()))
            .await
            .expect("tool call failed")
    }

    fn text_of(result: &rmcp::model::CallToolResult) -> String {
        result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .unwrap_or_default()
    }

    fn token_of(result: &rmcp::model::CallToolResult) -> String {
        let payload: Value = serde_json::from_str(&text_of(result)).expect("json payload");
        payload["token"].as_str().expect("token in payload").to_string()
    }

    // Log level: direct write, persists through the app path.
    let bad = call(&client, "set_log_level", json!({ "level": "chatty" })).await;
    assert_eq!(bad.is_error, Some(true), "invalid level must be rejected");
    let good = call(&client, "set_log_level", json!({ "level": "debug" })).await;
    assert_eq!(good.is_error, Some(false), "set_log_level failed: {:?}", good.content);
    assert_eq!(*verge.log_level.lock().expect("log level"), "debug");

    // System proxy: gated, executes only after confirm.
    let pending = call(&client, "set_system_proxy", json!({ "enabled": true })).await;
    assert_eq!(pending.is_error, Some(false));
    assert!(text_of(&pending).contains("confirmation_required"));
    assert!(
        !*verge.system_proxy.lock().expect("sysproxy"),
        "must not execute before confirm"
    );
    let token = token_of(&pending);
    let confirmed = call(&client, "confirm_action", json!({ "token": token })).await;
    assert_eq!(
        confirmed.is_error,
        Some(false),
        "confirm failed: {:?}",
        confirmed.content
    );
    assert!(*verge.system_proxy.lock().expect("sysproxy"));

    // TUN + mixed port: same gated path.
    let pending = call(&client, "set_tun_mode", json!({ "enabled": true })).await;
    let token = token_of(&pending);
    call(&client, "confirm_action", json!({ "token": token })).await;
    assert!(*verge.tun_mode.lock().expect("tun"));
    let pending = call(&client, "set_mixed_port", json!({ "port": 7890 })).await;
    let token = token_of(&pending);
    call(&client, "confirm_action", json!({ "token": token })).await;
    assert_eq!(*verge.mixed_port.lock().expect("port"), 7890);

    // Profile management: import URL validation, create, delete.
    let bad = call(&client, "import_profile", json!({ "url": "ftp://nope" })).await;
    assert_eq!(bad.is_error, Some(true), "non-http url must be rejected");
    let pending = call(
        &client,
        "import_profile",
        json!({ "url": "https://example.com/sub", "name": "New Sub" }),
    )
    .await;
    let token = token_of(&pending);
    let confirmed = call(&client, "confirm_action", json!({ "token": token })).await;
    assert_eq!(
        confirmed.is_error,
        Some(false),
        "import failed: {:?}",
        confirmed.content
    );

    let pending = call(
        &client,
        "create_profile",
        json!({ "name": "Local", "content": "proxies: []" }),
    )
    .await;
    let token = token_of(&pending);
    let confirmed = call(&client, "confirm_action", json!({ "token": token })).await;
    assert_eq!(
        confirmed.is_error,
        Some(false),
        "create failed: {:?}",
        confirmed.content
    );

    let pending = call(&client, "delete_profile", json!({ "uid": "sub-b" })).await;
    let token = token_of(&pending);
    let confirmed = call(&client, "confirm_action", json!({ "token": token })).await;
    assert_eq!(
        confirmed.is_error,
        Some(false),
        "delete failed: {:?}",
        confirmed.content
    );
    assert!(
        !verge
            .profiles_store
            .lock()
            .expect("profiles")
            .iter()
            .any(|(id, _)| id == "sub-b"),
        "sub-b must be deleted"
    );

    // Custom rules: validation, add, list, delete.
    let bad = call(&client, "add_custom_rule", json!({ "rule": "NOTAREALTYPE,x,y" })).await;
    assert_eq!(bad.is_error, Some(true), "unknown rule type must be rejected");
    let bad = call(&client, "add_custom_rule", json!({ "rule": "DOMAIN-SUFFIX" })).await;
    assert_eq!(bad.is_error, Some(true), "rule without a value must be rejected");

    let pending = call(
        &client,
        "add_custom_rule",
        json!({ "rule": "DOMAIN-SUFFIX,example.com,DIRECT", "position": "first" }),
    )
    .await;
    let token = token_of(&pending);
    let confirmed = call(&client, "confirm_action", json!({ "token": token })).await;
    assert_eq!(
        confirmed.is_error,
        Some(false),
        "add rule failed: {:?}",
        confirmed.content
    );

    let listed = call(&client, "list_custom_rules", json!({})).await;
    assert_eq!(listed.is_error, Some(false));
    assert!(
        text_of(&listed).contains("DOMAIN-SUFFIX,example.com,DIRECT"),
        "list must show the new rule: {:?}",
        listed.content
    );

    let pending = call(
        &client,
        "delete_custom_rule",
        json!({ "rule": "DOMAIN-SUFFIX,example.com,DIRECT" }),
    )
    .await;
    let token = token_of(&pending);
    let confirmed = call(&client, "confirm_action", json!({ "token": token })).await;
    assert_eq!(
        confirmed.is_error,
        Some(false),
        "delete rule failed: {:?}",
        confirmed.content
    );
    assert!(verge.custom_rules.lock().expect("rules").is_empty());

    server.stop().await;
}

#[tokio::test]
async fn read_only_rejects_every_write_tool() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let verge = Arc::new(MockVerge {
        current: Mutex::new("sub-a".to_string()),
        modes: Mutex::new(Vec::new()),
        core_mode: None,
        log_level: Mutex::new("info".to_string()),
        system_proxy: Mutex::new(false),
        tun_mode: Mutex::new(false),
        mixed_port: Mutex::new(7897),
        profiles_store: Mutex::new(vec![("sub-a".to_string(), "Airport A".to_string())]),
        custom_rules: Mutex::new(Vec::new()),
    });
    let mut config = mock_config("secret");
    config.read_only = true;
    let server = start(Arc::new(MockCore::default()), Some(verge), config, None)
        .await
        .expect("start");

    let transport_config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), transport_config);
    let client = ().serve(transport).await.expect("mcp handshake");

    // Every tool that mutates state or makes the core fetch a URL must be
    // rejected in read-only mode.
    let write_calls: Vec<(&str, Value)> = vec![
        ("switch_mode", json!({ "mode": "global" })),
        ("select_node", json!({ "group": "Proxy", "node": "node-a" })),
        ("set_log_level", json!({ "level": "info" })),
        ("delete_scene", json!({ "name": "s" })),
        ("save_scene", json!({ "name": "s", "description": "d" })),
        ("apply_scene", json!({ "name": "s" })),
        ("update_proxy_provider", json!({ "name": "p" })),
        ("healthcheck_proxy_provider", json!({ "name": "p" })),
        ("update_rule_provider", json!({ "name": "r" })),
        ("update_geo", json!({})),
        ("close_all_connections", json!({})),
        ("close_connection", json!({ "id": "c" })),
        ("flush_fakeip_cache", json!({})),
        ("flush_dns_cache", json!({})),
        ("restart_core", json!({})),
        ("refresh_profile", json!({ "uid": "u" })),
        ("switch_profile", json!({ "uid": "u" })),
        ("set_system_proxy", json!({ "enabled": true })),
        ("set_tun_mode", json!({ "enabled": true })),
        ("set_mixed_port", json!({ "port": 7890 })),
        ("import_profile", json!({ "url": "https://example.com/sub" })),
        ("create_profile", json!({ "name": "n" })),
        ("delete_profile", json!({ "uid": "u" })),
        ("add_custom_rule", json!({ "rule": "DOMAIN,x.com,DIRECT" })),
        ("delete_custom_rule", json!({ "rule": "DOMAIN,x.com,DIRECT" })),
        // Not a write, but it makes the core fetch an arbitrary URL.
        ("test_group_delay", json!({ "group": "Proxy" })),
        // Defense in depth: tokens are never minted under read-only, but the
        // execute/cancel paths are gated too.
        ("confirm_action", json!({ "token": "bogus" })),
        ("cancel_action", json!({ "token": "bogus" })),
    ];
    for (tool, args) in write_calls {
        let result = client
            .call_tool(CallToolRequestParams::new(tool).with_arguments(args.as_object().expect("object").clone()))
            .await;
        assert!(result.is_ok(), "{tool} call failed: {:?}", result.err());
        let result = result.expect("checked above");
        // Assert on the structured error flag, not the message wording.
        assert_eq!(
            result.is_error,
            Some(true),
            "{tool} was not rejected in read-only mode: {:?}",
            result.content
        );
    }

    // Query tools still work.
    let version = client
        .call_tool(CallToolRequestParams::new("get_version"))
        .await
        .expect("get_version");
    assert!(
        format!("{:?}", version.content).contains("v1.19.0-mock"),
        "query tools must stay available in read-only mode"
    );

    server.stop().await;
}

#[tokio::test]
async fn mcp_rejects_foreign_origin() {
    let server = start(Arc::new(MockCore::default()), None, mock_config("good-token"), None)
        .await
        .expect("start");
    let url = format!("http://{}/mcp", server.addr);
    let client = reqwest::Client::new();

    // A browser-grade cross-site POST is refused before auth (DNS rebinding).
    let foreign = client
        .post(&url)
        .bearer_auth("good-token")
        .header("origin", "https://evil.example.com")
        .header("host", format!("{}", server.addr))
        .send()
        .await
        .expect("foreign origin");
    assert_eq!(foreign.status(), 403);

    // Loopback origins and no origin at all still reach the bearer check.
    let loopback = client
        .post(&url)
        .bearer_auth("good-token")
        .header("origin", format!("http://{}", server.addr))
        .send()
        .await
        .expect("loopback origin");
    assert_ne!(loopback.status(), 403);
    let no_origin = client
        .post(&url)
        .bearer_auth("good-token")
        .send()
        .await
        .expect("no origin");
    assert_ne!(no_origin.status(), 403);

    server.stop().await;
}

#[tokio::test]
async fn consent_origin_accepts_tunnel_and_rejects_foreign() {
    // The tunnel domain must be in allowed_hosts to pass the Host guard.
    let mut config = mock_config("static-token");
    config.allowed_hosts = vec!["abc.trycloudflare.com".to_string()];
    let server = start(Arc::new(MockCore::default()), None, config, None)
        .await
        .expect("start");
    let base = format!("http://{}", server.addr);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");

    let form: [(&str, &str); 8] = [
        ("client_id", "unknown"),
        ("redirect_uri", "http://localhost:8765/callback"),
        ("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
        ("state", "xyz"),
        ("decision", "approve"),
        ("csrf", "bogus"),
        ("token", "static-token"),
        ("scope", ""),
    ];

    // Foreign origin: rejected as cross-origin no matter the Host headers.
    let foreign = client
        .post(format!("{base}/oauth/authorize"))
        .header("origin", "https://evil.example.com")
        .header("host", "abc.trycloudflare.com")
        .header("x-forwarded-proto", "https")
        .form(&form)
        .send()
        .await
        .expect("foreign origin");
    let body = foreign.text().await.expect("body");
    assert!(
        body.contains("cross-origin consent is not allowed"),
        "foreign origin must fail: {body}"
    );

    // Tunnel origin matching Host + X-Forwarded-Proto passes the origin gate
    // (and only then hits the CSRF check, proving the gate accepted it).
    let tunnel = client
        .post(format!("{base}/oauth/authorize"))
        .header("origin", "https://abc.trycloudflare.com")
        .header("host", "abc.trycloudflare.com")
        .header("x-forwarded-proto", "https")
        .form(&form)
        .send()
        .await
        .expect("tunnel origin");
    let body = tunnel.text().await.expect("body");
    assert!(
        body.contains("invalid or expired csrf token"),
        "tunnel origin must pass the origin gate: {body}"
    );

    server.stop().await;
}

#[tokio::test]
async fn tools_carry_annotation_hints() {
    use rmcp::{
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let server = start(Arc::new(MockCore::default()), None, mock_config("secret"), None)
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let tools = client.list_all_tools().await.expect("list tools");
    assert_eq!(tools.len(), 50, "every registered tool is listed");

    let hint = |name: &str| {
        tools
            .iter()
            .find(|t| t.name == name)
            .expect("tool must be listed")
            .annotations
            .clone()
            .expect("tool must carry annotations")
    };
    let get_version = hint("get_version");
    assert_eq!(get_version.read_only_hint, Some(true));
    assert_eq!(get_version.destructive_hint, Some(false));
    let confirm = hint("confirm_action");
    assert_eq!(confirm.read_only_hint, Some(false));
    assert_eq!(confirm.destructive_hint, Some(true));
    assert_eq!(confirm.idempotent_hint, Some(false));
    let close_all = hint("close_all_connections");
    assert_eq!(close_all.destructive_hint, Some(true));
    let import = hint("import_profile");
    assert_eq!(import.open_world_hint, Some(true));
    assert_eq!(import.idempotent_hint, Some(false));
    let select_node = hint("select_node");
    assert_eq!(select_node.destructive_hint, Some(false));
    assert_eq!(select_node.idempotent_hint, Some(true));

    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn confirmation_token_stays_on_its_session() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let core = Arc::new(MockCore::default());
    let server = start(core.clone(), None, mock_config("secret"), None)
        .await
        .expect("start");
    let uri = format!("http://{}/mcp", server.addr);
    let connect = || async {
        let config = StreamableHttpClientTransportConfig::with_uri(uri.clone()).auth_header("secret");
        let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
        ().serve(transport).await.expect("mcp handshake")
    };
    let client_a = connect().await;
    let client_b = connect().await;

    // Session A registers a pending destructive action.
    let pending = client_a
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections");
    let payload_text = pending
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    let payload: Value = serde_json::from_str(&payload_text).expect("json payload");
    let token = payload["token"].as_str().expect("token in payload").to_string();

    // Session B knows the token but cannot spend it, and the probe does not
    // consume it.
    let stolen = client_b
        .call_tool(
            CallToolRequestParams::new("confirm_action")
                .with_arguments(json!({ "token": token }).as_object().expect("object").clone()),
        )
        .await
        .expect("confirm from B");
    assert_eq!(stolen.is_error, Some(true));
    assert!(
        format!("{:?}", stolen.content).contains("different session"),
        "session B must be refused: {:?}",
        stolen.content
    );
    assert!(core.closed.lock().expect("closed").is_empty(), "nothing executed");

    // Session A still can, exactly once.
    let confirmed = client_a
        .call_tool(
            CallToolRequestParams::new("confirm_action")
                .with_arguments(json!({ "token": token }).as_object().expect("object").clone()),
        )
        .await
        .expect("confirm from A");
    assert_eq!(confirmed.is_error, Some(false));
    assert_eq!(core.closed.lock().expect("closed").len(), 1, "executed once");

    client_a.cancel().await.expect("cancel a");
    client_b.cancel().await.expect("cancel b");
    server.stop().await;
}

#[tokio::test]
async fn audit_log_records_caller_and_session() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let audit_dir = std::env::temp_dir().join(format!("mcp-audit-caller-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&audit_dir).expect("mkdir");
    let audit_path = audit_dir.join("audit.jsonl");

    let server = start(
        Arc::new(MockCore::default()),
        None,
        mock_config("secret"),
        Some(&audit_path),
    )
    .await
    .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let version = client
        .call_tool(CallToolRequestParams::new("get_version"))
        .await
        .expect("get_version");
    assert_eq!(version.is_error, Some(false));
    client.cancel().await.expect("cancel");
    server.stop().await;

    let raw = std::fs::read_to_string(&audit_path).expect("audit log");
    let line = raw.lines().next().expect("at least one entry");
    let entry: Value = serde_json::from_str(line).expect("json entry");
    assert_eq!(entry["tool"], "get_version");
    assert_eq!(entry["caller"], "static-token", "caller attributed: {line}");
    assert!(
        entry["session"].as_str().is_some_and(|s| !s.is_empty()),
        "session recorded: {line}"
    );
    std::fs::remove_dir_all(&audit_dir).ok();
}

#[tokio::test]
async fn diagnose_domain_matches_rule_and_policy() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let server = start(Arc::new(MockCore::default()), None, mock_config("secret"), None)
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let result = client
        .call_tool(
            CallToolRequestParams::new("diagnose_domain").with_arguments(
                json!({ "domain": "https://www.google.com/search" })
                    .as_object()
                    .expect("object")
                    .clone(),
            ),
        )
        .await
        .expect("diagnose_domain");
    assert_eq!(result.is_error, Some(false), "diagnose failed: {:?}", result.content);
    let text = format!("{:?}", result.content);
    assert!(text.contains("google.com"), "missing rule payload: {text}");
    assert!(text.contains("node-a"), "missing resolved endpoint: {text}");
    assert!(text.contains("conn-1"), "missing live connection: {text}");

    // A domain that hits an undecidable rule (GeoIP) first stops the walk:
    // the verdict is undecidable, not a guessed fallthrough to MATCH.
    let plain = client
        .call_tool(
            CallToolRequestParams::new("diagnose_domain").with_arguments(
                json!({ "domain": "nothing.invalid" })
                    .as_object()
                    .expect("object")
                    .clone(),
            ),
        )
        .await
        .expect("diagnose_domain miss");
    let text = format!("{:?}", plain.content);
    assert!(text.contains("undecidable"), "expected undecidable verdict: {text}");
    assert!(text.contains("GeoIP"), "expected the blocking rule named: {text}");
    assert!(
        !text.contains("String(\"matched\")"),
        "must not claim a rule match: {text}"
    );

    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn smart_select_picks_fastest_living_node() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let core = Arc::new(MockCore::default());
    let server = start(core.clone(), None, mock_config("secret"), None)
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let result = client
        .call_tool(
            CallToolRequestParams::new("smart_select")
                .with_arguments(json!({ "group": "Proxy" }).as_object().expect("object").clone()),
        )
        .await
        .expect("smart_select");
    assert_eq!(
        result.is_error,
        Some(false),
        "smart_select failed: {:?}",
        result.content
    );
    let text = format!("{:?}", result.content);
    assert!(text.contains("node-b"), "expected fastest node: {text}");
    assert!(text.contains("42"), "expected delay: {text}");
    assert_eq!(
        core.selected.lock().expect("selected lock").last(),
        Some(&("Proxy".to_string(), "node-b".to_string())),
        "group should have been switched to node-b"
    );

    // Keyword filter that matches nothing must fail without switching.
    let filtered = client
        .call_tool(
            CallToolRequestParams::new("smart_select").with_arguments(
                json!({ "group": "Proxy", "filter": "zz-nope" })
                    .as_object()
                    .expect("object")
                    .clone(),
            ),
        )
        .await
        .expect("smart_select filter");
    assert_eq!(filtered.is_error, Some(true), "empty filter result must error");

    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn undo_last_change_reverts_and_rejects_empty_slot() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let core = Arc::new(MockCore::default());
    let server = start(core.clone(), None, mock_config("secret"), None)
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    // Empty undo slot is a clean rejection, not an error.
    let empty = client
        .call_tool(CallToolRequestParams::new("undo_last_change"))
        .await
        .expect("undo empty");
    assert_eq!(empty.is_error, Some(true), "empty undo slot must be rejected");

    client
        .call_tool(
            CallToolRequestParams::new("switch_mode")
                .with_arguments(json!({ "mode": "global" }).as_object().expect("object").clone()),
        )
        .await
        .expect("switch_mode");

    let undone = client
        .call_tool(CallToolRequestParams::new("undo_last_change"))
        .await
        .expect("undo");
    assert_eq!(undone.is_error, Some(false), "undo failed: {:?}", undone.content);
    let text = format!("{:?}", undone.content);
    assert!(
        text.contains("mode to rule"),
        "undo description should name the change: {text}"
    );
    assert_eq!(
        core.mode.lock().expect("mode lock").as_str(),
        "rule",
        "mode should revert to the previous value"
    );

    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn disabled_tool_groups_reject_mapped_tools() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let mut config = mock_config("secret");
    config.disabled_tool_groups = vec!["destructive".to_string()];
    let server = start(Arc::new(MockCore::default()), None, config, None)
        .await
        .expect("start");
    let http_config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), http_config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let blocked = client
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections call");
    assert_eq!(blocked.is_error, Some(true), "destructive tool must be rejected");
    let text = format!("{:?}", blocked.content);
    assert!(text.contains("disabled"), "rejection should name the cause: {text}");

    // A read-only tool is not in the destructive group and still works.
    let allowed = client
        .call_tool(CallToolRequestParams::new("get_version"))
        .await
        .expect("get_version");
    assert_eq!(allowed.is_error, Some(false), "query tool must stay available");

    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn list_profiles_enriches_subscription_info() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let server = start(
        Arc::new(MockCore::default()),
        Some(Arc::new(MockVerge {
            current: Mutex::new("sub-a".to_string()),
            modes: Mutex::new(Vec::new()),
            core_mode: None,
            log_level: Mutex::new("info".to_string()),
            system_proxy: Mutex::new(false),
            tun_mode: Mutex::new(false),
            mixed_port: Mutex::new(7897),
            profiles_store: Mutex::new(Vec::new()),
            custom_rules: Mutex::new(Vec::new()),
        })),
        mock_config("secret"),
        None,
    )
    .await
    .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let profiles = client
        .call_tool(CallToolRequestParams::new("list_profiles"))
        .await
        .expect("list_profiles");
    let text = profiles
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    // sub-a: 400/1000 used, 600 remaining, expires 2033.
    assert!(text.contains("\"used_bytes\":400"), "missing used_bytes: {text}");
    assert!(text.contains("\"remaining_bytes\":600"), "missing remaining: {text}");
    assert!(text.contains("\"used_percent\":40"), "missing percent: {text}");
    // sub-b is fully used and long expired.
    assert!(text.contains("\"expired\":true"), "missing expired flag: {text}");
    assert!(
        text.contains("\"low_traffic\":true"),
        "missing low_traffic flag: {text}"
    );

    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn get_server_status_reports_health_and_sessions() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let server = start(Arc::new(MockCore::default()), None, mock_config("secret"), None)
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let status = client
        .call_tool(CallToolRequestParams::new("get_server_status"))
        .await
        .expect("get_server_status");
    assert_eq!(status.is_error, Some(false), "status failed: {:?}", status.content);
    let payload_text = status
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    let payload: Value = serde_json::from_str(&payload_text).expect("json payload");
    assert_eq!(
        payload["core_reachable"],
        json!(true),
        "core should be reachable: {payload_text}"
    );
    assert_eq!(
        payload["active_sessions_15min"],
        json!(1),
        "own session should count: {payload_text}"
    );
    assert!(payload["uptime_secs"].is_number(), "missing uptime: {payload_text}");

    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn oauth_client_management_lists_and_revokes() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    // Register a client directly against the OAuth endpoints, then manage it
    // through the MCP tools.
    let server = start(Arc::new(MockCore::default()), None, mock_config("secret"), None)
        .await
        .expect("start");
    let http = reqwest::Client::new();
    let registered = http
        .post(format!("http://{}/oauth/register", server.addr))
        .json(&json!({
            "client_name": "test-client",
            "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_consent"]
        }))
        .send()
        .await
        .expect("register");
    assert!(
        registered.status().is_success(),
        "register failed: {}",
        registered.status()
    );
    let body: Value = registered.json().await.expect("register json");
    let client_id = body
        .get("client_id")
        .and_then(Value::as_str)
        .expect("client_id")
        .to_string();

    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let listed = client
        .call_tool(CallToolRequestParams::new("list_oauth_clients"))
        .await
        .expect("list_oauth_clients");
    let text = format!("{:?}", listed.content);
    assert!(text.contains("test-client"), "registered client missing: {text}");

    // Revoke is confirm-gated: first call returns a token, second executes.
    let pending = client
        .call_tool(
            CallToolRequestParams::new("revoke_oauth_client")
                .with_arguments(json!({ "client_id": client_id }).as_object().expect("object").clone()),
        )
        .await
        .expect("revoke request");
    let payload_text = pending
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    let payload: Value = serde_json::from_str(&payload_text).expect("json payload");
    assert_eq!(
        payload["confirmation_required"],
        json!(true),
        "expected gate: {payload_text}"
    );
    let token = payload["token"].as_str().expect("token in payload").to_string();

    let executed = client
        .call_tool(
            CallToolRequestParams::new("confirm_action")
                .with_arguments(json!({ "token": token }).as_object().expect("object").clone()),
        )
        .await
        .expect("confirm_action");
    assert_eq!(executed.is_error, Some(false), "revoke failed: {:?}", executed.content);

    let after = client
        .call_tool(CallToolRequestParams::new("list_oauth_clients"))
        .await
        .expect("list after revoke");
    let text = format!("{:?}", after.content);
    assert!(!text.contains("test-client"), "client should be gone: {text}");

    client.cancel().await.expect("cancel");
    server.stop().await;
}

/// Test client that advertises elicitation and approves (or declines) every
/// confirmation dialog, for the in-band destructive-action confirm path.
#[derive(Clone)]
struct ElicitClient {
    approve: bool,
}

impl rmcp::ClientHandler for ElicitClient {
    fn get_info(&self) -> rmcp::model::ClientConfig {
        rmcp::model::ClientConfig::new(
            rmcp::model::ClientCapabilities::builder().enable_elicitation().build(),
            rmcp::model::Implementation::new("elicit-test-client", "1.0.0"),
        )
    }

    fn create_elicitation(
        &self,
        _request: rmcp::model::ElicitRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleClient>,
    ) -> impl std::future::Future<Output = Result<rmcp::model::ElicitResult, rmcp::ErrorData>> + Send + '_ {
        let approve = self.approve;
        async move {
            if approve {
                Ok(rmcp::model::ElicitResult::new(rmcp::model::ElicitationAction::Accept)
                    .with_content(json!({ "confirm": true })))
            } else {
                Ok(rmcp::model::ElicitResult::new(rmcp::model::ElicitationAction::Decline))
            }
        }
    }
}

#[tokio::test]
async fn elicitation_confirm_executes_and_decline_rejects() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let connect = |addr: std::net::SocketAddr, approve: bool| async move {
        let config = StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp")).auth_header("secret");
        let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
        ElicitClient { approve }.serve(transport).await.expect("mcp handshake")
    };

    // Approve path: the destructive action executes with no token round-trip.
    let core = Arc::new(MockCore::default());
    let server = start(core.clone(), None, mock_config("secret"), None)
        .await
        .expect("start");
    let client = connect(server.addr, true).await;
    let result = client
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections");
    assert_eq!(
        result.is_error,
        Some(false),
        "approve path failed: {:?}",
        result.content
    );
    let text = format!("{:?}", result.content);
    assert!(text.contains("elicitation"), "expected elicitation marker: {text}");
    assert_eq!(
        core.closed.lock().expect("closed lock").as_slice(),
        &["*".to_string()],
        "action should have executed on accept"
    );
    client.cancel().await.expect("cancel");
    server.stop().await;

    // Decline path: rejected, nothing executes, no token offered.
    let core = Arc::new(MockCore::default());
    let server = start(core.clone(), None, mock_config("secret"), None)
        .await
        .expect("start");
    let client = connect(server.addr, false).await;
    let result = client
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections");
    assert_eq!(result.is_error, Some(true), "decline must reject the call");
    let text = format!("{:?}", result.content);
    assert!(text.contains("declined"), "expected decline reason: {text}");
    assert!(
        core.closed.lock().expect("closed lock").is_empty(),
        "nothing may execute after a decline"
    );
    client.cancel().await.expect("cancel");
    server.stop().await;
}

/// Test client that advertises elicitation but never answers the dialog,
/// for the unanswered-dialog fail-closed path.
#[derive(Clone)]
struct ElicitPendingClient;

impl rmcp::ClientHandler for ElicitPendingClient {
    fn get_info(&self) -> rmcp::model::ClientConfig {
        rmcp::model::ClientConfig::new(
            rmcp::model::ClientCapabilities::builder().enable_elicitation().build(),
            rmcp::model::Implementation::new("elicit-pending-client", "1.0.0"),
        )
    }

    fn create_elicitation(
        &self,
        _request: rmcp::model::ElicitRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleClient>,
    ) -> impl std::future::Future<Output = Result<rmcp::model::ElicitResult, rmcp::ErrorData>> + Send + '_ {
        std::future::pending::<Result<rmcp::model::ElicitResult, rmcp::ErrorData>>()
    }
}

#[tokio::test]
async fn elicitation_timeout_rejects_without_token() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let core = Arc::new(MockCore::default());
    let mut config = mock_config("secret");
    config.elicitation_timeout_secs = 1;
    let server = start(core.clone(), None, config, None).await.expect("start");
    let transport_config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), transport_config);
    let client = ElicitPendingClient.serve(transport).await.expect("mcp handshake");

    let result = client
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections");
    assert_eq!(result.is_error, Some(true), "unanswered dialog must reject the call");
    let text = format!("{:?}", result.content);
    assert!(text.contains("no answer"), "expected unanswered-dialog reason: {text}");
    assert!(
        !text.contains("confirmation_required"),
        "no token may be issued on timeout: {text}"
    );
    assert!(
        core.closed.lock().expect("closed lock").is_empty(),
        "nothing may execute when the dialog is unanswered"
    );
    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn require_human_confirmation_refuses_token_fallback() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    // A client without elicitation support (plain handler) on a server that
    // requires in-band human confirmation: refused, no token issued.
    let core = Arc::new(MockCore::default());
    let mut config = mock_config("secret");
    config.require_human_confirmation = true;
    let server = start(core.clone(), None, config, None).await.expect("start");
    let transport_config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), transport_config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let result = client
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections");
    assert_eq!(result.is_error, Some(true), "must refuse without in-band confirmation");
    let text = format!("{:?}", result.content);
    assert!(
        text.contains("require_human_confirmation"),
        "expected the reason named: {text}"
    );
    assert!(
        !text.contains("confirmation_required"),
        "no token may be issued: {text}"
    );
    assert!(
        core.closed.lock().expect("closed lock").is_empty(),
        "nothing may execute without in-band confirmation"
    );
    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn undo_is_per_session_and_checks_current_value() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let core = Arc::new(MockCore::default());
    let server = start(core.clone(), None, mock_config("secret"), None)
        .await
        .expect("start");
    let connect = || async {
        let transport_config =
            StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
        let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), transport_config);
        ().serve(transport).await.expect("mcp handshake")
    };
    let client_a = connect().await;
    let client_b = connect().await;

    async fn switch(
        client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
        mode: &str,
    ) -> rmcp::model::CallToolResult {
        client
            .call_tool(
                rmcp::model::CallToolRequestParams::new("switch_mode")
                    .with_arguments(json!({ "mode": mode }).as_object().expect("object").clone()),
            )
            .await
            .expect("switch_mode")
    }
    switch(&client_a, "global").await;
    let undo_b = client_b
        .call_tool(CallToolRequestParams::new("undo_last_change"))
        .await
        .expect("undo b");
    assert_eq!(undo_b.is_error, Some(true), "client B must not undo client A's change");

    // Client B changes the mode after A: A's undo now refuses to clobber it.
    switch(&client_b, "direct").await;
    let undo_a = client_a
        .call_tool(CallToolRequestParams::new("undo_last_change"))
        .await
        .expect("undo a");
    assert_eq!(
        undo_a.is_error,
        Some(true),
        "undo must refuse when the value changed since"
    );
    let text = format!("{:?}", undo_a.content);
    assert!(
        text.contains("something else changed it"),
        "expected the refusal reason: {text}"
    );
    assert_eq!(
        core.mode.lock().expect("mode lock").as_str(),
        "direct",
        "client B's change must stay untouched"
    );

    // Client B's own undo still works: direct -> global.
    let undo_b = client_b
        .call_tool(CallToolRequestParams::new("undo_last_change"))
        .await
        .expect("undo b2");
    assert_eq!(
        undo_b.is_error,
        Some(false),
        "client B undo failed: {:?}",
        undo_b.content
    );
    assert_eq!(core.mode.lock().expect("mode lock").as_str(), "global");

    client_a.cancel().await.expect("cancel a");
    client_b.cancel().await.expect("cancel b");
    server.stop().await;
}

#[tokio::test]
async fn host_guard_rejects_foreign_hosts() {
    // A DNS-rebinding page sends its own domain as Host: 403 before auth.
    let server = start(Arc::new(MockCore::default()), None, mock_config("secret"), None)
        .await
        .expect("start");
    let http = reqwest::Client::new();
    let url = format!("http://{}/healthz", server.addr);
    let rejected = http
        .get(&url)
        .header("authorization", "Bearer secret")
        .header("host", "attacker.example.com")
        .send()
        .await
        .expect("request");
    assert_eq!(rejected.status(), 403, "foreign Host must be rejected");
    let ok = http
        .get(&url)
        .header("authorization", "Bearer secret")
        .send()
        .await
        .expect("request");
    assert_eq!(ok.status(), 200, "loopback Host must pass");
    server.stop().await;

    // A configured tunnel domain in allowed_hosts passes the guard.
    let mut config = mock_config("secret");
    config.allowed_hosts = vec!["tunnel.example.com".to_string()];
    let server = start(Arc::new(MockCore::default()), None, config, None)
        .await
        .expect("start");
    let url = format!("http://{}/healthz", server.addr);
    let tunneled = http
        .get(&url)
        .header("authorization", "Bearer secret")
        .header("host", "tunnel.example.com")
        .send()
        .await
        .expect("request");
    assert_eq!(tunneled.status(), 200, "allowed_hosts entry must pass");
    server.stop().await;
}

#[tokio::test]
async fn destructive_annotations_match_gating() {
    use rmcp::{
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    // Every tool that executes through the confirmation gate, plus
    // confirm_action which runs them. Keep in sync with gated() call sites;
    // this test fails when a tool's destructive_hint and its gating drift.
    const DESTRUCTIVE: &[&str] = &[
        "add_custom_rule",
        "apply_scene",
        "close_all_connections",
        "close_connection",
        "confirm_action",
        "create_profile",
        "delete_custom_rule",
        "delete_profile",
        "delete_scene",
        "flush_dns_cache",
        "flush_fakeip_cache",
        "import_profile",
        "refresh_profile",
        "restart_core",
        "revoke_oauth_client",
        "set_mixed_port",
        "set_system_proxy",
        "set_tun_mode",
        "switch_profile",
    ];

    let server = start(Arc::new(MockCore::default()), None, mock_config("secret"), None)
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    let client = ().serve(transport).await.expect("mcp handshake");

    let tools = client.list_tools(Default::default()).await.expect("list_tools");
    assert_eq!(tools.tools.len(), 50, "tool count changed; update this test");
    for tool in &tools.tools {
        let hint = tool
            .annotations
            .as_ref()
            .and_then(|a| a.destructive_hint)
            .unwrap_or(false);
        let gated = DESTRUCTIVE.contains(&tool.name.as_ref());
        assert_eq!(
            hint, gated,
            "tool {}: destructive_hint={hint} but gated={gated}",
            tool.name
        );
    }

    client.cancel().await.expect("cancel");
    server.stop().await;
}

// ---- Native human-confirmation dialog (HumanConfirmer) ----

use clash_verge_mcp::{start_with_confirmer, ConfirmOutcome, HumanConfirmRequest, HumanConfirmer};

#[derive(Default)]
struct MockConfirmer {
    outcome: std::sync::Mutex<Option<ConfirmOutcome>>,
    seen: std::sync::Mutex<Vec<HumanConfirmRequest>>,
    cancelled: std::sync::Mutex<Vec<String>>,
    /// When set, confirm() blocks until this flag is released (queue tests).
    gate: std::sync::Arc<std::sync::atomic::AtomicBool>,
    delay: std::time::Duration,
}

#[async_trait::async_trait]
impl HumanConfirmer for MockConfirmer {
    async fn confirm(&self, request: HumanConfirmRequest) -> ConfirmOutcome {
        let id = request.id.clone();
        self.seen.lock().expect("seen").push(request);
        if self.gate.load(std::sync::atomic::Ordering::SeqCst) {
            while self.gate.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        }
        if self.delay > std::time::Duration::ZERO {
            tokio::time::sleep(self.delay).await;
        }
        let _ = id;
        self.outcome.lock().expect("outcome").unwrap_or(ConfirmOutcome::Allowed)
    }
    fn cancel(&self, id: &str) {
        self.cancelled.lock().expect("cancelled").push(id.to_string());
    }
}

async fn mcp_client(addr: std::net::SocketAddr) -> rmcp::service::RunningService<rmcp::RoleClient, ()> {
    use rmcp::{
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };
    let config = StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp")).auth_header("secret");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    ().serve(transport).await.expect("mcp handshake")
}

#[tokio::test]
async fn native_dialog_allow_executes() {
    use rmcp::model::CallToolRequestParams;
    let core = Arc::new(MockCore::default());
    let confirmer = Arc::new(MockConfirmer {
        outcome: std::sync::Mutex::new(Some(ConfirmOutcome::Allowed)),
        ..Default::default()
    });
    let server = start_with_confirmer(core.clone(), None, mock_config("secret"), None, Some(confirmer.clone()))
        .await
        .expect("start");
    let client = mcp_client(server.addr).await;

    let result = client
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections");
    assert_eq!(
        result.is_error,
        Some(false),
        "allow should execute: {:?}",
        result.content
    );
    assert_eq!(core.closed.lock().expect("closed").len(), 1);
    let payload_text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("text content");
    let payload: Value = serde_json::from_str(&payload_text).expect("json payload");
    assert_eq!(payload["confirmed"], "native", "channel recorded: {payload_text}");
    {
        let seen = confirmer.seen.lock().expect("seen");
        assert_eq!(seen.len(), 1, "exactly one prompt");
        assert_eq!(seen[0].tool, "close_all_connections");
        assert_eq!(seen[0].caller, "static-token");
        assert!(!seen[0].remote);
        assert!(!seen[0].id.is_empty());
        drop(seen);
    }
    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn native_dialog_deny_rejects_without_token() {
    use rmcp::model::CallToolRequestParams;
    let core = Arc::new(MockCore::default());
    let confirmer = Arc::new(MockConfirmer {
        outcome: std::sync::Mutex::new(Some(ConfirmOutcome::Denied)),
        ..Default::default()
    });
    let server = start_with_confirmer(core.clone(), None, mock_config("secret"), None, Some(confirmer))
        .await
        .expect("start");
    let client = mcp_client(server.addr).await;

    let result = client
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections");
    assert_eq!(result.is_error, Some(true), "deny must reject");
    let text = format!("{:?}", result.content);
    assert!(text.contains("declined"), "expected decline reason: {text}");
    assert!(
        !text.contains("confirmation_required"),
        "no token may be issued: {text}"
    );
    assert!(core.closed.lock().expect("closed").is_empty());
    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn native_dialog_timeout_rejects_and_closes_prompt() {
    use rmcp::model::CallToolRequestParams;
    let core = Arc::new(MockCore::default());
    let confirmer = Arc::new(MockConfirmer {
        outcome: std::sync::Mutex::new(Some(ConfirmOutcome::Allowed)),
        delay: std::time::Duration::from_secs(10),
        ..Default::default()
    });
    let mut config = mock_config("secret");
    config.elicitation_timeout_secs = 1;
    let server = start_with_confirmer(core.clone(), None, config, None, Some(confirmer.clone()))
        .await
        .expect("start");
    let client = mcp_client(server.addr).await;

    let result = client
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections");
    assert_eq!(result.is_error, Some(true), "timeout must reject");
    let text = format!("{:?}", result.content);
    assert!(text.contains("no answer in time"), "expected timeout reason: {text}");
    assert!(core.closed.lock().expect("closed").is_empty());
    // The server-side timeout fired the drop guard: the prompt got cancelled.
    let seen_id = confirmer.seen.lock().expect("seen")[0].id.clone();
    assert!(
        confirmer.cancelled.lock().expect("cancelled").contains(&seen_id),
        "timeout must cancel the open prompt"
    );
    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn native_dialog_queue_overflow_rejected() {
    use rmcp::model::CallToolRequestParams;
    let core = Arc::new(MockCore::default());
    let gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let confirmer = Arc::new(MockConfirmer {
        outcome: std::sync::Mutex::new(Some(ConfirmOutcome::Allowed)),
        gate: gate.clone(),
        ..Default::default()
    });
    let server = start_with_confirmer(core.clone(), None, mock_config("secret"), None, Some(confirmer))
        .await
        .expect("start");
    let client = Arc::new(mcp_client(server.addr).await);

    // Fire 10 concurrent destructive calls; the queue cap is 8, so 2 must be
    // rejected immediately and 8 eventually answered.
    let mut handles = Vec::new();
    for _ in 0..10 {
        let client = client.clone();
        handles.push(tokio::spawn(async move {
            client
                .call_tool(CallToolRequestParams::new("close_all_connections"))
                .await
                .expect("call")
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    gate.store(false, std::sync::atomic::Ordering::SeqCst);
    let mut overflow = 0;
    let mut allowed = 0;
    for handle in handles {
        let result = handle.await.expect("join");
        let text = format!("{:?}", result.content);
        if result.is_error == Some(true) && text.contains("waiting") {
            overflow += 1;
        } else if result.is_error == Some(false) {
            allowed += 1;
        }
    }
    assert_eq!(overflow, 2, "cap 8 with 10 concurrent: {overflow} overflow");
    assert_eq!(allowed, 8, "the queued 8 execute after release");
    server.stop().await;
}

#[tokio::test]
async fn confirm_tools_hidden_when_self_confirm_off() {
    let mut config = mock_config("secret");
    config.allow_self_confirm = false;
    let server = start(Arc::new(MockCore::default()), None, config, None)
        .await
        .expect("start");
    let client = mcp_client(server.addr).await;

    let tools = client.list_tools(Default::default()).await.expect("list_tools");
    assert_eq!(tools.tools.len(), 48, "confirm/cancel hidden: {}", tools.tools.len());
    assert!(
        tools
            .tools
            .iter()
            .all(|t| t.name.as_ref() != "confirm_action" && t.name.as_ref() != "cancel_action"),
        "token tools must not be listed when self-confirm is off"
    );

    client.cancel().await.expect("cancel");
    server.stop().await;
}

#[tokio::test]
async fn queue_wait_counts_toward_confirmation_timeout() {
    use rmcp::model::CallToolRequestParams;
    let core = Arc::new(MockCore::default());
    let gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let confirmer = Arc::new(MockConfirmer {
        outcome: std::sync::Mutex::new(Some(ConfirmOutcome::Allowed)),
        gate: gate.clone(),
        ..Default::default()
    });
    let mut config = mock_config("secret");
    config.elicitation_timeout_secs = 2;
    let server = start_with_confirmer(core.clone(), None, config, None, Some(confirmer.clone()))
        .await
        .expect("start");
    let client = Arc::new(mcp_client(server.addr).await);

    // Two concurrent destructive calls: one holds the dialog slot until its
    // 2s timeout; the other must spend its whole budget queued behind it
    // and be rejected without ever prompting.
    let c1 = client.clone();
    let first = tokio::spawn(async move {
        c1.call_tool(CallToolRequestParams::new("close_all_connections"))
            .await
            .expect("call")
    });
    // Queue the second call only once the first actually holds the dialog
    // slot, so the two overlap regardless of machine speed.
    while confirmer.seen.lock().expect("seen").is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let c2 = client.clone();
    let second = tokio::spawn(async move {
        c2.call_tool(CallToolRequestParams::new("close_all_connections"))
            .await
            .expect("call")
    });

    let first = first.await.expect("join");
    let second = second.await.expect("join");
    gate.store(false, std::sync::atomic::Ordering::SeqCst);

    assert_eq!(first.is_error, Some(true), "first times out: {:?}", first.content);
    assert_eq!(second.is_error, Some(true), "second rejected: {:?}", second.content);
    let second_text = format!("{:?}", second.content);
    assert!(
        second_text.contains("no answer in time"),
        "second rejects as timeout: {second_text}"
    );
    let seen_count = confirmer.seen.lock().expect("seen").len();
    assert_eq!(
        seen_count, 1,
        "only one call may prompt; the queued one never shows: {seen_count}"
    );
    assert!(core.closed.lock().expect("closed").is_empty());
    server.stop().await;
}

#[tokio::test]
async fn no_token_when_self_confirm_off_and_no_confirmer() {
    use rmcp::model::CallToolRequestParams;
    let core = Arc::new(MockCore::default());
    let mut config = mock_config("secret");
    config.allow_self_confirm = false;
    let server = start(core.clone(), None, config, None).await.expect("start");
    let client = mcp_client(server.addr).await;

    let result = client
        .call_tool(CallToolRequestParams::new("close_all_connections"))
        .await
        .expect("close_all_connections");
    assert_eq!(
        result.is_error,
        Some(true),
        "must refuse without any confirmation channel"
    );
    let text = format!("{:?}", result.content);
    assert!(text.contains("allow_self_confirm"), "reason names the switch: {text}");
    assert!(
        !text.contains("confirmation_required"),
        "no token may be issued: {text}"
    );
    assert!(core.closed.lock().expect("closed").is_empty());
    client.cancel().await.expect("cancel");
    server.stop().await;
}
