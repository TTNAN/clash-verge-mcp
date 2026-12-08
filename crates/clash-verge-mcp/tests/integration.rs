//! End-to-end test: real HTTP server, mock core, real MCP client handshake.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use clash_verge_mcp::{start, CoreApi, McpConfig};
use serde_json::{json, Value};

#[derive(Default)]
struct MockCore {
    mode: Mutex<String>,
}

#[async_trait::async_trait]
impl CoreApi for MockCore {
    async fn version(&self) -> Result<Value> {
        Ok(json!({ "meta": true, "version": "v1.19.0-mock" }))
    }

    async fn proxies(&self) -> Result<Value> {
        Ok(json!({ "proxies": { "DIRECT": { "name": "DIRECT", "type": "Direct" } } }))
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
        Ok(json!({ "connections": [], "downloadTotal": 0, "uploadTotal": 0 }))
    }

    async fn rules(&self) -> Result<Value> {
        Ok(json!({ "rules": [{ "type": "MATCH", "payload": "", "proxy": "DIRECT" }] }))
    }

    async fn rule_providers(&self) -> Result<Value> {
        Ok(json!({ "providers": {} }))
    }

    async fn proxy_providers(&self) -> Result<Value> {
        Ok(json!({ "providers": {} }))
    }

    async fn delay_group(&self, group: &str, _test_url: &str, _timeout_ms: u32) -> Result<Value> {
        Ok(json!({ group: { "node-a": 42 } }))
    }

    async fn select_node(&self, group: &str, node: &str) -> Result<()> {
        if node == "missing-node" {
            anyhow::bail!("proxy {node} not found in group {group}");
        }
        Ok(())
    }
}

fn mock_config(token: &str) -> McpConfig {
    McpConfig {
        enabled: true,
        host: "127.0.0.1".to_string(),
        port: 0,
        token: token.to_string(),
    }
}

#[tokio::test]
async fn rejects_missing_and_wrong_token() {
    let server = start(Arc::new(MockCore::default()), mock_config("good-token"))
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
    assert!(start(Arc::new(MockCore::default()), cfg).await.is_err());

    let cfg = mock_config("");
    assert!(start(Arc::new(MockCore::default()), cfg).await.is_err());
}

#[tokio::test]
async fn tools_roundtrip_over_mcp() {
    use rmcp::{
        model::CallToolRequestParams,
        transport::{streamable_http_client::StreamableHttpClientTransportConfig, StreamableHttpClientTransport},
        ServiceExt as _,
    };

    let server = start(Arc::new(MockCore::default()), mock_config("secret"))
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
        ("get_rules", "MATCH"),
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

    let server = start(Arc::new(MockCore::default()), mock_config("secret"))
        .await
        .expect("start");
    let config =
        StreamableHttpClientTransportConfig::with_uri(format!("http://{}/mcp", server.addr)).auth_header("wrong");
    let transport = StreamableHttpClientTransport::with_client(reqwest::Client::new(), config);
    assert!(().serve(transport).await.is_err(), "wrong token must fail initialize");
    server.stop().await;
}
