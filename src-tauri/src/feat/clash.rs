use crate::core::notify::NoticeStatus;
use crate::core::notify::{Refresh, announce};
use crate::{
    config::{Config, MixedPort},
    core::{CoreManager, handle, tray},
    feat::run_exit_cleanup_flow,
    process::AsyncHandler,
    utils,
};
use bytes::BytesMut;
use clash_verge_logging::{Type, logging};
use serde_yaml_ng::{Mapping, Value};
use std::sync::{Arc, LazyLock};
use tristr::alias::String;

#[allow(clippy::expect_used)]
static TLS_CONFIG: LazyLock<Arc<rustls::ClientConfig>> =
    LazyLock::new(|| Arc::new(utils::network::build_webpki_rooted_tls_config().expect("Failed to set TLS versions")));

pub async fn restart_clash_core() {
    match CoreManager::global().restart_core().await {
        Ok(_) => {
            announce(Refresh::Clash);
        }
        Err(err) => {
            handle::Handle::notice(NoticeStatus::SetConfigError, format!("{err:#}"));
            logging!(error, Type::Core, "restart core failed: {err:#}");
        }
    }
}

pub async fn restart_app() {
    logging!(debug, Type::System, "启动重启应用流程");
    let cleanup_result = run_exit_cleanup_flow(NoticeStatus::AppRestartCoreStopFailed).await;

    if !cleanup_result.core_stopped {
        return;
    }

    utils::server::shutdown_embedded_server();
    let app_handle = handle::Handle::app_handle();
    app_handle.restart();
}

fn after_change_clash_mode() {
    AsyncHandler::spawn(move || async {
        if let Err(err) = handle::Handle::mihomo().close_all_connections().await {
            logging!(
                error,
                Type::Core,
                "Failed to close all connections after changing clash mode: {err}"
            );
        }
    });
}

/// Propagates mihomo PATCH and persist failures so the frontend can roll back its
/// optimistic mode. A persist failure rolls the core back to the previous mode:
/// core and on-disk config must never drift apart.
pub async fn change_clash_mode(mode: String) -> Result<(), String> {
    let mut mapping = Mapping::new();
    mapping.insert(Value::from("mode"), Value::from(mode.as_str()));
    let json_value = serde_json::json!({
        "mode": mode
    });

    // Snapshot the live mode for rollback before touching anything.
    let old_mode = handle::Handle::mihomo()
        .get_base_config()
        .await
        .ok()
        .map(|c| c.mode.to_string())
        .filter(|m| !m.is_empty() && m.as_str() != mode.as_str());

    if let Err(err) = handle::Handle::mihomo().patch_base_config(&json_value).await {
        logging!(error, Type::Core, "change clash mode failed: {err}");
        return Err(err.to_string().into());
    }

    if mode.as_str() == "global"
        && let Err(err) = crate::config::profiles::leave_default_global_exit().await
    {
        logging!(warn, Type::Core, "failed to move GLOBAL off its default: {err:#}");
    }

    let clash = Config::clash().await;
    // Snapshot the committed in-memory config before the draft is promoted.
    // If the save fails we must restore this, otherwise the GUI keeps showing
    // the new mode while the core runs the old one, and any later save would
    // silently persist this failed switch.
    let prev_committed = clash.data_arc().0.clone();
    // The draft restore AND the core rollback on save failure must stay
    // inside the same write-lock scope as the save itself; releasing the lock
    // in between would leave a window where a concurrent mode change could
    // land between the failed save and the rollback.
    let mut rollback = None;
    let save_result = {
        let _config_write = Config::lock_config_write().await;
        clash.edit_draft(|d| d.patch_config(&mapping));
        clash.apply();
        let result = clash.data_arc().save_config().await;
        if result.is_err() {
            clash.edit_draft(|d| d.0.clone_from(&prev_committed));
            clash.apply();
            rollback = Some(match &old_mode {
                Some(old) => {
                    // Bound the rollback: the write lock is held across this
                    // network await, so a hung core must not stall every
                    // config save forever.
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        handle::Handle::mihomo().patch_base_config(&serde_json::json!({ "mode": old })),
                    )
                    .await
                    {
                        Ok(Ok(())) => format!("core restored to {}", old.as_str()),
                        Ok(Err(e)) => format!("core rollback FAILED: {e}"),
                        Err(_) => "core rollback TIMED OUT after 10s".to_string(),
                    }
                }
                None => "core rollback skipped (previous mode unknown)".to_string(),
            });
        }
        result
    };
    if let Err(err) = save_result {
        let rollback = rollback.unwrap_or_else(|| "core rollback not attempted".to_string());
        logging!(
            error,
            Type::Core,
            "persist clash mode failed: {err:#}; rolled back core mode"
        );
        logging!(error, Type::Core, "mode change aborted: {rollback}");
        return Err(format!("failed to persist mode (disk unchanged): {err:#}; {rollback}").into());
    }

    announce(Refresh::Clash);
    tray::Tray::global().update_menu_and_icon().await;

    let is_auto_close_connection = Config::verge().await.data_arc().auto_close_connection.unwrap_or(false);
    if is_auto_close_connection {
        after_change_clash_mode();
    }

    Ok(())
}

/// Change the core log level the app-consistent way: patch the running core,
/// then persist to the clash config draft (survives restarts). A persist
/// failure rolls the core back to the previous level: core and on-disk config
/// must never drift apart.
pub async fn change_clash_log_level(level: String) -> Result<(), String> {
    let mut mapping = Mapping::new();
    mapping.insert(Value::from("log-level"), Value::from(level.as_str()));
    let json_value = serde_json::json!({
        "log-level": level
    });

    // Snapshot the live level for rollback before touching anything.
    let old_level = handle::Handle::mihomo()
        .get_base_config()
        .await
        .ok()
        .map(|c| c.log_level.to_string())
        .filter(|l| !l.is_empty() && l.as_str() != level.as_str());

    if let Err(err) = handle::Handle::mihomo().patch_base_config(&json_value).await {
        logging!(error, Type::Core, "change clash log level failed: {err}");
        return Err(err.to_string().into());
    }

    let clash = Config::clash().await;
    // Same contract as change_clash_mode: a failed save must not leave the
    // promoted draft behind as committed in-memory state.
    let prev_committed = clash.data_arc().0.clone();
    // The draft restore on save failure must stay inside the same write-lock
    // scope as the save itself; re-locking after would leave a window where a
    // concurrent write could land between the failed save and the restore.
    let mut rollback = None;
    let save_result = {
        let _config_write = Config::lock_config_write().await;
        clash.edit_draft(|d| d.patch_config(&mapping));
        clash.apply();
        let result = clash.data_arc().save_config().await;
        if result.is_err() {
            clash.edit_draft(|d| d.0.clone_from(&prev_committed));
            clash.apply();
            rollback = Some(match &old_level {
                Some(old) => {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        handle::Handle::mihomo().patch_base_config(&serde_json::json!({ "log-level": old })),
                    )
                    .await
                    {
                        Ok(Ok(())) => format!("core restored to {}", old.as_str()),
                        Ok(Err(e)) => format!("core rollback FAILED: {e}"),
                        Err(_) => "core rollback TIMED OUT after 10s".to_string(),
                    }
                }
                None => "core rollback skipped (previous level unknown)".to_string(),
            });
        }
        result
    };
    if let Err(err) = save_result {
        let rollback = rollback.unwrap_or_else(|| "core rollback not attempted".to_string());
        logging!(
            error,
            Type::Core,
            "persist clash log level failed: {err:#}; rolled back core level"
        );
        logging!(error, Type::Core, "log level change aborted: {rollback}");
        return Err(format!("failed to persist log level (disk unchanged): {err:#}; {rollback}").into());
    }

    announce(Refresh::Clash);
    Ok(())
}

/// Test delay to a URL through proxy.
/// HTTPS: measures TLS handshake time. HTTP: measures HEAD round-trip time.
#[tracing::instrument(skip_all, level = "trace", fields(url = %url))]
pub async fn test_delay(url: String) -> anyhow::Result<u32> {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;
    use tokio::time::Instant;

    let parsed = tauri::Url::parse(&url)?;
    let is_https = parsed.scheme() == "https";
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("Invalid URL: no host"))?
        .to_string();
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });

    let verge = Config::verge().await.latest_arc();
    let proxy_enabled = verge.enable_system_proxy.unwrap_or(false) || verge.enable_tun_mode.unwrap_or(false);
    let proxy_port = if proxy_enabled {
        Some(MixedPort::desired().await)
    } else {
        None
    };

    tokio::time::timeout(Duration::from_secs(10), async {
        let start = Instant::now();
        let mut buf = BytesMut::with_capacity(1024);

        if is_https {
            let stream = match proxy_port {
                Some(pp) => {
                    let mut s = TcpStream::connect(format!("127.0.0.1:{pp}")).await?;
                    s.write_all(format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes())
                        .await?;
                    s.read_buf(&mut buf).await?;
                    if !buf.windows(3).any(|w| w == b"200") {
                        return Err(anyhow::anyhow!("Proxy CONNECT failed"));
                    }
                    s
                }
                None => TcpStream::connect(format!("{host}:{port}")).await?,
            };
            let connector = tokio_rustls::TlsConnector::from(Arc::clone(&TLS_CONFIG));
            let server_name = rustls::pki_types::ServerName::try_from(host.as_str())
                .map_err(|_| anyhow::anyhow!("Invalid DNS name: {host}"))?
                .to_owned();
            connector.connect(server_name, stream).await?;
        } else {
            let (mut stream, req) = match proxy_port {
                Some(pp) => (
                    TcpStream::connect(format!("127.0.0.1:{pp}")).await?,
                    format!("HEAD {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
                ),
                None => (
                    TcpStream::connect(format!("{host}:{port}")).await?,
                    format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
                ),
            };
            stream.write_all(req.as_bytes()).await?;
            let _ = stream.read(&mut buf).await?;
        }

        Ok((start.elapsed().as_millis() as u32).max(1))
    })
    .await
    .unwrap_or(Ok(10000u32))
}
