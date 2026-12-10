//! Append-only audit log for every tool call: JSONL, summaries only.
//!
//! Mirrors the clash-control-mcp rule: record what happened and how it
//! ended, never full raw payloads and never secrets (the bearer token is
//! never passed to tools, so it cannot appear here).
//!
//! Entries carry the authenticated caller (`static-token` or
//! `oauth:<client_id>`) and the MCP session id when the transport provides
//! them. The live file is rotated by size: when it would exceed
//! [`DEFAULT_MAX_BYTES`], it is renamed to `audit.1.jsonl` (older backups
//! shift up) and at most [`DEFAULT_KEEP`] backups are kept.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FIELD: usize = 200;

/// Rotate the live log once it would grow past this many bytes.
pub(crate) const DEFAULT_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Rotated backups kept next to the live file (`<name>.1.jsonl` and up).
pub(crate) const DEFAULT_KEEP: usize = 3;

fn truncate(s: &str) -> String {
    if s.chars().count() <= MAX_FIELD {
        return s.to_string();
    }
    let mut out: String = s.chars().take(MAX_FIELD).collect();
    out.push('…');
    out
}

#[derive(Debug, serde::Serialize)]
struct AuditEntry {
    ts_unix: u64,
    tool: String,
    args: String,
    outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    /// Authenticated caller: the static bearer token or an OAuth client id.
    #[serde(skip_serializing_if = "Option::is_none")]
    caller: Option<String>,
    /// MCP session id the call arrived on, when the transport provides one.
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<String>,
}

struct Inner {
    file: Option<std::fs::File>,
    /// Bytes written to the live file so far (seeded from its length on open).
    written: u64,
}

/// Append-only JSONL audit log with size-based rotation. Writes are
/// best-effort: a logging failure must never break a tool call, so errors
/// are traced, not propagated.
pub struct AuditLog {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    inner: Mutex<Inner>,
}

impl AuditLog {
    pub fn new(path: impl AsRef<Path>) -> std::io::Result<Self> {
        Self::with_limits(path, DEFAULT_MAX_BYTES, DEFAULT_KEEP)
    }

    /// Same as [`AuditLog::new`] with explicit rotation limits (for tests).
    pub fn with_limits(path: impl AsRef<Path>, max_bytes: u64, keep: usize) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = std::fs::OpenOptions::new().create(true).append(true).open(&path)?;
        let written = file.metadata().map_or(0, |m| m.len());
        Ok(Self {
            path,
            max_bytes,
            keep,
            inner: Mutex::new(Inner {
                file: Some(file),
                written,
            }),
        })
    }

    /// Path of the i-th rotated backup: `audit.jsonl` -> `audit.1.jsonl`.
    fn backup_path(&self, index: usize) -> PathBuf {
        match self.path.extension().and_then(|e| e.to_str()) {
            Some(ext) => self.path.with_extension(format!("{index}.{ext}")),
            None => self.path.with_extension(index.to_string()),
        }
    }

    /// Shift backups up one slot, move the live file to slot 1 and reopen a
    /// fresh live file. Best-effort: on failure the live file is reopened in
    /// append mode and logging continues without rotation.
    fn rotate(&self, inner: &mut Inner) {
        inner.file = None;
        let result = (|| -> std::io::Result<()> {
            let oldest = self.backup_path(self.keep);
            if oldest.exists() {
                std::fs::remove_file(&oldest)?;
            }
            for index in (1..self.keep).rev() {
                let from = self.backup_path(index);
                if from.exists() {
                    std::fs::rename(&from, self.backup_path(index + 1))?;
                }
            }
            if self.path.exists() {
                std::fs::rename(&self.path, self.backup_path(1))?;
            }
            let file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
            inner.file = Some(file);
            inner.written = 0;
            Ok(())
        })();
        if let Err(e) = result {
            tracing::warn!(path = %self.path.display(), error = %e, "audit log rotation failed");
            if inner.file.is_none() {
                inner.file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)
                    .ok();
            }
        }
    }

    pub fn record(
        &self,
        tool: &str,
        args: &str,
        outcome: &str,
        detail: Option<&str>,
        caller: Option<&str>,
        session: Option<&str>,
    ) {
        let ts_unix = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => 0,
        };
        let entry = AuditEntry {
            ts_unix,
            tool: tool.to_string(),
            args: truncate(args),
            outcome: truncate(outcome),
            detail: detail.map(truncate),
            caller: caller.map(truncate),
            session: session.map(truncate),
        };
        let mut line = match serde_json::to_string(&entry) {
            Ok(line) => line,
            Err(_) => return,
        };
        line.push('\n');
        let write_result = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.written > 0 && guard.written + line.len() as u64 > self.max_bytes {
                self.rotate(&mut guard);
            }
            match guard.file.as_mut() {
                Some(file) => file.write_all(line.as_bytes()).and_then(|_| file.flush()).map(|()| {
                    guard.written += line.len() as u64;
                }),
                None => return,
            }
        };
        if let Err(e) = write_result {
            tracing::warn!(path = %self.path.display(), error = %e, "audit log write failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_jsonl_and_truncates() {
        let dir = std::env::temp_dir().join(format!("mcp-audit-test-{}", uuid::Uuid::new_v4().simple()));
        let path = dir.join("audit.jsonl");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let log = AuditLog::new(&path).expect("open");
        log.record(
            "switch_mode",
            r#"{"mode":"global"}"#,
            "ok",
            None,
            Some("static-token"),
            None,
        );
        let long = "x".repeat(500);
        log.record(
            "big",
            &long,
            "error",
            Some("boom"),
            Some("oauth:client-1"),
            Some("sess-9"),
        );
        drop(log);

        let raw = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<_> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: serde_json::Value = serde_json::from_str(lines[0]).expect("json");
        assert_eq!(first["tool"], "switch_mode");
        assert_eq!(first["outcome"], "ok");
        assert_eq!(first["caller"], "static-token");
        assert!(first.get("session").is_none(), "no session key when absent");
        let second: serde_json::Value = serde_json::from_str(lines[1]).expect("json");
        assert!(second["args"].as_str().expect("str").chars().count() <= MAX_FIELD + 1);
        assert_eq!(second["caller"], "oauth:client-1");
        assert_eq!(second["session"], "sess-9");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotates_by_size_and_keeps_bounded_backups() {
        let dir = std::env::temp_dir().join(format!("mcp-audit-rotate-{}", uuid::Uuid::new_v4().simple()));
        let path = dir.join("audit.jsonl");
        std::fs::create_dir_all(&dir).expect("mkdir");
        // Tiny limit: every ~100-byte record triggers a rotation.
        let log = AuditLog::with_limits(&path, 150, 2).expect("open");
        for i in 0..6 {
            log.record(&format!("tool-{i}"), "{}", "ok", None, None, None);
        }
        drop(log);

        let backup1 = dir.join("audit.1.jsonl");
        let backup2 = dir.join("audit.2.jsonl");
        assert!(backup1.exists(), "first backup must exist");
        assert!(backup2.exists(), "second backup must exist");
        assert!(!dir.join("audit.3.jsonl").exists(), "backups stay bounded by keep");

        // Every record survives somewhere across live file + kept backups.
        let mut all = String::new();
        for p in [&path, &backup1, &backup2] {
            all.push_str(&std::fs::read_to_string(p).expect("read"));
        }
        for i in 0..6 {
            assert!(
                all.contains(&format!("tool-{i}")),
                "record tool-{i} must survive rotation"
            );
        }

        // The log stays writable after rotation.
        let log = AuditLog::with_limits(&path, 150, 2).expect("reopen");
        log.record("after-reopen", "{}", "ok", None, None, None);
        drop(log);
        let live = std::fs::read_to_string(&path).expect("read live");
        assert!(live.contains("after-reopen"), "live file takes writes after rotation");
        std::fs::remove_dir_all(&dir).ok();
    }
}
